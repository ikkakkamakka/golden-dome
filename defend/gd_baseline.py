#!/usr/bin/env python3
"""Golden Dome "first seen" watcher: learns what each program and device normally does and notes anything new.

Follows Wazuh's event file and remembers simple pairs: program -> program it starts, program -> country and port it
talks to, device -> outside contact, login -> address, and so on. A pair never seen before is written to
firstseen.json. LOG ONLY: nothing is blocked, no phone alerts are sent, and Wazuh does not read the file.
Folder names and program names are text from the PC and can be faked; a name never makes something safe here.
Command lines are never stored, because they can contain passwords.

Standard library only, no network.
    gd_baseline.py                          run as a service
    gd_baseline.py --replay [--learn N] [--trust N] FILE...   feed old files through an empty memory, print a report
    gd_baseline.py --show                   what it has learned (read-only)
"""
import calendar
import gzip
import ipaddress
import json
import mmap
import os
import re
import sqlite3
import sys
import time
from collections import Counter

SOURCE = os.environ.get('GD_SOURCE', '/var/ossec/logs/alerts/alerts.json')
DB = os.environ.get('GD_DB', '/var/lib/gd-baseline/baseline.db')
OUT = os.environ.get('GD_OUT', '/var/log/gd-baseline/firstseen.json')
MMDB = os.environ.get('GD_MMDB', '/run/gd-baseline/geo.mmdb')
HOME = ipaddress.ip_network(os.environ.get('GD_HOME', os.environ.get('GD_LAN', '192.168.1.0/24')))

LEARN_DAYS = 14        # per computer and kind of behaviour: only learn, report nothing
TRUST_DAYS = 5         # a program counts as "known" once it was active on this many different days
MAX_PAIRS = 200000     # a flood of fake names must not fill the disk
MAX_HOURLY = 200       # lines written per hour
MAX_TEXT = 300
MAX_LINE = 1 << 20

# Programs that can run anything. A known ordinary program starting one of these for the first time is the classic
# sign that it was taken over. Their own children are varied by nature, so those are never proposed for the phone.
TOOLS = set('''cmd powershell powershell_ise pwsh wscript cscript mshta rundll32 regsvr32 certutil bitsadmin msbuild installutil
 regasm regsvcs cmstp wmic schtasks at sc net net1 reg bash sh wsl python pythonw node curl ssh hh forfiles msiexec
 psexec vssadmin wevtutil bcdedit'''.split())
# The part of that list worth a phone alert. Ordinary programs use the others (reg, net, curl, python...) all the time.
PHONE_TOOLS = TOOLS - set('reg net net1 sc at curl ssh node python pythonw msiexec bash sh wsl'.split())
# Programs whose job is to contact or start everything; new contacts from them say nothing.
BROWSERS = re.compile(r'^c:\\program files( \(x86\))?\\(bravesoftware|google\\chrome|microsoft\\edge|mozilla firefox)\\[^:]*'
                      r'\\?(brave|chrome|msedge|firefox|msedgewebview2)\.exe$')
CODE = re.compile(r'\.(exe|dll|sys|com|scr|msi|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|jar|lnk|cpl)$')
SUFFIX2 = {'co', 'com', 'net', 'org', 'gov', 'ac', 'edu'}          # co.uk, com.au and similar


# ---------------------------------------------------------------- small helpers
def text(v):
    """One clean, short line of text from an event field (events are outside input)."""
    if not isinstance(v, str):
        return ''
    return ''.join(c if c.isprintable() else '?' for c in v[:MAX_TEXT]).strip()


def obj(v):
    return v if isinstance(v, dict) else {}


def clean_ip(v):
    try:
        ip = ipaddress.ip_address(v.strip()) if isinstance(v, str) else None
    except ValueError:
        return None
    return getattr(ip, 'ipv4_mapped', None) or ip


def event_time(ev):
    try:
        return calendar.timegm(time.strptime(str(ev.get('timestamp', ''))[:19], '%Y-%m-%dT%H:%M:%S'))    # UTC
    except ValueError:
        return None


_GUID = re.compile(r'\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?')
_VERSION = re.compile(r'\d+(\.\d+)+')
_HEX = re.compile(r'(?<![0-9a-z])(?=[a-f]*\d)[0-9a-f]{8,}(?![0-9a-z])')
_RANDOM = re.compile(r'^([a-z0-9]{8}\.[a-z0-9]{3}|[0-9a-f]{8,}|[a-z0-9_-]+\.tmp|tmp[a-z0-9_]{4,}|_mei\d+|\d{4,})$')
_USERSVC = re.compile(r'_[0-9a-f]{4,8}(?=\\|$)')


def path(v):
    """Windows path with the parts that change on every update or run replaced by *, so updates are not 'new'."""
    p = text(v).lower().replace('/', '\\')
    p = re.sub(r'\\{2,}', r'\\', p)
    p = re.sub(r'^\\\?\?\\|^\\\?\\', '', p)
    p = re.sub(r'^(c:\\users\\)[^\\]+(?=\\)', r'\1*', p)
    parts = p.split('\\')
    temp = False
    for i, s in enumerate(parts):
        folder = i < len(parts) - 1
        s = _GUID.sub('*', s)
        if temp and folder:
            s = '*' if _RANDOM.match(s) else re.sub(r'\d{3,}', '*', s)
        temp = temp or s in ('temp', 'systemtemp')
        parts[i] = _HEX.sub('*', _VERSION.sub('*', s))
    return '\\'.join(parts)


def base(p):
    b = p.rsplit('\\', 1)[-1]
    return b[:-4] if b.endswith('.exe') else b


def is_tool(p):
    return base(p) in TOOLS


def domain(name):
    """www.example.co.uk -> example.co.uk. A short rule, not the full public list."""
    parts = [x for x in text(name).lower().strip('.').split('.') if x]
    if len(parts) < 2:
        return None
    n = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SUFFIX2 else 2
    return '.'.join(parts[-n:])


class Country:
    """Country of an address from a MaxMind-format file. Any problem gives '??'; it never stops the service."""
    def __init__(self, name):
        self.buf, self.cache = None, {}
        try:
            with open(name, 'rb') as f:
                self.buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            at = self.buf.rfind(b'\xab\xcd\xefMaxMind.com') + 14
            if at < 14:
                raise ValueError('not a MaxMind file')
            meta = self._value(at, at)[0]
            self.nodes, self.bits = meta['node_count'], meta['record_size']
            if self.bits not in (24, 28, 32):
                raise ValueError('record size')
            self.data, self.v4 = self.nodes * self.bits // 4 + 16, 0
            if meta['ip_version'] == 6:
                for _ in range(96):
                    if self.v4 < self.nodes:
                        self.v4 = self._next(self.v4, 0)
        except Exception as e:
            print('country file not usable:', repr(e), file=sys.stderr, flush=True)
            self.buf = None

    def _next(self, node, bit):
        size = self.bits // 4
        raw = self.buf[node * size:node * size + size]
        if self.bits == 28:
            return ((raw[3] >> 4 if bit == 0 else raw[3] & 15) << 24) | int.from_bytes(raw[bit * 4:bit * 4 + 3], 'big')
        return int.from_bytes(raw[bit * size // 2:(bit + 1) * size // 2], 'big')

    def _value(self, at, start, depth=0):
        if depth > 12:
            raise ValueError('nested too deep')
        b = self.buf
        ctrl, at = b[at], at + 1
        kind = ctrl >> 5
        if kind == 1:
            n = (ctrl >> 3) & 3
            v = int.from_bytes(b[at:at + n + 1], 'big')
            if n < 3:
                v += ((ctrl & 7) << 8 * (n + 1)) + (0, 2048, 526336)[n]
            return self._value(start + v, start, depth + 1)[0], at + n + 1
        if kind == 0:
            kind, at = 7 + b[at], at + 1
        size = ctrl & 31
        if size > 28:
            n = size - 28
            size, at = (29, 285, 65821)[n - 1] + int.from_bytes(b[at:at + n], 'big'), at + n
        if kind == 7:
            out = {}
            for _ in range(size):
                k, at = self._value(at, start, depth + 1)
                out[k], at = self._value(at, start, depth + 1)
            return out, at
        if kind == 11:
            out = []
            for _ in range(size):
                v, at = self._value(at, start, depth + 1)
                out.append(v)
            return out, at
        if kind == 14:
            return bool(size), at
        raw = bytes(b[at:at + size])
        return (raw.decode('utf-8', 'replace') if kind == 2 else int.from_bytes(raw, 'big') if kind in (5, 6, 8, 9, 10) else None), at + size

    def get(self, ip):
        if self.buf is None:
            return '??'
        key = ip.packed[:6] if ip.version == 6 else ip.packed[:3]          # finer detail does not matter for a country
        if key not in self.cache:
            if len(self.cache) > 50000:
                self.cache.clear()
            try:
                node, width = (self.v4, 32) if ip.version == 4 else (0, 128)
                for i in range(width - 1, -1, -1):
                    if node >= self.nodes:
                        break
                    node = self._next(node, (int(ip) >> i) & 1)
                found = self._value(self.data + node - self.nodes - 16, self.data)[0] if node > self.nodes else {}
                cc = obj(obj(found).get('country')).get('iso_code')
                self.cache[key] = cc if isinstance(cc, str) and re.fullmatch('[A-Z]{2}', cc) else '??'
            except Exception:
                self.cache[key] = '??'
        return self.cache[key]


# ---------------------------------------------------------------- events -> pairs
class Reader:
    """Turns one Wazuh event into (kind, who, what) pairs."""
    def __init__(self, country):
        self.country = country

    def place(self, ip, port, proto=''):
        """Where a connection goes: exact for home devices, country and port outside (addresses change all the time)."""
        if ip is None or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified or str(ip) == '255.255.255.255':
            return None
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = 0
        if ip in HOME:
            return '%s port %s' % (ip, port if port < 49152 else 'high')
        where = 'private %s' % ipaddress.ip_network('%s/%d' % (ip, 24 if ip.version == 4 else 64), False) if not ip.is_global else self.country.get(ip)
        return '%s port %s%s' % (where, port if port < 10000 else 'high', '/udp' if proto == 'udp' and port not in (53, 443) else '')

    def pairs(self, ev):
        data = obj(ev.get('data'))
        win = obj(data.get('win'))
        if win:
            return self.windows(obj(win.get('system')), obj(win.get('eventdata')))
        if data.get('event_type') == 'alert':
            return self.suricata(data)
        groups = obj(ev.get('rule')).get('groups')
        if isinstance(groups, list) and 'authentication_success' in groups:
            ip = clean_ip(data.get('srcip'))
            user = text(data.get('dstuser') or data.get('srcuser'))
            if ip and user and not ip.is_loopback:
                return [('login', user.lower(), self.who(ip))]
        return []

    def who(self, ip):
        return str(ip) if not ip.is_global else '%s %s' % (self.country.get(ip), ipaddress.ip_network('%s/%d' % (ip, 24 if ip.version == 4 else 48), False))

    def windows(self, system, e):
        code = str(system.get('eventID'))
        if 'Sysmon' not in str(system.get('channel')):
            if code == '4624' and str(e.get('logonType')) in ('3', '10'):
                ip = clean_ip(e.get('ipAddress'))
                if ip and not ip.is_loopback:
                    return [('login', text(e.get('targetUserName')).lower(), self.who(ip))]
            return []
        me = path(e.get('image'))
        if code == '1' and me:
            parent = path(e.get('parentImage'))
            return [('starts', parent, me)] if parent and parent != '-' else [('seen', me, '')]
        if code == '3' and me and not BROWSERS.match(me):
            src, dst = clean_ip(e.get('sourceIp')), clean_ip(e.get('destinationIp'))
            incoming = str(e.get('initiated')).lower() == 'false' and dst is not None and not dst.is_global
            place = self.place(src if incoming else dst, e.get('destinationPort'), str(e.get('protocol')).lower())
            return [('accepts' if incoming else 'connects', me, place)] if place else []
        if code == '22' and me and not BROWSERS.match(me):
            d = domain(e.get('queryName'))
            return [('looks up', me, d)] if d and not d.endswith('.arpa') else []
        if code == '11' and me:
            target = path(e.get('targetFilename'))
            if not CODE.search(target):
                return []
            folder = target.split('\\')[:-1]
            return [('writes program', me, '\\'.join(folder[:6]) + '\\*.' + target.rsplit('.', 1)[-1])]
        if code == '13' and me:
            return [('changes setting', me, _USERSVC.sub('_*', path(e.get('targetObject'))))]
        if code == '8':
            a, b = path(e.get('sourceImage')), path(e.get('targetImage'))
            return [('runs code in', a, b)] if a and b else []
        if code == '6':
            return [('loads driver', 'windows', 'signed by ' + text(e.get('signature')) if str(e.get('signed')).lower() == 'true'
                     else 'UNSIGNED ' + path(e.get('imageLoaded')))]
        if code == '7' and me and str(e.get('signed')).lower() == 'false':
            return [('loads unsigned', me, path(e.get('imageLoaded')))]
        return []

    def suricata(self, d):
        a, b = clean_ip(d.get('src_ip')), clean_ip(d.get('dest_ip'))
        if a is None or b is None:
            return []
        out = []
        if a in HOME and b.is_global:
            sport = d.get('src_port')
            place = self.place(b, d.get('dest_port'))
            if not (isinstance(sport, int) and sport < 1024):          # an answer from one of our servers, not a new contact
                out.append(('device contacts', str(a), place))
        sig = text(obj(d.get('alert')).get('signature'))
        if sig.startswith(('ET ', 'GPL ')) and (a in HOME or b in HOME):
            out.append(('network warning', str(a if a in HOME else b), sig))
        return out


# ---------------------------------------------------------------- memory
class Memory:
    def __init__(self, db, learn=LEARN_DAYS, trust=TRUST_DAYS):
        self.db = sqlite3.connect(db, isolation_level=None)
        self.learn, self.trust = learn, trust
        self.db.executescript('''
            PRAGMA journal_mode=DELETE;
            CREATE TABLE IF NOT EXISTS pair(host TEXT, kind TEXT, who TEXT, what TEXT, first REAL, last REAL, n INT,
                PRIMARY KEY(host, kind, who, what)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS actor(host TEXT, who TEXT, first REAL, day INT, days INT, PRIMARY KEY(host, who)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS clock(host TEXT, kind TEXT, first REAL, PRIMARY KEY(host, kind)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;''')
        self.size, self.actors = (self.db.execute('SELECT count(*) FROM ' + t).fetchone()[0] for t in ('pair', 'actor'))
        self.open = False

    def begin(self):
        if not self.open:
            self.db.execute('BEGIN')
            self.open = True

    def commit(self):
        if self.open:
            self.db.execute('COMMIT')
            self.open = False

    def get(self, k):
        row = self.db.execute('SELECT v FROM state WHERE k=?', (k,)).fetchone()
        return row[0] if row else None

    def set(self, k, v):
        self.begin()
        self.db.execute('INSERT OR REPLACE INTO state VALUES(?,?)', (k, v))

    def _days(self, host, who, at, add):
        """On how many different days this program or device was active before now; counts today when add is set."""
        day = int(at // 86400)
        row = self.db.execute('SELECT day, days FROM actor WHERE host=? AND who=?', (host, who)).fetchone()
        if row is None:
            if add and self.actors < MAX_PAIRS:
                self.actors += 1
                self.db.execute('INSERT INTO actor VALUES(?,?,?,?,1)', (host, who, at, day))
            return 0
        if day > row[0]:
            if add:
                self.db.execute('UPDATE actor SET day=?, days=days+1 WHERE host=? AND who=?', (day, host, who))
            return row[1]
        return row[1] - 1 if day == row[0] else row[1]

    def note(self, host, kind, who, what, at):
        """Remember a pair. Returns None if it is already known, else 'learning', 'new program' or 'new behaviour'."""
        self.begin()
        days = self._days(host, who, at, True)
        if kind == 'starts':
            self._days(host, what, at, True)
        elif kind == 'seen':
            return None
        if self.db.execute('UPDATE pair SET last=max(last,?), n=n+1 WHERE host=? AND kind=? AND who=? AND what=?',
                           (at, host, kind, who, what)).rowcount:
            return None
        if self.size >= MAX_PAIRS:
            return 'full'
        self.db.execute('INSERT INTO pair VALUES(?,?,?,?,?,?,1)', (host, kind, who, what, at, at))
        self.size += 1
        self.db.execute('INSERT OR IGNORE INTO clock VALUES(?,?,?)', (host, kind, at))
        first = self.db.execute('SELECT first FROM clock WHERE host=? AND kind=?', (host, kind)).fetchone()[0]
        if at - first < self.learn * 86400:
            return 'learning'
        # Devices, accounts and Windows itself do not need to earn trust; programs do.
        if '\\' in who and days < self.trust:
            return 'new program'
        return 'new behaviour'


def phone_case(kind, who, what, outcome):
    """The few cases that might deserve a phone alert later. Only written in the log for now."""
    if outcome != 'new behaviour':
        return None
    if kind == 'starts' and base(what) in PHONE_TOOLS and not is_tool(who):
        return 'A known program started a command or script tool for the first time'
    if kind == 'runs code in':
        return 'A known program ran code inside another program for the first time'
    if kind == 'login' and who != 'anonymous logon':
        return 'Login from an address this account never used before'
    if kind == 'connects' and not is_tool(who) and not what.startswith(('private ', str(HOME).rsplit('.', 1)[0])) \
            and not re.search(r' port (80|443)$', what):
        return 'A known program made its first connection to this country on an unusual port'
    if kind == 'loads driver' and what.startswith('UNSIGNED'):
        return 'First time this unsigned driver was loaded'
    return None


class Watcher:
    def __init__(self, memory, reader, write):
        self.memory, self.reader, self.write = memory, reader, write
        self.hour, self.written, self.today, self.counts = None, 0, None, Counter()

    def handle(self, ev):
        at = event_time(ev)
        if at is None:
            return
        day = int(at // 86400)
        if self.today is not None and day > self.today:
            self.write({'gd_baseline': 'summary', 'day': time.strftime('%Y-%m-%d', time.gmtime(self.today * 86400)),
                        'known_pairs': self.memory.size, **{k.replace(' ', '_'): v for k, v in self.counts.items()}})
            self.counts.clear()
        self.today = day if self.today is None else max(day, self.today)
        host = text(obj(ev.get('agent')).get('name')) or '?'
        self.counts['events'] += 1
        for kind, who, what in self.reader.pairs(ev):
            outcome = self.memory.note(host, kind, who, what, at)
            if outcome is None:
                continue
            self.counts[outcome] += 1
            if outcome == 'full' and self.counts['full'] == 1:
                self.write({'gd_baseline': 'memory full', 'note': 'New pairs are no longer learned or reported.'})
            if outcome in ('new program', 'new behaviour'):
                self.report(at, host, kind, who, what, outcome)

    def report(self, at, host, kind, who, what, outcome):
        why = phone_case(kind, who, what, outcome)
        if why:
            self.counts['phone candidate'] += 1
        hour = int(at // 3600)
        if hour != self.hour:
            self.hour, self.written = hour, 0
        self.written += 1
        if self.written > MAX_HOURLY and not why:
            return
        entry = {'gd_baseline': 'first seen', 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at)), 'host': host,
                 'kind': kind, 'who': who, 'what': what, 'outcome': outcome}
        if why:
            entry['would_phone'] = why
        self.write(entry)


# ---------------------------------------------------------------- input
def parse(line):
    if len(line) > MAX_LINE:
        return None
    try:
        ev = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return ev if isinstance(ev, dict) else None


class Tail:
    """Follow a file across Wazuh's daily rotation, and continue at the same place after a restart."""
    def __init__(self, name, place=None):
        self.name, self.f, self.inode, self.buf = name, None, None, b''
        self.place, self.first = place, True

    def lines(self):
        if self.f is None and not self._open():
            return []
        chunk = self.f.read(1 << 20)
        if not chunk:
            try:
                st = os.stat(self.name)
                if st.st_ino != self.inode or st.st_size < self.f.tell():
                    self.f.close()
                    self.f = None
            except OSError:
                pass
            return []
        *lines, self.buf = (self.buf + chunk).split(b'\n')
        if len(self.buf) > MAX_LINE:
            self.buf = b''
        return lines

    def _open(self):
        try:
            self.f = open(self.name, 'rb')
        except OSError:
            return False
        self.inode, self.buf = os.fstat(self.f.fileno()).st_ino, b''
        if self.first:
            size = self.f.seek(0, 2)
            same = self.place and self.place[0] == self.inode and self.place[1] <= size
            self.f.seek(self.place[1] if same else size if self.place is None else 0)
        self.first = False
        return True

    def where(self):
        return None if self.f is None else [self.inode, self.f.tell() - len(self.buf)]


def write_line(entry):
    with open(OUT, 'a', encoding='utf-8') as f:
        f.write(json.dumps(entry, separators=(',', ':')) + '\n')


def replay(args):
    learn, trust, files = 1.0, 1, []
    it = iter(args)
    for a in it:
        if a == '--learn':
            learn = float(next(it))
        elif a == '--trust':
            trust = int(next(it))
        else:
            files.append(a)
    found, seen, per_day, learned = [], Counter(), Counter(), Counter()
    memory = Memory(':memory:', learn, trust)
    w = Watcher(memory, Reader(Country(MMDB)), found.append)
    for name in files:
        with (gzip.open if name.endswith('.gz') else open)(name, 'rb') as f:
            for line in f:
                ev = parse(line)
                if ev:
                    seen[str(ev.get('timestamp'))[:10]] += 1
                    w.handle(ev)
    memory.commit()
    for host, kind, n, pairs in memory.db.execute('SELECT host, kind, sum(n), count(*) FROM pair GROUP BY 1,2 ORDER BY 1,2'):
        learned[host, kind] = (n, pairs)
    found = [e for e in found if e['gd_baseline'] == 'first seen']
    for e in found:
        per_day[e['time'][:10], e['host'], e['kind'], e['outcome']] += 1
    print('learning %s days, trust after %s days' % (learn, trust))
    print('events per day:', dict(sorted(seen.items())))
    print('\npairs learned (host, kind, events, different pairs)')
    for (host, kind), (n, pairs) in learned.items():
        print('  %-14s %-16s %7d %6d' % (host, kind, n, pairs))
    print('\nreported after learning')
    for k, n in sorted(per_day.items()):
        print('  %5d  %s' % (n, '  '.join(k)))
    print('\nphone candidates:', sum('would_phone' in e for e in found))
    for e in found:
        if 'would_phone' in e:
            print('  %s %s | %s | %s -> %s | %s' % (e['time'], e['host'], e['kind'], e['who'], e['what'], e['would_phone']))
    if '-v' in sys.argv or os.environ.get('GD_VERBOSE'):
        print('\neverything reported')
        for e in found:
            print('  %s %s | %s | %s | %s -> %s' % (e['time'], e['host'], e['outcome'], e['kind'], e['who'], e['what']))


def show():
    db = sqlite3.connect('file:%s?mode=ro' % DB, uri=True)
    for row in db.execute('SELECT host, kind, who, what, n, date(first,"unixepoch"), date(last,"unixepoch") FROM pair ORDER BY 1,2,3,4'):
        print('\t'.join(map(str, row)))


def main():
    if sys.argv[1:2] == ['--replay']:
        return replay([a for a in sys.argv[2:] if a != '-v'])
    if sys.argv[1:2] == ['--show']:
        return show()
    memory = Memory(DB)
    place = memory.get('place:' + SOURCE)
    tail = Tail(SOURCE, json.loads(place) if place else None)
    w = Watcher(memory, Reader(Country(MMDB)), write_line)
    print('first-seen watcher ready, log only;', memory.size, 'pairs known; reading', SOURCE, flush=True)
    saved = 0
    while True:
        lines = tail.lines()
        for line in lines:
            ev = parse(line)
            if ev:
                try:
                    w.handle(ev)
                except sqlite3.Error:
                    raise                                    # restart from the last saved place
                except Exception as e:                       # one strange event must not stop the watcher
                    print('skipped one event:', type(e).__name__, flush=True)
        if memory.open and time.time() - saved > 5 or tail.where() and not saved:
            saved = time.time()
            memory.set('place:' + SOURCE, json.dumps(tail.where()) if tail.where() else place or 'null')
            memory.commit()
        if not lines:
            time.sleep(1)


if __name__ == '__main__':
    main()
