#!/usr/bin/env python3
"""Golden Dome threat map.

Follows Wazuh's alerts.json, geolocates public source IPs with a local GeoLite2-City database
(no outside lookups), and serves the globe page plus a small JSON API on the LAN.
Standard library only.
"""
import calendar
import collections
import datetime
import glob
import gzip
import hashlib
import http.server
import ipaddress
import json
import os
import re
import shutil
import socket
import socketserver
import sqlite3
import struct
import threading
import time
import urllib.parse
import zlib
import zoneinfo

ALERTS = os.environ.get('GD_ALERTS', '/var/ossec/logs/alerts/alerts.json')
MMDB = os.environ.get('GD_MMDB', '/var/lib/gd-attackmap/dbip-city-lite.mmdb')      # DB-IP City Lite, monthly
MMDB_FALLBACK = '/var/lib/gd-attackmap/GeoLite2-City.mmdb'                          # Wazuh-bundled (old)
STATIC = os.environ.get('GD_STATIC', '/opt/gd-attackmap/static')
BIND = os.environ.get('GD_BIND', '0.0.0.0')
PORT = int(os.environ.get('GD_PORT', '8088'))
HOME_IP = os.environ.get('GD_HOME_IP', '')
HOME_LABEL = os.environ.get('GD_HOME_LABEL', 'GOLDEN DOME')
HOME_FALLBACK = (39.74, -104.99)          # used only if the home IP cannot be geolocated
BACKFILL_BYTES = 64 * 1024 * 1024         # how much of today's alerts.json to read at start
MAX_EVENTS = 6000
PUSHES = os.environ.get('GD_PUSHES', '/var/ossec/logs/golden-dome-pushes.json')   # written by the Pushover script
PUSH_KEEP = 12
DRILL_SIG = 'GOLDEN DOME TEST'           # our own Suricata test rules start with this
DRILL_SHOW_S = 300                        # a drill shows live, then drops out of the replay, counts and history
HISTORY = os.environ.get('GD_HISTORY', '/var/lib/gd-attackmap/attackers.db')     # every attack ever seen, for the attacker card
def _env_list(name):                     # comma- or space-separated setting from golden-dome.env
    return os.environ.get(name, '').replace(',', ' ').split()


# Cloudflare, public DNS and home itself (the list gd-defend never blocks): their stray replies are not attacks
NOT_ATTACKERS = [ipaddress.ip_network(n) for n in (
    *_env_list('GD_HOME_IP'), *_env_list('GD_ISP_DNS'),
    '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '8.8.8.8', '8.8.4.4', '100.64.0.0/10', '224.0.0.0/3',
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2001::/32', '2002::/16', '2001:4860:4860::/48', '2620:fe::/48', '2400:cb00::/32', '2606:4700::/32',
    '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32')]
RECAP_DAYS = 7                            # days in the recap's small chart
try:
    HOME_TZ = zoneinfo.ZoneInfo(os.environ.get('GD_TZ', 'UTC'))
except (zoneinfo.ZoneInfoNotFoundError, ValueError):
    HOME_TZ = None                        # no time zone data (Windows): this computer's own time
HISTORY_MAX = 1000000                     # rows kept (a row can stand for many attacks); only a flood could get there, and then the oldest go first
FOLD_AFTER = 20                           # the same attack from the same address in the same minute: after this many rows, only a count goes up
ROLL_DAYS = 30                            # older than this: one row per address, day and attack, with a count
SITE_GAP, SITE_DAYS, SITE_MAX = 3600, 30, 12        # repeat attackers: quiet seconds between visits, days counted, most sites drawn
STATION = (None, (15, 16.3), (0, 0.01), (51, 52.3), (0, 360), (0, 360), (0, 360), (-0.02, 0.02))     # allowed range of each orbit number
SKY = os.environ.get('GD_SKY', '/var/lib/gd-sky')     # clouds and space weather, redrawn by gd_sky.py (its own user)
LIGHTNING_MAX_AGE = 5400                  # seconds: storms move on, so older reports are not shown
TRAFFIC = os.environ.get('GD_TRAFFIC', '/run/gd-traffic/hosts.json')     # our own traffic in the last minute, from gd_traffic.py on the Proxmox host
DEVSUM = os.environ.get('GD_DEVSUM', '/run/gd-devsum/summary.json')     # each home device's last 24 hours, from gd_devsum.py on the Proxmox host
DEVICES_DENY = set(os.environ.get('GD_DEVICES_DENY', os.environ.get('GD_KIOSK_IP', '')).replace(',', ' ').split())    # the kiosk screen is in the room: it never gets the DEVICES page
LISTS = os.environ.get('GD_LISTS', '/var/lib/gd-lists')     # who owns an address, fetched by gd_lists.py (its own user)
DEFENSE = os.environ.get('GD_DEFENSE', '/run/gd-defend/active.json')     # what gd-defend has blocked at the router


# ---------------------------------------------------------------- MaxMind DB reader (read-only, minimal)
class MMDB_Reader:
    MARKER = b'\xab\xcd\xefMaxMind.com'

    def __init__(self, path):
        with open(path, 'rb') as f:
            self.buf = f.read()
        m = self.buf.rfind(self.MARKER)
        if m < 0:
            raise ValueError('not a MaxMind DB')
        meta_start = m + len(self.MARKER)
        self.meta, _ = self._decode(meta_start, meta_start)
        self.node_count = self.meta['node_count']
        self.record_size = self.meta['record_size']
        self.ip_version = self.meta['ip_version']
        self.node_bytes = self.record_size * 2 // 8
        self.tree_size = self.node_bytes * self.node_count
        self.data_start = self.tree_size + 16
        self.v4_start = 0
        if self.ip_version == 6:
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
            self.v4_start = node

    def _record(self, node, bit):
        b, rs, off = self.buf, self.record_size, node * self.node_bytes
        if rs == 24:
            o = off + bit * 3
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if rs == 28:
            mid = b[off + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]
            return ((mid & 0x0F) << 24) | (b[off + 4] << 16) | (b[off + 5] << 8) | b[off + 6]
        if rs == 32:
            return struct.unpack_from('>I', b, off + bit * 4)[0]
        raise ValueError('unsupported record size')

    def _decode(self, off, base):
        b = self.buf
        ctrl = b[off]
        off += 1
        typ = ctrl >> 5
        if typ == 1:  # pointer
            ss, vvv = (ctrl >> 3) & 3, ctrl & 7
            if ss == 0:
                p = (vvv << 8) | b[off]; off += 1
            elif ss == 1:
                p = ((vvv << 16) | (b[off] << 8) | b[off + 1]) + 2048; off += 2
            elif ss == 2:
                p = ((vvv << 24) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]) + 526336; off += 3
            else:
                p = struct.unpack_from('>I', b, off)[0]; off += 4
            val, _ = self._decode(base + p, base)
            return val, off
        if typ == 0:
            typ = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + b[off]; off += 1
        elif size == 30:
            size = 285 + ((b[off] << 8) | b[off + 1]); off += 2
        elif size == 31:
            size = 65821 + ((b[off] << 16) | (b[off + 1] << 8) | b[off + 2]); off += 3
        if typ == 2:
            return b[off:off + size].decode('utf-8', 'replace'), off + size
        if typ == 3:
            return struct.unpack_from('>d', b, off)[0], off + 8
        if typ == 4:
            return bytes(b[off:off + size]), off + size
        if typ in (5, 6, 9, 10):
            return int.from_bytes(b[off:off + size], 'big'), off + size
        if typ == 7:
            out = {}
            for _ in range(size):
                k, off = self._decode(off, base)
                v, off = self._decode(off, base)
                out[k] = v
            return out, off
        if typ == 8:
            raw = b[off:off + size].rjust(4, b'\x00')
            return struct.unpack('>i', raw)[0], off + size
        if typ == 11:
            out = []
            for _ in range(size):
                v, off = self._decode(off, base)
                out.append(v)
            return out, off
        if typ == 14:
            return bool(size), off
        if typ == 15:
            return struct.unpack_from('>f', b, off)[0], off + 4
        return None, off

    def lookup(self, ip):
        addr = ipaddress.ip_address(ip)
        if addr.version == 4:
            node, bits, nbits = self.v4_start, int(addr), 32
        else:
            node, bits, nbits = 0, int(addr), 128
        for i in range(nbits):
            if node >= self.node_count:
                break
            node = self._record(node, (bits >> (nbits - 1 - i)) & 1)
        if node <= self.node_count:
            return None
        off = self.tree_size + node - self.node_count
        val, _ = self._decode(off, self.data_start)
        return val


# ---------------------------------------------------------------- who an address belongs to
LIST_MAX_AGE = 14 * 86400                 # an older list is not used any more
LIST_NAMES = {                            # list -> what to call it: the only texts ever shown
    'spamhaus': ('bad', 'SPAMHAUS'),
    'shodan': ('scanner', 'SHODAN'), 'univmichigan': ('scanner', 'UNIVERSITY OF MICHIGAN'), 'qualys': ('scanner', 'QUALYS'),
    'scorecard': ('scanner', 'SECURITYSCORECARD'), 'leakix': ('scanner', 'LEAKIX'), 'cybergreen': ('scanner', 'CYBERGREEN'),
    'censys': ('scanner', 'CENSYS'), 'shadowserver': ('scanner', 'SHADOWSERVER'), 'research': ('scanner', ''), 'driftnet': ('scanner', 'DRIFTNET'),
    'gcloud': ('rented', 'GOOGLE CLOUD'), 'ec2': ('rented', 'AMAZON CLOUD'),
    'cloudflare': ('service', 'CLOUDFLARE'), 'google': ('service', 'GOOGLE'), 'cloudfront': ('service', 'AMAZON CLOUDFRONT'), 'fastly': ('service', 'FASTLY')}
LIST_ORDER = ('bad', 'scanner', 'rented', 'service')       # an address on several lists gets the first of these
# checked by hand: their names lead to internet-measurement.com and censys-scanner.com, and back to the same addresses
OWN_LISTS = {'driftnet': ('193.163.125.0/24',), 'censys': ('162.142.125.0/24', '167.94.138.0/24', '206.168.34.0/24')}


class Lists:
    """Labels for addresses, looked up here at home. Information only: never a reason to block or to ignore an attack."""
    def __init__(self, folder=None):
        self.path, self.seen, self.table, self.checked, self.lock = os.path.join(folder or LISTS, 'lists.json'), None, {}, 0, threading.Lock()

    def _load(self, now):
        table = {}
        def put(text, key):
            n = ipaddress.ip_network(text)
            if n.prefixlen < (8 if n.version == 4 else 16):
                raise ValueError('range too wide')
            at = table.setdefault((n.version, n.prefixlen), {})
            old, a = at.get(int(n.network_address)), LIST_ORDER.index(LIST_NAMES[key][0])
            if old is None or a < LIST_ORDER.index(LIST_NAMES[old][0]):
                at[int(n.network_address)] = key
        for key, texts in OWN_LISTS.items():
            for t in texts:
                put(t, key)
        try:
            with open(self.path, 'rb') as f:
                d = json.loads(f.read(8_000_000))
            for key, v in d.items():
                if key in LIST_NAMES and type(v['at']) is int and now - LIST_MAX_AGE < v['at'] < now + 86400:
                    for t in v['nets'][:20000]:
                        put(t, key)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            if not isinstance(e, FileNotFoundError):
                print('attacker lists not usable:', repr(e), flush=True)
        self.table = table

    def label(self, ip):
        """{'cat': bad | scanner | rented | service, 'name': ...}, or None when the address is on no list."""
        now = time.time()
        with self.lock:
            if now - self.checked > 60:
                self.checked = now
                try:
                    stamp = (os.stat(self.path).st_mtime_ns, int(now // 86400))     # also once a day, to drop old lists
                except OSError:
                    stamp = (0, 0)
                if stamp != self.seen:
                    self.seen = stamp
                    self._load(now)
            table = self.table
        a = clean_ip(ip)
        if a is None:
            return None
        bits, best = a.max_prefixlen, None
        for (version, length), at in table.items():
            if version == a.version:
                key = at.get(int(a) >> (bits - length) << (bits - length))
                if key and (best is None or LIST_ORDER.index(LIST_NAMES[key][0]) < LIST_ORDER.index(LIST_NAMES[best][0])):
                    best = key
        return dict(zip(('cat', 'name'), LIST_NAMES[best])) if best else None


# ---------------------------------------------------------------- attacker history (SQLite)
class History:
    """Every attack on home or on the sites, kept for good. A problem with the database never stops the map:
    the card then shows only the last 24 hours.
    Compression: every row has a count n. In a flood, the same attack from the same address in the same minute gets
    FOLD_AFTER rows and then only raises the last one's count. After ROLL_DAYS, rows are rolled into one per address, day and
    attack (key 'roll:...'), so the file grows with the number of attackers, not attacks. Totals are always sum(n)."""
    SCHEMA = """
      create table if not exists attacks (key text primary key, ts integer not null, ip text not null, layer text, kind text,
        port integer, what text, iso text, country text, city text) without rowid;
      create index if not exists attacks_ip on attacks (ip, ts);
      create index if not exists attacks_ts on attacks (ts);
      create table if not exists drills (ip text, ts integer, primary key (ip, ts));
      create table if not exists files (name text primary key);"""

    def __init__(self, path):
        self.lists = Lists()
        self.lock, self.db, self.dirty, self.top_cache, self.day_cache, self.site_cache = threading.Lock(), None, False, (0, None), (0, None), (0, None)
        self.rolled = 0
        try:
            self._open(path)
        except sqlite3.DatabaseError as e:
            print('attacker history unavailable:', repr(e), flush=True)
            if isinstance(e, sqlite3.OperationalError):     # locked, read-only or disk full: the file itself may be fine
                return
            try:                                            # damaged: set it aside and rebuild from Wazuh's archives
                os.replace(path, '%s.bad-%d' % (path, time.time()))
                for extra in ('-wal', '-shm'):
                    if os.path.exists(path + extra):
                        os.remove(path + extra)
                self._open(path)
            except (OSError, sqlite3.Error) as e2:
                print('attacker history off:', repr(e2), flush=True)

    def _open(self, path):
        db = sqlite3.connect(path, check_same_thread=False, timeout=5)
        try:
            db.execute('pragma journal_mode=wal')
            db.execute('pragma synchronous=normal')
            db.executescript(self.SCHEMA)
            if 'n' not in [c[1] for c in db.execute('pragma table_info(attacks)')]:
                db.execute('alter table attacks add column n integer not null default 1')     # older files: every row was one attack
            n = db.execute('select count(*) from attacks').fetchone()[0]
            if n > HISTORY_MAX:
                db.execute('delete from attacks where key in (select key from attacks order by ts limit ?)', (n - HISTORY_MAX,))
            db.commit()
        except sqlite3.Error:
            db.close()
            raise
        self.db = db

    def _run(self, fn, default=None):
        with self.lock:
            if self.db is None:
                return default
            try:
                return fn(self.db)
            except sqlite3.Error as e:
                print('attacker history error:', repr(e), flush=True)
                return default

    def add(self, e, key):
        """Record one attack. The key makes it safe to read the same alert again after a restart."""
        if not key or not counts_as_attack(e):
            return

        def put(db):
            if is_drill(e):                   # our own test: remember it, and drop the side alerts it already set off
                db.execute('insert or ignore into drills values (?,?)', (e['ip'], e['ts']))
                db.execute("delete from attacks where ip=? and layer='home' and kind<>'critical' and abs(ts-?)<=5", (e['ip'], e['ts']))
            elif e.get('layer') == 'home' and e['kind'] != 'critical' and db.execute(
                    'select 1 from drills where ip=? and abs(ts-?)<=5', (e['ip'], e['ts'])).fetchone():
                return
            else:
                if db.execute('select 1 from attacks where key=?', (key,)).fetchone():
                    return                        # read again after a restart
                ts, what = int(e['ts']), str(e.get('sig') or e.get('desc') or '')[:120]
                m = ts - ts % 60
                same = db.execute('select count(*), max(key) from attacks where ip=? and ts>=? and ts<? and layer is ? and kind=? and port is ? and what=?',
                                  (e['ip'], m, m + 60, e.get('layer'), e['kind'], e.get('port'), what)).fetchone()
                if same[0] >= FOLD_AFTER:         # a flood: count it on a row already there
                    db.execute('update attacks set n=n+1 where key=?', (same[1],))
                else:
                    db.execute('insert into attacks (key, ts, ip, layer, kind, port, what, iso, country, city, n) values (?,?,?,?,?,?,?,?,?,?,1)',
                               (key, ts, e['ip'], e.get('layer'), e['kind'], e.get('port'), what, e.get('iso'), e.get('country'), e.get('city')))
            self.dirty = True
        self._run(put)

    def forget(self, keys):
        self._run(lambda db: db.executemany('delete from attacks where key=?', [(k,) for k in keys]))
        self.dirty = True
        self.top_cache = self.day_cache = self.site_cache = (0, None)

    def flush(self):
        if self.dirty:
            self.dirty = False
            self._run(lambda db: db.commit())
        if time.time() - self.rolled > 6 * 3600:
            self.rollup()

    def rollup(self, now=None, batch=50000):
        """Rows older than ROLL_DAYS become one per address, day (UTC) and attack. A big backlog goes in steps."""
        now = now or time.time()
        self.rolled = now
        cut = int(now - ROLL_DAYS * 86400)

        def roll(db):
            rows = db.execute("""select key, ts, ip, layer, kind, port, what, iso, country, city, n from attacks
                                 where ts < ? and key not like 'roll:%' order by ts limit ?""", (cut, batch)).fetchall()
            if not rows:
                return 0
            groups = {}
            for key, ts, ip, layer, kind, port, what, iso, country, city, n in rows:
                g = groups.setdefault((ts // 86400, ip, layer, kind, port, what), [ts, iso, country, city, 0, []])
                g[0] = min(g[0], ts); g[1] = g[1] or iso; g[2] = g[2] or country; g[3] = g[3] or city; g[4] += n; g[5].append(key)
            for (day, ip, layer, kind, port, what), (ts, iso, country, city, n, keys) in groups.items():
                rk = 'roll:%d:%s' % (day, hashlib.sha1(repr((ip, layer, kind, port, what)).encode()).hexdigest()[:16])
                db.execute('insert or ignore into attacks (key, ts, ip, layer, kind, port, what, iso, country, city, n) values (?,?,?,?,?,?,?,?,?,?,0)',
                           (rk, ts, ip, layer, kind, port, what, iso, country, city))
                db.execute('update attacks set n=n+?, ts=min(ts, ?) where key=?', (n, ts, rk))
                db.executemany('delete from attacks where key=?', [(k,) for k in keys])
            db.commit()
            return len(rows)
        done = self._run(roll, 0)
        if done:
            print('attacker history: rolled %d old rows into daily counts' % done, flush=True)
            self.top_cache = self.day_cache = self.site_cache = (0, None)
            if done >= batch:
                self.rolled = 0                   # more to do: next flush carries on
        return done

    def imported(self, name, mark=False):
        if mark:
            return self._run(lambda db: (db.execute('insert or ignore into files values (?)', (name,)), db.commit()))
        return self._run(lambda db: db.execute('select 1 from files where name=?', (name,)).fetchone() is not None, True)

    def overall(self):
        """Totals and the most persistent addresses; worked out at most every 30 seconds."""
        at, data = self.top_cache
        if data and time.time() - at < 30:
            return data

        def read(db):
            n, ips, since = db.execute('select coalesce(sum(n),0), count(distinct ip), min(ts) from attacks').fetchone()
            top = db.execute('select ip, sum(n) t, min(ts), max(ts), iso, country, city from attacks group by ip order by t desc, max(ts) desc limit 5').fetchall()
            return {'attacks': n, 'attackers': ips, 'since': since,
                    'top': [dict(zip(('ip', 'n', 'first', 'last', 'iso', 'country', 'city'), r), list=self.lists.label(r[0])) for r in top]}
        data = self._run(read)
        if data:
            self.top_cache = (time.time(), data)
        return data

    def attacker(self, ip):
        def read(db):
            n, first_ts, last_ts = db.execute('select coalesce(sum(n),0), min(ts), max(ts) from attacks where ip=?', (ip,)).fetchone()
            tried = db.execute('select layer, kind, port, what, sum(n) t from attacks where ip=? group by 1,2,3,4 order by t desc limit 60', (ip,)).fetchall()
            days = db.execute('select (? - ts) / 86400 d, sum(n) from attacks where ip=? group by d order by d limit 400', (int(time.time()), ip)).fetchall()
            return {'ip': ip, 'list': self.lists.label(ip), 'n': n, 'first': first_ts, 'last': last_ts, 'days': days,      # days: [days ago, attacks]
                    'tried': [dict(zip(('layer', 'kind', 'port', 'sig', 'n'), r)) for r in tried]}
        return self._run(read)

    def sites(self, now=None):
        """Addresses that keep coming back. A visit is a run of attacks with no pause longer than SITE_GAP; only the last
        SITE_DAYS count, so a launch site shrinks and disappears when its owner stays away. At most every 30 seconds."""
        at, data = self.site_cache
        now = now or time.time()
        if data is not None and 0 <= now - at < 30:
            return data

        def read(db):
            rows = db.execute("""
              select ip, sum(n) t, sum(gap is null or gap > ?) visits, min(ts), max(ts), sum(layer = 'edge'), max(iso), max(country), max(city)
              from (select *, ts - lag(ts) over (partition by ip order by ts) gap from attacks where ts > ? and ts <= ?)
              group by ip having visits >= 2 order by visits desc, t desc, max(ts) desc limit ?""",
                              (SITE_GAP, now - SITE_DAYS * 86400, now + 3600, SITE_MAX)).fetchall()
            return [dict(zip(('ip', 'n', 'visits', 'first', 'last', 'edge', 'iso', 'country', 'city'), r)) for r in rows]
        data = self._run(read)
        if data is not None:
            self.site_cache = (now, data)
        return data

    def recap(self, now=None):
        """Today so far and yesterday, by calendar day at home, plus a week of daily totals; worked out at most every 30 seconds."""
        at, data = self.day_cache
        now = now or time.time()
        if data and 0 <= now - at < 30:
            return data
        day = datetime.datetime.fromtimestamp(now, HOME_TZ).date()
        edges = [midnight(day + datetime.timedelta(days=n)) for n in range(1 - RECAP_DAYS, 2)]      # local midnights, so clock changes are right

        def one(db, a, b):
            span_ = (a, b)
            n, ips, countries = db.execute("select coalesce(sum(n),0), count(distinct ip), count(distinct nullif(iso,'')) from attacks where ts>=? and ts<?", span_).fetchone()
            kinds = db.execute('select layer, kind, sum(n) from attacks where ts>=? and ts<? group by 1,2', span_).fetchall()
            top = db.execute('select ip, sum(n) t, iso, country, city from attacks where ts>=? and ts<? group by ip order by t desc, max(ts) desc limit 1', span_).fetchone()
            place = db.execute("select iso, country, sum(n) t from attacks where ts>=? and ts<? and iso<>'' group by iso order by t desc, max(ts) desc limit 1", span_).fetchone()
            busy = db.execute('select (ts-?)/3600 h, sum(n) t from attacks where ts>=? and ts<? group by h order by t desc, h limit 1', (a, a, b)).fetchone()
            edge = sum(c for layer, kind, c in kinds if layer == 'edge')
            who = collections.Counter((self.lists.label(i) or {'cat': 'none'})['cat'] for i, in
                                      db.execute('select distinct ip from attacks where ts>=? and ts<? limit 5000', span_))
            return {'lists': dict(who), 'start': a, 'n': n, 'ips': ips, 'countries': countries, 'edge': edge, 'home': n - edge,
                    'breaches': sum(c for layer, kind, c in kinds if kind == 'critical' and layer != 'edge'),
                    'stopped': edge + sum(c for layer, kind, c in kinds if kind == 'blocked' and layer != 'edge'),
                    'top': dict(zip(('ip', 'n', 'iso', 'country', 'city'), top)) if top else None,
                    'from': dict(zip(('iso', 'country', 'n'), place)) if place else None,
                    'busiest': {'ts': a + busy[0] * 3600, 'n': busy[1]} if busy else None}

        def read(db):
            since = db.execute('select min(ts) from attacks').fetchone()[0]
            days = [{'start': a, 'n': db.execute('select coalesce(sum(n),0) from attacks where ts>=? and ts<?', (a, b)).fetchone()[0]
                     if since is not None and b > since else None} for a, b in zip(edges, edges[1:])]   # None: before the record began
            return {'today': one(db, *edges[-2:]), 'yesterday': one(db, *edges[-3:-1]), 'days': days}
        data = self._run(read)
        if data:
            self.day_cache = (now, data)
        return data


def midnight(day):
    return int(datetime.datetime(day.year, day.month, day.day, tzinfo=HOME_TZ).timestamp())


def counts_as_attack(e):
    """Stricter than the map, because this is kept for good and puts a name to an attacker."""
    if e.get('dir') == 'out' or e.get('kind') == 'neighbor':
        return False
    if str(e.get('host') or '').lower() == 'test.golden-dome':      # made up by our own Cloudflare feed test
        return False
    if e['kind'] == 'critical' or e.get('layer') == 'edge':
        return True
    if str(e.get('sig') or '').startswith('ET INFO') or (e['kind'] == 'alert' and (e.get('level') or 0) < 6):
        return False                          # notices, which also name ordinary servers
    ip = clean_ip(e['ip'])
    return not any(ip in net for net in NOT_ATTACKERS if net.version == ip.version)


def is_late_reply(alert):
    """A packet the router dropped that answers a connection made from here, such as a web server still talking after the
    connection was closed or forgotten in a router restart. It carries ACK or RST, which a first knock never does, and is
    aimed at a high port like the ones our own programs use. Not an attack. It stays in Wazuh's logs."""
    if 'gd_router' not in alert.get('rule', {}).get('groups', []):
        return False
    log = str(alert.get('full_log') or '')
    to, came = re.search(r' DPT=(\d{1,5}) ', log), re.search(r' SPT=(\d{1,5}) ', log)
    if not to or not came or int(to[1]) < 32768:
        return False
    if ' PROTO=TCP ' in log:
        return re.search(r' (ACK|RST) ', log) is not None
    return ' PROTO=UDP ' in log and came[1] in ('53', '123', '443')      # name lookups, clock, web over UDP


REPLIES_DONE = 'late replies removed'


def drop_late_replies(store):
    """Once: take the late replies recorded before they were recognised out of the attacker history."""
    if store.history.imported(REPLIES_DONE):
        return
    keys, base = [], os.path.dirname(ALERTS)
    for path in glob.glob(os.path.join(base, '2*', '*', 'ossec-alerts-*.json*')) + [ALERTS]:
        if path.endswith('.sum') or not path.endswith(('.json', '.gz')):
            continue
        try:
            with (gzip.open if path.endswith('.gz') else open)(path, 'rb') as f:
                for line in f:
                    if b'"gd_router"' in line:
                        try:
                            a = json.loads(line)
                        except ValueError:
                            continue
                        if is_late_reply(a) and alert_key(a, 'home'):
                            keys.append(alert_key(a, 'home'))
        except (OSError, EOFError, zlib.error) as e:
            print('late replies: could not read all of', path, repr(e), flush=True)
    store.history.forget(keys)
    store.history.flush()
    store.history.imported(REPLIES_DONE, mark=True)
    print('late replies taken out of the attacker history:', len(keys), flush=True)


def import_archives(store):
    """Once per archived day: put Wazuh's older alerts into the attacker history. A day missed while the map was off
    is picked up at the next start."""
    drop_late_replies(store)
    for path in sorted(glob.glob(os.path.join(os.path.dirname(ALERTS), '2*', '*', 'ossec-alerts-*.json.gz'))):
        name = os.path.relpath(path, os.path.dirname(ALERTS)).replace(os.sep, '/')
        if store.history.imported(name):
            continue
        n = 0
        try:
            with gzip.open(path, 'rb') as f:
                for line in f:
                    ev = read_line(line, store)
                    if ev:
                        store.history.add(ev, ev.pop('key'))
                        n += 1
                        if n % 500 == 0:
                            store.history.flush()
            store.history.flush()
            store.history.imported(name, mark=True)
            print('attacker history: %s, %d attacks' % (name, n), flush=True)
        except (OSError, EOFError, zlib.error) as e:
            store.history.flush()
            print('attacker history: could not read all of', name, repr(e), flush=True)


# ---------------------------------------------------------------- event store
class Store:
    def __init__(self, geo, history=None):
        self.geo = geo
        self.history = history
        self.lock = threading.Lock()
        self.events = collections.deque(maxlen=MAX_EVENTS)
        self.seq = 0
        self.drills = collections.deque(maxlen=50)     # (address, time) of our own tests
        self.cache = {}
        self.started = time.time()
        self.lines_seen = 0
        self.home = self._home()

    def _home(self):
        fixed = os.environ.get('GD_HOME_LATLON', '')       # e.g. "39.739,-104.990" pins home exactly
        if fixed:
            try:
                lat, lon = (float(x) for x in fixed.split(','))
                return {'lat': lat, 'lon': lon, 'label': HOME_LABEL}
            except ValueError:
                pass
        loc = self.locate(HOME_IP) if HOME_IP else None
        if loc:
            return {'lat': round(loc['lat'], 1), 'lon': round(loc['lon'], 1), 'label': HOME_LABEL}
        return {'lat': HOME_FALLBACK[0], 'lon': HOME_FALLBACK[1], 'label': HOME_LABEL}

    def locate(self, ip):
        if ip in self.cache:
            return self.cache[ip]
        res = None
        try:
            rec = self.geo.lookup(ip) if self.geo else None
            if rec and 'location' in rec:
                names = lambda o: (o or {}).get('names', {}).get('en', '')
                res = {
                    'lat': rec['location'].get('latitude'),
                    'lon': rec['location'].get('longitude'),
                    'country': names(rec.get('country') or rec.get('registered_country')),
                    'iso': (rec.get('country') or rec.get('registered_country') or {}).get('iso_code', ''),
                    'city': names(rec.get('city')),
                }
                if res['lat'] is None:
                    res = None
        except Exception:
            res = None
        if len(self.cache) > 50000:
            self.cache.clear()
        self.cache[ip] = res
        return res

    def add(self, ev):
        key = ev.pop('key', None)
        if self.history:
            self.history.add(ev, key)         # first, so the card can ask for it as soon as the map shows it
        with self.lock:
            ray = ev.pop('ray', None)
            if ray:                       # Cloudflare events are unique per Ray ID: never draw one twice
                if not hasattr(self, 'rays'):
                    self.rays, self.ray_order = set(), collections.deque()
                if ray in self.rays:
                    return
                self.rays.add(ray); self.ray_order.append(ray)
                if len(self.ray_order) > 20000:
                    self.rays.discard(self.ray_order.popleft())
            self.seq += 1
            ev['seq'] = self.seq
            if is_drill(ev):
                self.drills.append((ev['ip'], ev['ts']))
            self.events.append(ev)

    def old_drill(self, e, now):
        """A test that is no longer live, or a side alert the same test connection set off (same address, same moment).
        A serious alert is only ever hidden by its own drill name, never for being near one."""
        if now - e['ts'] <= DRILL_SHOW_S or e.get('layer') != 'home':
            return False
        return is_drill(e) or (e['kind'] != 'critical' and any(
            e['ip'] == ip and abs(e['ts'] - ts) <= 5 for ip, ts in self.drills))

    def since(self, seq, limit=400):
        with self.lock:
            now = time.time()
            new = [e for e in self.events if e['seq'] > seq and not self.old_drill(e, now)]
            last = self.seq
        return new[-limit:], last

    def stats(self):
        cutoff = time.time() - 86400
        now = time.time()
        with self.lock:
            recent = [e for e in self.events if e['ts'] >= cutoff and not self.old_drill(e, now)]
            last = {}
            for e in reversed(self.events):
                if self.old_drill(e, now):
                    continue
                last.setdefault(e.get('layer', 'home'), e['ts'])
                if len(last) == 2:
                    break
        out = self._summary(recent, max(last.values()) if last else None)
        out['by_layer'] = {
            lay: self._summary([e for e in recent if e.get('layer', 'home') == lay], last.get(lay))
            for lay in ('home', 'edge')
        }
        return out

    def _summary(self, recent, last_ts):
        countries, ports, kinds, ips = collections.Counter(), collections.Counter(), collections.Counter(), set()
        hosts = collections.Counter()
        for e in recent:
            countries[(e['iso'], e['country'])] += 1
            if e.get('port'):
                ports[e['port']] += 1
            if e.get('host'):
                hosts[e['host']] += 1
            kinds[e['kind']] += 1
            ips.add(e['ip'])
        return {
            'events_24h': len(recent),
            'unique_ips_24h': len(ips),
            'countries_24h': len(countries),
            'top_countries': [{'iso': k[0], 'country': k[1], 'n': n} for k, n in countries.most_common(8)],
            'top_ports': [{'port': p, 'n': n} for p, n in ports.most_common(8)],
            'top_hosts': [{'host': h, 'n': n} for h, n in hosts.most_common(8)],
            'kinds': dict(kinds),
            'last_event_ts': last_ts,
            'lines_seen': self.lines_seen,
        }


def is_drill(e):
    """One of our own tests. Only the name of a local Suricata rule can match: for Cloudflare events the text holds
    the visitor's path, so those are never treated as drills."""
    return e.get('layer') == 'home' and str(e.get('sig') or '').startswith(DRILL_SIG)


def dig(d, path):
    cur = d
    for k in path.split('.'):
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur if cur not in ('', None) else None


def first(d, *paths):
    for p in paths:
        v = dig(d, p)
        if v is not None:
            return v
    return None


def clean_ip(v):
    if not isinstance(v, str):
        return None
    v = v.strip()
    if v.startswith('::ffff:'):
        v = v[7:]
    try:
        return ipaddress.ip_address(v)
    except ValueError:
        return None


UPSTREAM_GATEWAY = os.environ.get('GD_UPSTREAM_GW', '')
EDGE_IGNORE_IPS = set(_env_list('GD_HOME_IP'))
EDGE_IGNORE_ACTIONS = {'allow', 'skip', 'log', 'link_maze_injected'}


def to_event(alert, store):
    src = clean_ip(first(alert, 'data.srcip', 'data.src_ip', 'data.win.eventdata.ipAddress',
                         'data.win.eventdata.sourceAddress'))
    dst = clean_ip(first(alert, 'data.dstip', 'data.dest_ip'))
    direction = 'in'
    rule = alert.get('rule', {})
    groups = rule.get('groups', [])
    if 'golden_dome_defend' in groups:
        return None              # our own block, shown as a defense and never as a new attack
    if rule.get('id') == '100402':   # PC program connecting out on port 4444
        src = clean_ip(first(alert, 'data.win.eventdata.sourceIp'))
        dst = clean_ip(first(alert, 'data.win.eventdata.destinationIp'))
    if is_late_reply(alert):
        return None
    level = int(rule.get('level', 0) or 0)
    if 'gd_neighbor' in groups and str(src) == UPSTREAM_GATEWAY and \
            str(first(alert, 'data.dstport', 'data.dest_port')) in ('137', '138'):
        return None              # upstream gateway's routine NetBIOS name lookups: harmless background noise
    if 'gd_neighbor' in groups and src is not None:
        # device on the shared upstream network: drawn from a marker just west of home
        ip = src
        loc = {'lat': store.home['lat'] + 3.0, 'lon': store.home['lon'] - 9.0,
               'country': 'Shared upstream network', 'iso': 'LAN', 'city': ''}
    else:
        if src is not None and src.is_global:
            ip = src
        elif dst is not None and dst.is_global and src is not None and not src.is_global:
            ip, direction = dst, 'out'   # e.g. Suricata alert on a connection from home to a flagged host
        else:
            return None
        loc = store.locate(str(ip))
        if not loc:
            return None
    layer = 'home'
    if 'gd_cloudflare' in groups and (
            str(ip) in EDGE_IGNORE_IPS or first(alert, 'data.cf_action') in EDGE_IGNORE_ACTIONS):
        return None              # home's own traffic / Cloudflare decoy-link injection: not attacks
    if 'gd_cloudflare' in groups:
        layer, kind = 'edge', 'edge'     # stopped by Cloudflare; never reached home
    elif 'gd_neighbor' in groups:
        kind = 'neighbor'
    elif 'gd_router' in groups:
        kind = 'blocked'
    elif 'suricata' in groups or 'ids' in groups:
        kind = 'ids'
    elif 'authentication_failed' in groups or 'authentication_failures' in groups:
        kind = 'auth'
    else:
        kind = 'alert'
    if kind == 'ids' and level < 6:
        return None              # Suricata severity-3 'INFO' notices (e.g. apt traffic) are not attacks
    if 'gd_mirror' in groups:
        kind = 'ids'             # whole-network sensor: alert only, it never blocks, so never drawn as a breach
    elif level >= 12:
        kind = 'critical'
    port = first(alert, 'data.dstport', 'data.dest_port') if direction == 'in' else \
        first(alert, 'data.dest_port', 'data.dstport')
    try:
        port = int(port) if port is not None else None
    except (TypeError, ValueError):
        port = None
    ts = alert.get('timestamp', '')
    try:
        t = calendar.timegm(time.strptime(ts[:19], '%Y-%m-%dT%H:%M:%S'))  # Wazuh timestamps are UTC
    except ValueError:
        t = time.time()
    sig = first(alert, 'data.alert.signature')
    if layer == 'edge':
        try:   # when Cloudflare saw it, not when the poller fetched it (matters for backfill and replay)
            t = calendar.timegm(time.strptime(str(first(alert, 'data.cf_time'))[:19], '%Y-%m-%dT%H:%M:%S'))
        except ValueError:
            pass
        port = None
        action = str(first(alert, 'data.cf_action') or 'block').replace('_', ' ')
        target = (first(alert, 'data.cf_host') or '') + (first(alert, 'data.cf_path') or '')
        sig = f'{action} · {target}'[:90] if level < 12 else rule.get('description', '')
    return {
        'ts': t,
        'ip': str(ip),
        'dir': direction,
        'lat': loc['lat'], 'lon': loc['lon'],
        'country': loc['country'], 'iso': loc['iso'], 'city': loc['city'],
        'port': port,
        'proto': first(alert, 'data.protocol', 'data.proto'),
        'sig': sig,
        'layer': layer,
        'host': first(alert, 'data.cf_host') if layer == 'edge' else None,
        'ray': first(alert, 'data.cf_ray') if layer == 'edge' else None,
        'rule': rule.get('id'), 'level': level,
        'desc': plain_desc(rule.get('id'), rule.get('description', '')) if level >= 12 else rule.get('description', ''),
        'agent': dig(alert, 'agent.name'),
        'kind': kind,
        'key': alert_key(alert, layer),
    }


def alert_key(alert, layer):
    ray = first(alert, 'data.cf_ray') if layer == 'edge' else None
    if ray:
        return 'ray:%s' % ray             # Cloudflare's own number: the same request can reach Wazuh twice
    return '%s:%s' % (alert['id'], dig(alert, 'rule.id')) if alert.get('id') else None


def take_line(line, store, oldest=0):
    """One line of alerts.json: add it to the map if it is an attack (and not older than `oldest`)."""
    store.lines_seen += 1
    ev = read_line(line, store)
    if ev and ev['ts'] >= oldest:
        store.add(ev)


def read_line(line, store):
    if b'"srcip"' not in line and b'"src_ip"' not in line and b'"ipAddress"' not in line \
            and b'"dest_ip"' not in line and b'"sourceAddress"' not in line \
            and b'"id":"100402"' not in line:
        return None
    try:
        return to_event(json.loads(line), store)
    except (ValueError, KeyError, TypeError):
        return None


def load_yesterday(store, now=None):
    """alerts.json starts over at midnight (UTC on monitor-vm), so at startup also read what Wazuh archived for
    yesterday. Otherwise a restart would leave the map with only part of its 24 hours."""
    now = now or time.time()
    day = time.localtime(now - 86400)
    base = os.path.join(os.path.dirname(ALERTS), time.strftime('%Y', day), calendar.month_abbr[day.tm_mon],
                        'ossec-alerts-%02d.json' % day.tm_mday)
    for path, opener in ((base + '.gz', gzip.open), (base, open)):
        try:
            # just after midnight alerts.json can still be yesterday's file (a hard link): follow() reads that one
            if os.path.exists(ALERTS) and os.path.samefile(path, ALERTS):
                return
            with opener(path, 'rb') as f:
                for line in f:
                    take_line(line, store, now - 86400)
            print('loaded yesterday from', path, flush=True)
            return
        except FileNotFoundError:
            continue
        except (OSError, EOFError, zlib.error) as e:       # unreadable or cut short: keep what was read and carry on
            print('yesterday\'s alerts incomplete:', path, repr(e), flush=True)
            return


def follow(store):
    """Tail alerts.json; survive Wazuh's daily rotation."""
    f, inode, first_open = None, None, True
    buf = b''
    while True:
        try:
            st = os.stat(ALERTS)
            if f is None or st.st_ino != inode or st.st_size < f.tell():
                if f:
                    f.close()
                f = open(ALERTS, 'rb')
                inode = st.st_ino
                if first_open:
                    start = max(0, st.st_size - BACKFILL_BYTES)
                    f.seek(start)
                    if start:
                        f.readline()       # drop the partial first line
                    first_open = False
                buf = b''
            chunk = f.read(1 << 20)
            if not chunk:
                if store.history:
                    store.history.flush()
                time.sleep(1)
                continue
            buf += chunk
            *lines, buf = buf.split(b'\n')
            for line in lines:
                take_line(line, store)
            if store.history:
                store.history.flush()
        except FileNotFoundError:
            time.sleep(2)
        except Exception as e:  # keep the feed alive no matter what
            print('follow error:', repr(e), flush=True)
            time.sleep(2)


# Plain names for serious alerts; the same list as in wazuh/custom-golden-dome-pushover (a test keeps them equal).
# The phone script adds details such as the program's name; these are for the breach banner and for older notifications.
PLAIN = {
    '100301': 'Repeated wrong passwords on your PC',
    '100303': 'Account added to a powerful Windows group',
    '100304': 'Windows security log was erased',
    '100305': 'New Windows service installed',
    '100307': 'Someone signed in to your PC by Remote Desktop',
    '100310': 'Someone is guessing SSH passwords',
    '100313': 'Someone signed in to Proxmox',
    '100314': 'Someone signed in to Proxmox',
    '100316': 'Repeated wrong passwords on Proxmox',
    '100320': 'Serious network alert',
    '100391': 'Serious alert from the whole-network sensor',
    '100392': 'Network alert from the whole-network sensor',
    '100385': 'The monitor disk is running low', '100386': 'Monitor disk nearly full, archive paused',
    '100335': 'An upstream device is scanning your router',
    '100341': 'Surge of attacks on your websites',
    '100344': 'A device at home is scanning another',
    '100350': 'An always-on machine stopped reporting',
    '100351': 'Monitoring was stopped on an always-on machine',
    '100445': 'Sysmon settings were changed on your PC',
    '100302': 'Windows account created or turned on',
    '92213': 'A program file was saved in a risky folder',
    '92058': 'A Windows compatibility fix was run',
    '61618': 'svchost.exe started in an unusual way',
    '40101': 'A built-in server account was used',
    '61632': 'smss.exe started in an unusual way',
    '61634': 'A taskhost program started in an unusual way',
    '61638': 'dllhost.exe started in an unusual way',
    '61640': 'explorer.exe started in an unusual way',
}


def plain_desc(rule_id, desc):
    return PLAIN.get(str(rule_id)) or desc


_push_cache = {'key': None, 'items': []}


def recent_pushes(store):
    """Last few phone notifications Golden Dome sent (newest first). Re-read only when the file changes."""
    try:
        st = os.stat(PUSHES)
    except OSError:
        return []
    key = (st.st_ino, st.st_size, st.st_mtime)
    if key == _push_cache['key']:
        return _push_cache['items']
    items = []
    try:
        with open(PUSHES, 'rb') as f:
            f.seek(max(0, st.st_size - 64 * 1024))
            for line in f.read().splitlines()[-PUSH_KEEP * 3:]:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(e, dict) or 'ts' not in e:
                    continue
                item = {k: e.get(k) for k in ('ts', 'kind', 'desc', 'rule', 'level', 'host', 'src', 'site', 'sig', 'backfill')}
                if not e.get('plain'):
                    item['desc'] = plain_desc(item['rule'], item['desc'])
                loc = store.locate(e['src']) if e.get('src') else None
                item['iso'] = loc['iso'] if loc else ''
                items.append(item)
    except OSError:
        return _push_cache['items']
    items = sorted(items, key=lambda e: e['ts'], reverse=True)[:PUSH_KEEP]
    _push_cache.update(key=key, items=items)
    return items


def defense(store):
    """Automatic blocking: state (on, fault, off), the blocks the router confirmed, and recent failures."""
    try:
        with open(DEFENSE, 'rb') as f:
            d = json.load(f)
        now = time.time()
        if now - d['at'] > 120:
            return {'state': 'off', 'active': [], 'failed': []}
        active = []
        for b in d['active']:
            if b['expires'] > now:
                loc = store.locate(b['ip']) or {}
                active.append(dict({k: b.get(k) for k in ('ip', 'expires', 'since', 'took', 'desc')},
                                   **{k: loc.get(k) for k in ('lat', 'lon', 'iso', 'country', 'city')}))
        return {'state': 'on' if d['router_ok'] else 'fault', 'active': active, 'failed': d.get('failed', [])}
    except (OSError, ValueError, KeyError, TypeError):
        return {'state': 'off', 'active': [], 'failed': []}


# ---------------------------------------------------------------- health lights
HOST_REPORT = os.environ.get('GD_HOST_REPORT', '/run/gd-health/host.json')      # from gd-health-lights on the Proxmox host
AGENT_DB = os.environ.get('GD_AGENT_DB', '/var/ossec/queue/db/global.db')        # Wazuh's list of agents (only read)
AGENTS = {'pc': os.environ.get('GD_PC_AGENT', 'WORKSTATION'), 'proxmox': os.environ.get('GD_PROXMOX_AGENT', 'golden-dome'),
          'pi': os.environ.get('GD_PI_AGENT', 'pi')}
STALE_S = 240                             # no report from the host for this long: say so instead of showing old news
LIGHTS = (('internet', 'INTERNET'), ('router', 'ROUTER'), ('proxmox', os.environ.get('GD_HOST_LABEL', 'PROXMOX')), ('monitor', 'MONITOR'),
          ('ids', 'SENSORS'), ('backup', 'BACKUP'), ('pi', 'PI'), ('pc', 'PC'))


def span(s):
    return '%d MIN' % (s // 60) if s < 5400 else '%d HOURS' % round(s / 3600) if s < 172800 else '%d DAYS' % round(s / 86400)


def agent_status(path=None):
    """Seconds since each computer last reported to Wazuh, or None if that list can't be read right now."""
    try:
        db = sqlite3.connect('file:%s?mode=ro' % urllib.parse.quote(path or AGENT_DB), uri=True, timeout=2)
        try:
            rows = db.execute('select name, connection_status, last_keepalive from agent').fetchall()
        finally:
            db.close()
        return {name: (status == 'active', int(seen or 0)) for name, status, seen in rows}
    except (sqlite3.Error, ValueError):
        return None


DISK_STATE, DISK_WATCH, DISK_LOW_GB = '/var/lib/gd-diskguard/state.json', '/var/ossec', 20      # gd-diskguard (storage/)


def judge(host, agents, router_ok, alerts_age, manager_up, now, store=None):
    """Turn the raw checks into lights: ok, warn (look at it), down (broken), off (switched off, which is fine), none (not known)."""
    host = host if isinstance(host, dict) and isinstance(host.get('at'), (int, float)) else None
    old = host is None or now - host['at'] > STALE_S
    h = {} if old else host
    out = {}

    def agent(key):                       # True, False or None (not known)
        if agents is None:
            return None
        return agents.get(AGENTS[key], (False, 0))[0]

    def put(key, state, note=''):
        out[key] = (state, note)

    def number(k):
        return h[k] if isinstance(h.get(k), (int, float)) and not isinstance(h.get(k), bool) else None

    put('internet', *(('none', 'NOT KNOWN') if 'internet' not in h else ('ok', '') if h['internet'] else ('down', 'NO CONNECTION')))

    if h.get('router') is False:
        put('router', 'down', 'NOT ANSWERING')
    elif router_ok is False:
        put('router', 'warn', 'BLOCKING NOT AVAILABLE')
    elif h.get('router') or router_ok:
        put('router', 'ok')
    else:
        put('router', 'none', 'NOT KNOWN')

    off = set(h.get('off') or []) if isinstance(h.get('off'), list) else set()   # parts this home has not set up

    disk = number('disk')
    if old and agent('proxmox') is False:
        put('proxmox', 'down', 'NOT REPORTING')
    elif old:
        put('proxmox', 'warn', 'HEALTH REPORT MISSING')
    elif disk is not None and disk >= 85:
        put('proxmox', 'warn', 'DISK %d%% FULL' % disk)
    elif agent('proxmox') is False:
        put('proxmox', 'warn', 'SECURITY AGENT OFFLINE')
    else:
        put('proxmox', 'ok')

    if not manager_up:
        put('monitor', 'down', 'WAZUH NOT RUNNING')
    elif alerts_age is None or alerts_age > 3600:
        put('monitor', 'warn', 'NO NEW ALERT DATA' + (' FOR ' + span(alerts_age) if alerts_age else ''))
    elif store and store.get('paused'):
        put('monitor', 'warn', 'DISK NEARLY FULL · EVENT ARCHIVE PAUSED')
    elif store and isinstance(store.get('free_gb'), (int, float)) and store['free_gb'] < DISK_LOW_GB:
        put('monitor', 'warn', 'DISK LOW · %d GB FREE' % store['free_gb'])
    else:
        put('monitor', 'ok')

    quiet = number('ids_age')
    if 'ids' in off:
        put('ids', 'off', 'NOT SET UP')
    elif 'ids' not in h:
        put('ids', 'none', 'NOT KNOWN')
    elif not h['ids']:
        put('ids', 'down', 'SURICATA NOT RUNNING')
    elif quiet is None or quiet > 600:
        put('ids', 'warn', 'SEEING NO TRAFFIC')
    else:
        put('ids', 'ok')

    last = number('backup_age')
    if 'backup' in off:
        put('backup', 'off', 'NOT SET UP')
    elif old:
        put('backup', 'none', 'NOT KNOWN')
    elif last is None:
        put('backup', 'down', 'NO BACKUP FOUND')
    else:                                 # made every night at 3:30
        put('backup', 'ok' if last <= 30 * 3600 else 'warn' if last <= 54 * 3600 else 'down', 'LAST ONE %s AGO' % span(last))

    seen = agent('pi')
    if 'pi' in off and not seen:
        put('pi', 'off', 'NOT SET UP')
    elif h.get('pi') is False:
        put('pi', 'down', 'NOT ANSWERING')
    elif h.get('kuma') is False:
        put('pi', 'warn', 'UPTIME KUMA NOT ANSWERING')
    elif seen is False:
        put('pi', 'warn', 'SECURITY AGENT OFFLINE')
    elif h.get('pi') or seen:
        put('pi', 'ok')
    else:
        put('pi', 'none', 'NOT KNOWN')

    on = agent('pc')
    put('pc', *(('none', 'NOT KNOWN') if on is None else ('ok', '') if on else ('off', 'SWITCHED OFF OR AWAY')))
    return [{'id': k, 'name': name, 'state': out[k][0], 'note': out[k][1]} for k, name in LIGHTS]


_health = {'at': 0, 'lights': []}
_health_lock = threading.Lock()


def health():
    """The lights, worked out at most every 10 seconds however many screens are watching."""
    with _health_lock:
        now = time.time()
        if now - _health['at'] < 10:
            return _health['lights']
        try:
            with open(HOST_REPORT, 'rb') as f:
                host = json.loads(f.read(4096))
        except (OSError, ValueError):
            host = None
        try:
            with open(DEFENSE, 'rb') as f:
                d = json.load(f)
            router_ok = bool(d['router_ok']) if now - d['at'] < 120 else None
        except (OSError, ValueError, KeyError, TypeError):
            router_ok = None
        try:
            alerts_age = max(0, now - os.stat(ALERTS).st_mtime)
        except OSError:
            alerts_age = None
        try:
            socket.create_connection(('127.0.0.1', 1514), timeout=2).close()
            manager_up = True
        except OSError:
            manager_up = False
        try:
            with open(DISK_STATE, 'rb') as f:
                disk = json.loads(f.read(4096))
        except (OSError, ValueError):
            disk = {}
        try:
            disk['free_gb'] = shutil.disk_usage(DISK_WATCH).free / 1e9      # measured here too, in case the guard stopped
        except (OSError, TypeError):
            disk = None
        _health.update(at=now, lights=judge(host, agent_status(), router_ok, alerts_age, manager_up, now, disk))
        return _health['lights']


# ---------------------------------------------------------------- real clouds and space weather
def sites(store):
    """Repeat attackers with a place on the map, most visits first."""
    out = []
    for s in (store.history.sites() if store.history else None) or []:
        loc = store.locate(s['ip'])
        if loc:
            out.append(dict(s, home=s['n'] - s['edge'], lat=loc['lat'], lon=loc['lon']))
    return out


TRAFFIC_LINES = 12


def traffic(store):
    """Our own internet traffic in the last minute, per country. Addresses stay on the server: the page gets countries and amounts only."""
    none, now = {'at': 0, 'lines': []}, time.time()
    try:
        with open(TRAFFIC, 'rb') as f:
            d = json.loads(f.read(20000))
        at, hosts = d['at'], d['hosts'][:80]
        if type(at) is not int or not now - 120 < at < now + 60:
            return none
        by = {}
        for ip, i, o in hosts:
            if type(i) is not int or type(o) is not int or i < 0 or o < 0 or clean_ip(ip) is None:
                continue
            loc = store.locate(str(clean_ip(ip)))
            if not loc or not loc['iso']:
                continue
            c = by.setdefault(loc['iso'], {'iso': loc['iso'], 'country': loc['country'], 'in': 0, 'out': 0, 'most': -1})
            c['in'] += i; c['out'] += o
            near = abs(loc['lat'] - store.home['lat']) < 3 and abs(loc['lon'] - store.home['lon']) < 4
            rank = (i + o) * (1e-9 if near else 1)       # a line to a server next door can't be seen: prefer one further away
            if rank > c['most']:             # the line goes to the place in that country with the most traffic
                c.update(most=rank, lat=round(loc['lat']), lon=round(loc['lon']))
        lines = sorted(by.values(), key=lambda c: -(c['in'] + c['out']))[:TRAFFIC_LINES]
        return {'at': at, 'lines': [{k: c[k] for k in ('iso', 'country', 'lat', 'lon', 'in', 'out')} for c in lines]}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return none


DEV_SITE = re.compile(r'^(?=.{4,80}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')
DEV_HOME = ipaddress.ip_network(os.environ.get('GD_LAN', '192.168.1.0/24'))


def devices(store):
    """Each home device's last 24 hours (gd_devsum.py), checked again here. The page gets names, sites, countries and numbers;
    the addresses behind the countries stay on the server. Phone alerts are matched to a device by its name."""
    out = {'at': 0, 'old': True, 'learning': False, 'devices': []}
    n = lambda v, top=1 << 44: v if type(v) is int and 0 <= v < top else 0
    site = lambda v: v if isinstance(v, str) and DEV_SITE.match(v) and not v.replace('.', '').isdigit() else ''
    try:
        with open(DEVSUM, 'rb') as f:
            d = json.loads(f.read(400_000))
        at, now = d['at'], time.time()
        if type(at) is not int or at > now + 60:
            return out
        day = [p for p in recent_pushes(store) if isinstance(p.get('ts'), (int, float)) and p['ts'] > now - 86400]
        devs = []
        for x in d['devices'][:24]:
            ip = clean_ip(x['ip'])
            if ip is None or ip not in DEV_HOME or type(x['hours']) is not list or len(x['hours']) != 24:
                continue
            name = re.sub(r'[^A-Za-z0-9 ._-]', '', str(x['name']))[:32].strip() or str(ip)
            top = []
            for t in x['top'][:12]:
                ipt = clean_ip(t['ip']) if t['ip'] else None
                what = site(t['what']) or (str(clean_ip(t['what'])) if clean_ip(t['what']) else '')
                if what:
                    loc = store.locate(what) if not site(what) else (store.locate(str(ipt)) if ipt else None)
                    top.append({'what': what, 'port': n(t['port'], 65536), 'in': n(t['in']), 'out': n(t['out']), 'n': n(t['n']),
                                'new': t['new'] is True, 'iso': loc['iso'] if loc else ''})
            by = {}
            for dip, b in x['dests'][:40]:
                loc = store.locate(str(clean_ip(dip))) if clean_ip(dip) else None
                if loc and loc['iso']:
                    c = by.setdefault(loc['iso'], {'iso': loc['iso'], 'country': loc['country'], 'b': 0})
                    c['b'] += n(b)
            hits = [p for p in day if str(p.get('host') or '').lower() == name.lower()]
            devs.append({'ip': str(ip), 'name': name, 'in': n(x['in']), 'out': n(x['out']), 'n': n(x['n']), 'hours': [n(h) for h in x['hours']],
                         'top': top, 'new': [s for s in map(site, x['new'][:10]) if s], 'new_n': n(x['new_n'], 100000),
                         'countries': sorted(by.values(), key=lambda c: -c['b'])[:6],
                         'alerts': len(hits), 'alert': hits[0]['desc'] if hits else ''})
        return {'at': at, 'old': now - at > 900, 'learning': d.get('learning') is True, 'devices': devs}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return out


SKY_PICTURES = {'/sky/clouds.png': ('clouds.png', 2048, 1024, 4_000_000), '/sky/aurora.png': ('aurora.png', 360, 181, 200_000), '/sky/snow.png': ('snow.png', 2048, 1024, 4_000_000),
             '/sky/rain.png': ('rain.png', 2048, 1024, 4_000_000)}


def sky():
    """Times and the K index from gd_sky.py, checked again here: only plain numbers in range are passed on."""
    try:
        with open(os.path.join(SKY, 'sky.json'), 'rb') as f:
            d = json.loads(f.read(4096))
    except (OSError, ValueError, RecursionError):
        d = {}
    out, now = {'now': time.time()}, time.time()
    for k in ('clouds', 'aurora', 'kp_at'):
        v = d.get(k) if isinstance(d, dict) else None
        if type(v) is int and now - 30 * 86400 < v < now + 86400:
            out[k] = v
    v = d.get('kp') if isinstance(d, dict) else None
    if type(v) in (int, float) and 0 <= v <= 9:
        out['kp'] = v
    v = d.get('station') if isinstance(d, dict) else None               # the space station's orbit, see ORBIT in gd_sky.py
    if isinstance(v, list) and len(v) == len(STATION) and all(type(x) in (int, float) and lo <= x <= hi for x, (lo, hi) in zip(v[1:], STATION[1:])) \
            and type(v[0]) in (int, float) and now - 7 * 86400 < v[0] < now + 86400:
        out['station'] = v
    try:
        with open(os.path.join(SKY, 'snow.json'), 'rb') as f:        # snow and sea ice, from gd_snow.py
            v = json.loads(f.read(1000))['north']
        if type(v) is int and now - 30 * 86400 < v < now + 86400:
            out['snow'] = v
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    try:
        with open(os.path.join(SKY, 'rain.json'), 'rb') as f:        # rain in the clouds, from gd_rain.py: [time of those clouds, when made]
            d = json.loads(f.read(5000))
        v = [d['clouds'], d['made']]
        if all(type(x) is int and now - 2 * 86400 < x < now + 86400 for x in v):
            out['rain'] = v
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    bolts = lightning(now)
    if bolts:
        out['lightning'] = bolts
    return out


def lightning(now):
    """Where gd_lightning.py found storms, checked again: {'at': time, 'cells': [[lat, lon, strength], ...]} or None."""
    try:
        with open(os.path.join(SKY, 'lightning.json'), 'rb') as f:
            d = json.loads(f.read(60000))
        at, cells = d['at'], d['cells']
        if type(at) is not int or not now - LIGHTNING_MAX_AGE < at < now + 600 or not isinstance(cells, list) or len(cells) > 1000:
            return None
        for lat, lon, n in cells:
            if not (type(lat) in (int, float) and type(lon) in (int, float) and type(n) is int and -90 <= lat <= 90 and -180 <= lon <= 180 and 1 <= n <= 99):
                return None
        return {'at': at, 'cells': cells}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def sky_picture(path):
    """A gray PNG of exactly the expected size, or None."""
    name, w, h, limit = SKY_PICTURES[path]
    try:
        with open(os.path.join(SKY, name), 'rb') as f:
            body = f.read(limit + 1)
    except OSError:
        return None
    head = b'\x89PNG\r\n\x1a\n' + struct.pack('>I4sIIBBBBB', 13, b'IHDR', w, h, 8, 0, 0, 0, 0)
    return body if len(body) <= limit and body.startswith(head) else None


# ---------------------------------------------------------------- HTTP
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; connect-src 'self'; worker-src 'self' blob:; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
         '.css': 'text/css; charset=utf-8', '.jpg': 'image/jpeg', '.png': 'image/png',
         '.svg': 'image/svg+xml', '.ico': 'image/x-icon'}


FXSTAT = {}           # latest graphics report per viewer IP: quality level, fps, slowest frame, GPU
FXSTAT_LOCK = threading.Lock()


def note_fxstat(ip, q):
    def num(k, lo, hi):
        try:
            return max(lo, min(hi, int(float(q.get(k, [''])[0]))))
        except ValueError:
            return None
    fx = num('fx', 0, 2)
    if fx is None:
        return
    gpu = re.sub(r'[^A-Za-z0-9 ()._,/:+-]', '', q.get('gpu', [''])[0])[:120]
    with FXSTAT_LOCK:
        FXSTAT[ip] = {'fx': fx, 'fps': num('fps', 0, 1000), 'worst_ms': num('worst', 0, 100000),
                      'gpu': gpu, 'at': int(time.time())}
        if len(FXSTAT) > 32:   # keep only the most recent viewers
            for old in sorted(FXSTAT, key=lambda k: FXSTAT[k]['at'])[:len(FXSTAT) - 32]:
                del FXSTAT[old]


def make_handler(store):
    root = os.path.realpath(STATIC)

    class H(http.server.BaseHTTPRequestHandler):
        server_version = 'gd-attackmap'
        sys_version = ''

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype, cache='no-store'):
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', cache)
            self.send_header('Content-Security-Policy', CSP)
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            if u.path == '/api/events':
                q = urllib.parse.parse_qs(u.query)
                try:
                    since = int(q.get('since', ['0'])[0])
                except ValueError:
                    since = 0
                note_fxstat(self.client_address[0], q)
                evs, last = store.since(since, 400 if since else 1500)
                body = json.dumps({'home': store.home, 'events': evs, 'seq': last,
                                   'stats': store.stats(), 'pushes': recent_pushes(store), 'defense': defense(store), 'health': health(), 'now': time.time()},
                                  separators=(',', ':')).encode()
                return self._send(200, body, 'application/json')
            if u.path == '/api/history':       # one attacker's whole record (?ip=), or the overall totals
                q = urllib.parse.parse_qs(u.query)
                ip = clean_ip(q['ip'][0]) if 'ip' in q else None
                if 'ip' in q and ip is None:
                    return self._send(400, b'bad address', 'text/plain')
                h = store.history
                body = json.dumps({'all': h.overall() if h else None, 'one': h.attacker(str(ip)) if h and ip else None},
                                  separators=(',', ':')).encode()
                return self._send(200, body, 'application/json')
            if u.path == '/api/recap':         # today so far, yesterday and the last week, in numbers
                h = store.history
                body = json.dumps({'recap': h.recap() if h else None}, separators=(',', ':')).encode()
                return self._send(200, body, 'application/json')
            if u.path == '/api/sites':         # repeat attackers, for their launch sites
                return self._send(200, json.dumps({'sites': sites(store)}, separators=(',', ':')).encode(), 'application/json')
            if u.path == '/api/devices':
                if self.client_address[0] in DEVICES_DENY:
                    return self._send(403, b'not on this screen', 'text/plain')
                return self._send(200, json.dumps(devices(store), separators=(',', ':')).encode(), 'application/json')
            if u.path == '/api/traffic':
                return self._send(200, json.dumps(traffic(store), separators=(',', ':')).encode(), 'application/json')
            if u.path == '/api/sky':
                return self._send(200, json.dumps(sky(), separators=(',', ':')).encode(), 'application/json')
            if u.path in SKY_PICTURES:
                body = sky_picture(u.path)
                return self._send(200, body, 'image/png') if body else self._send(404, b'not found', 'text/plain')
            if u.path == '/api/fxstat':
                with FXSTAT_LOCK:
                    body = json.dumps(FXSTAT, indent=1).encode()
                return self._send(200, body, 'application/json')
            if u.path == '/healthz':
                return self._send(200, b'ok', 'text/plain')
            rel = 'index.html' if u.path in ('/', '') else u.path.lstrip('/')
            if rel.startswith('static/'):
                rel = rel[len('static/'):]
            full = os.path.realpath(os.path.join(root, rel))
            if not full.startswith(root + os.sep) or not os.path.isfile(full):
                return self._send(404, b'not found', 'text/plain')
            ext = os.path.splitext(full)[1].lower()
            with open(full, 'rb') as fh:
                body = fh.read()
            cache = 'no-cache' if ext in ('.html', '.js', '.css') else 'max-age=86400'
            return self._send(200, body, TYPES.get(ext, 'application/octet-stream'), cache)

    return H


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    geo = None
    for path in (MMDB, MMDB_FALLBACK):
        try:
            geo = MMDB_Reader(path)
            print('GeoIP database loaded:', path, geo.meta.get('database_type'), 'built',
                  time.strftime('%Y-%m-%d', time.gmtime(geo.meta.get('build_epoch', 0))), flush=True)
            break
        except Exception as e:
            print('GeoIP database unavailable:', path, repr(e), flush=True)
    store = Store(geo, History(HISTORY))
    load_yesterday(store)
    threading.Thread(target=import_archives, args=(store,), daemon=True).start()
    threading.Thread(target=follow, args=(store,), daemon=True).start()
    srv = Server((BIND, PORT), make_handler(store))
    print('serving on %s:%d' % (BIND, PORT), flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
