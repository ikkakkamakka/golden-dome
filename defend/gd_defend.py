#!/usr/bin/env python3
"""Golden Dome active defense: when a serious alert names an outside address, block it at the router for 1 hour.

Follows Wazuh's alerts.json, picks the outside address from a few high-confidence rules, and asks the router's
/usr/sbin/gd-block to block it over SSH with a key that can run only that script. Every result goes to
actions.json, which Wazuh turns into phone alerts. The blocks really active on the router go to active.json for
the threat map. Home devices are never blocked. Off switch: systemctl stop gd-defend.

Standard library only.   gd_defend.py            run as a service
                         gd_defend.py --replay F...   show what past alert files would have blocked (blocks nothing)
"""
import calendar
import gzip
import ipaddress
import json
import os
import socket
import subprocess
import sys
import time

ALERTS = os.environ.get('GD_ALERTS', '/var/ossec/logs/alerts/alerts.json')
ACTIONS = os.environ.get('GD_ACTIONS', '/var/log/gd-defend/actions.json')
ACTIVE = os.environ.get('GD_ACTIVE', '/run/gd-defend/active.json')
ROUTER = os.environ.get('GD_ROUTER', '192.168.1.2')
ROUTER_PORT = os.environ.get('GD_ROUTER_PORT', '22')
CONF = os.environ.get('GD_CONF', '/etc/gd-defend')

HOLD_S = 3600          # fixed by the router script; used here for bookkeeping
MAX_PER_HOUR = 10
MAX_ACTIVE = 50
MAX_AGE_S = 300        # never act on an alert older than this
RETRY_S = 60           # after a failure, wait this long before trying the same address again
SYNC_S = 60            # while something is blocked, how often to ask the router what is still active

VPN_NOTE = 'If a VPN is on, the PC can still reach this address.'
# rule id -> where the attacker's address is
TRIGGERS = {
    '100320': ('data.src_ip', 'data.dest_ip'),                  # high-severity Suricata alert: the outside end
    '100310': ('data.srcip',),                                  # SSH password guessing
    '100301': ('data.win.eventdata.ipAddress',),                # repeated Windows sign-in failures
    '100316': ('data.srcip',),                                  # repeated Proxmox login failures
    '100402': ('data.win.eventdata.destinationIp',),            # PC program connecting out on port 4444
}
HINTS = [('"id":"%s"' % r).encode() for r in TRIGGERS]

def _env_list(name):                     # comma- or space-separated setting from golden-dome.env
    return os.environ.get(name, '').replace(',', ' ').split()


# Same list as in /usr/sbin/gd-block, which checks again. Private and reserved ranges are caught by is_global.
NEVER = [ipaddress.ip_network(n) for n in (
    *_env_list('GD_HOME_IP'), *_env_list('GD_ISP_DNS'),
    '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '8.8.8.8', '8.8.4.4', '100.64.0.0/10', '224.0.0.0/3',
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2001::/32', '2002::/16', '2001:4860:4860::/48', '2620:fe::/48', '2400:cb00::/32', '2606:4700::/32',
    '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32')]


def dig(d, path):
    for k in path.split('.'):
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def clean_ip(v):
    if not isinstance(v, str):
        return None
    try:
        ip = ipaddress.ip_address(v.strip())
    except ValueError:
        return None
    return getattr(ip, 'ipv4_mapped', None) or ip


def outside(ip):
    return ip is not None and ip.is_global and not ip.is_multicast


def target(alert):
    """The one outside address this alert points at, or None (home devices, unclear, or not a trigger)."""
    paths = TRIGGERS.get(str(dig(alert, 'rule.id')))
    if not paths:
        return None
    found = {ip for ip in (clean_ip(dig(alert, p)) for p in paths) if outside(ip)}
    return found.pop() if len(found) == 1 else None


def protected(ip, extra=()):
    return ip in extra or any(ip.version == n.version and ip in n for n in NEVER)


def alert_time(alert):
    ts = str(alert.get('timestamp', ''))
    try:
        t = calendar.timegm(time.strptime(ts[:19], '%Y-%m-%dT%H:%M:%S'))       # Wazuh timestamps are UTC
        return t + (float('0' + ts[19:23]) if ts[19:20] == '.' else 0)
    except ValueError:
        return None


class Pushover:
    """Pushover's current addresses, so the phone alerts can never be cut off."""
    def __init__(self):
        self.ips, self.at = set(), 0

    def get(self, now):
        if now - self.at > 1800:
            self.at = now
            try:
                new = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo('api.pushover.net', 443)}
                self.ips = (self.ips | new) if len(self.ips) < 200 else new
            except (OSError, ValueError):
                pass
        return self.ips


def ask_router(*words):
    """Run one gd-block command on an OpenWrt router. Returns (ok, text). Kept for scripts that call it directly."""
    import gd_router
    return gd_router.OpenWrt(ROUTER, ROUTER_PORT, CONF, subprocess.run).ask(*words)


def parse_list(text, now):
    """Output of 'gd-block list' -> {address: expiry time}."""
    active = {}
    for line in text.splitlines():
        for item in json.loads(line).get('nftables', []):
            for el in (item.get('set') or {}).get('elem', []):
                el = el.get('elem', {}) if isinstance(el, dict) else {}
                if 'val' in el:
                    active[str(ipaddress.ip_address(el['val']))] = now + float(el.get('expires', HOLD_S))
    return active


class Defender:
    def __init__(self, ask=ask_router, write=None, now=time.time, never=None):
        self.ask, self.write, self.now = ask, write or (lambda entry: None), now
        self.never = never or Pushover().get
        self.active = {}         # address -> {'expires', 'since', 'rule', 'desc'} confirmed by the router
        self.recent = []         # times of new blocks in the last hour
        self.quiet = {}          # address -> do not act or log again before this time
        self.limit_until = 0
        self.failed = {}         # address -> time of the last failed block, for the threat map

    def log(self, outcome, ip, alert, **more):
        rule = alert.get('rule', {})
        entry = {'gd_defend': 'action', 'outcome': outcome, 'srcip': str(ip), 'trigger': str(rule.get('id')),
                 'reason': str(rule.get('description', ''))[:160], 'host': str(dig(alert, 'agent.name') or ''),
                 'ts': round(self.now(), 1)}
        if outcome in ('failed', 'limit'):
            self.failed[str(ip)] = self.now()
        else:
            self.failed.pop(str(ip), None)
        entry.update({k: v for k, v in more.items() if v is not None})
        self.write(entry)
        return outcome

    def handle(self, alert):
        ip = target(alert)
        if ip is None:
            return None
        now, key = self.now(), str(ip)
        at = alert_time(alert)
        if at is None or now - at > MAX_AGE_S:
            return None
        self.active = {k: v for k, v in self.active.items() if v['expires'] > now}
        if key in self.active or self.quiet.get(key, 0) > now:
            return None
        self.quiet = {k: t for k, t in self.quiet.items() if t > now}
        if protected(ip, self.never(now)):
            self.quiet[key] = now + HOLD_S
            return self.log('refused', ip, alert, note='Address is on the never-block list.')
        self.recent = [t for t in self.recent if now - t < 3600]
        if len(self.recent) >= MAX_PER_HOUR or len(self.active) >= MAX_ACTIVE:
            if now < self.limit_until:
                return None
            self.limit_until = now + 3600
            return self.log('limit', ip, alert, note='Too many blocks in a short time. Automatic blocking is paused.')
        ok, text = self.ask('add', key)
        if not ok and not text.startswith(('refused', 'error')):
            ok, text = self.ask('add', key)                 # one more try if the router did not answer
        done = self.now()
        if ok and text.startswith('dryrun'):               # no router control: record it, block nothing
            self.quiet[key] = now + HOLD_S
            return self.log('watched', ip, alert, note='Would have blocked it, but there is no router to tell (GD_ROUTER_TYPE=none).')
        if ok and text.startswith('ok'):
            rule = alert.get('rule', {})
            self.recent.append(now)
            self.active[key] = {'expires': done + HOLD_S, 'since': done, 'rule': str(rule.get('id')),
                                'desc': str(rule.get('description', ''))[:160], 'took': round(max(0, done - at), 1)}
            return self.log('blocked', ip, alert, response_s=round(max(0, done - at), 1), expires=round(done + HOLD_S),
                            note=VPN_NOTE if rule.get('id') == '100402' else None)
        if text.startswith('refused'):
            self.quiet[key] = now + HOLD_S
            return self.log('refused', ip, alert, note='The router refused: never-block list.')
        self.quiet[key] = done + RETRY_S
        return self.log('failed', ip, alert, note=text[:100])

    def sync(self):
        """Make our list match what the router really has (expired, or unblocked by hand)."""
        ok, text = self.ask('list')
        if not ok:
            return False
        try:
            real = parse_list(text, self.now())
        except (ValueError, AttributeError, TypeError):
            return False
        self.active = {ip: dict(self.active.get(ip, {'since': None, 'rule': None, 'desc': '', 'took': None}), expires=exp)
                       for ip, exp in real.items()}
        return True


def write_action(entry):
    with open(ACTIONS, 'a') as f:
        f.write(json.dumps(entry, separators=(',', ':')) + '\n')
    print(entry['outcome'], entry['srcip'], 'rule', entry['trigger'], entry.get('note', ''), flush=True)


def publish(defender, router_ok):
    now = time.time()
    defender.failed = {k: t for k, t in defender.failed.items() if now - t < 900}
    body = json.dumps({'at': now, 'router_ok': router_ok, 'failed': list(defender.failed),
                       'active': [dict(v, ip=k) for k, v in defender.active.items()]}, separators=(',', ':'))
    tmp = ACTIVE + '.tmp'
    with open(tmp, 'w') as f:
        f.write(body)
    os.chmod(tmp, 0o644)                                     # the threat map runs as another user
    os.replace(tmp, ACTIVE)


class Tail:
    """Read new lines of a file, starting at its end, across Wazuh's daily rotation."""
    def __init__(self, path):
        self.path, self.f, self.inode, self.buf, self.first = path, None, None, b'', True

    def lines(self):
        if self.f is None and not self._open():
            return []
        chunk = self.f.read(1 << 20)
        if not chunk:
            try:
                st = os.stat(self.path)
                if st.st_ino != self.inode or st.st_size < self.f.tell():
                    self.f.close()
                    self.f = None
            except OSError:
                pass
            return []
        *lines, self.buf = (self.buf + chunk).split(b'\n')
        return lines

    def _open(self):
        try:
            self.f = open(self.path, 'rb')
        except OSError:
            return False
        self.inode, self.buf = os.fstat(self.f.fileno()).st_ino, b''
        if self.first:
            self.f.seek(0, 2)
        self.first = False
        return True


def parse(line):
    if not any(h in line for h in HINTS):
        return None
    try:
        a = json.loads(line)
    except ValueError:
        return None
    return a if isinstance(a, dict) else None


def replay(files):
    n, lines = 0, 0
    for name in files:
        with (gzip.open if name.endswith('.gz') else open)(name, 'rb') as f:
            for line in f:
                lines += 1
                a = parse(line.rstrip(b'\n'))
                ip = target(a) if a else None
                if ip:
                    n += 1
                    print(a.get('timestamp'), a['rule']['id'], ip, 'NEVER-BLOCK' if protected(ip) else 'WOULD BLOCK', a['rule'].get('description'))
    print(lines, 'alerts,', n, 'with an address to act on')


def main():
    if sys.argv[1:2] == ['--replay']:
        return replay(sys.argv[2:])
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import gd_router
    router = gd_router.backend()
    d, tail = Defender(ask=router.ask, write=write_action), Tail(ALERTS)
    tail.lines()                                             # opens the file at its end
    sync = d.sync if router.controls else (lambda: None)     # no router: the map shows the router light as unknown
    router_ok = sync()
    publish(d, router_ok)
    print('active defense ready; router', router.name, 'reachable' if router_ok else 'not reachable' if router.controls else '(watch only)', flush=True)
    synced = beat = time.time()
    while True:
        try:
            lines = tail.lines()
            for line in lines:
                a = parse(line)
                result = d.handle(a) if a else None
                if result:
                    if result in ('blocked', 'failed') and router.controls:
                        router_ok = result == 'blocked'
                    publish(d, router_ok)
            now = time.time()
            if now - synced > (SYNC_S if d.active or not router_ok else 900):
                synced, router_ok = now, sync()
                publish(d, router_ok)
            elif now - beat > 20:
                beat = now
                publish(d, router_ok)
            if not lines:
                time.sleep(0.5)
        except Exception as e:                               # keep defending no matter what
            print('error:', repr(e), flush=True)
            time.sleep(2)


if __name__ == '__main__':
    main()
