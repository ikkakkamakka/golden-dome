#!/usr/bin/python3 -I
"""Golden Dome: a summary of each home device's internet use over the last 24 hours, for the threat map's DEVICES page.

  gd_devsum.py build   (gd-devsum.service, every 5 minutes) reads Zeek's and the router's records through gd-who's own code
                       and writes /run/gd-devsum/summary.json. No network, read-only except its own two folders.
  gd_devsum.py send    (gd-devsum-send.service, right after) checks that file again and hands it to the monitoring VM
                       through the guest agent, as gd_traffic_send.py does.

Only the main network (GD_LAN) is summarised: the guest network is left out completely.
Site names come from strangers (they are what a device asked for), so only plain host names survive; everything else is numbers.
A site counts as new when this device has not used it in the 14 days before (first run: learned from the last 14 days)."""
import collections
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

WHO = os.environ.get('GD_WHO_PATH', '/usr/local/sbin/gd-who')
STATE = os.environ.get('GD_DEVSUM_STATE', '/var/lib/gd-devsum/seen.json')
OUT = os.environ.get('GD_DEVSUM_OUT', '/run/gd-devsum/summary.json')
VM, TARGET = '100', '/run/gd-devsum/summary.json'
HOME_NET = ipaddress.ip_network(os.environ.get('GD_LAN', '192.168.1.0/24'))
HOURS, LEARN_DAYS, FORGET_DAYS, NEW_AFTER_DAYS = 24, 14, 30, 3
MAX_DEVICES, MAX_TOP, MAX_DESTS, MAX_NEW = 24, 12, 40, 10
MAX_BYTES = 1 << 44
SITE = re.compile(r'^(?=.{4,80}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')
SHORT_SLD = {'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'ne', 'or'}


def clean_site(s):
    s = str(s or '').strip().lower().rstrip('.')
    return s if SITE.match(s) and not s.replace('.', '').isdigit() else ''


def clean_name(s):
    return re.sub(r'[^A-Za-z0-9 ._-]', '', str(s or ''))[:32].strip()


def base(site):
    """googlevideo.com for rr1---sn-x.googlevideo.com; bbc.co.uk for www.bbc.co.uk."""
    p = site.split('.')
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in SHORT_SLD:
        return '.'.join(p[-3:])
    return '.'.join(p[-2:])


def public(ip):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    return str(a) if a.version == 4 and a.is_global else None


def home(ip):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    return str(a) if a in HOME_NET else None


def num(v, top=MAX_BYTES):
    return v if type(v) is int and 0 <= v < top else 0


def summarize(rows, now, seen, since):
    """rows: (time, device, name, remote, port, site, bytes in, bytes out) as gd-who's load() gives them.
    seen: {'device|site': [first, last]}, updated here. since: the time the learning started."""
    devs = {}
    start = now - HOURS * 3600
    for ts, dev, name, remote, port, site, inn, out in rows:
        dev = home(dev)
        if not dev or not isinstance(ts, (int, float)) or not start <= ts <= now + 60:
            continue
        inn, out, port = num(inn), num(out), num(port, 65536)
        site = clean_site(site)
        d = devs.setdefault(dev, {'name': '', 'in': 0, 'out': 0, 'n': 0, 'hours': [0] * HOURS, 'top': {}, 'dests': collections.Counter()})
        d['name'] = clean_name(name) or d['name']
        d['in'] += inn; d['out'] += out; d['n'] += 1
        d['hours'][min(HOURS - 1, max(0, int((ts - start) // 3600)))] += inn + out
        ip = public(remote)
        what = base(site) if site else ip
        if not what:
            continue
        t = d['top'].setdefault(what, {'what': what, 'site': bool(site), 'ip': ip or '', 'port': port, 'in': 0, 'out': 0, 'n': 0, 'big': -1})
        t['in'] += inn; t['out'] += out; t['n'] += 1
        if inn + out > t['big']:
            t.update(big=inn + out, port=port, ip=ip or t['ip'])      # the address of its biggest connection: only for the country flag
        if ip:
            d['dests'][ip] += inn + out
        if site:
            k = dev + '|' + what
            s = seen.setdefault(k, [ts, ts])
            s[0], s[1] = min(s[0], ts), max(s[1], ts)
    out = []
    for dev, d in devs.items():
        top = sorted(d['top'].values(), key=lambda t: -(t['in'] + t['out']))
        new = sorted({t['what'] for t in top if t['site'] and is_new(seen.get(dev + '|' + t['what']), now, since)})
        out.append({'ip': dev, 'name': d['name'] or dev, 'in': d['in'], 'out': d['out'], 'n': d['n'], 'hours': d['hours'],
                    'top': [{k: t[k] for k in ('what', 'ip', 'port', 'in', 'out', 'n')} | {'new': t['what'] in new} for t in top[:MAX_TOP]],
                    'new': new[:MAX_NEW], 'new_n': len(new), 'dests': [[ip, b] for ip, b in d['dests'].most_common(MAX_DESTS)]})
    out.sort(key=lambda d: -(d['in'] + d['out']))
    return {'at': int(now), 'hours': HOURS, 'learning': now - since < NEW_AFTER_DAYS * 86400, 'devices': out[:MAX_DEVICES]}


def learn(rows, seen):
    """Note when each device first and last used each site, without summarising (the first run's 14 days)."""
    for ts, dev, name, remote, port, site, inn, out in rows:
        dev, site = home(dev), clean_site(site)
        if dev and site and isinstance(ts, (int, float)):
            s = seen.setdefault(dev + '|' + base(site), [ts, ts])
            s[0], s[1] = min(s[0], ts), max(s[1], ts)


def is_new(s, now, since):
    return bool(s) and s[0] >= now - HOURS * 3600 and s[0] - since >= NEW_AFTER_DAYS * 86400


def check(d, now):
    """The summary rebuilt from checked parts only (used before sending, and the map does the same again)."""
    at = d['at']
    if type(at) is not int or not now - 900 < at < now + 60:
        raise ValueError('old')
    devs = []
    for x in d['devices'][:MAX_DEVICES]:
        ip = home(x['ip'])
        hours = x['hours']
        if not ip or type(hours) is not list or len(hours) != HOURS:
            continue
        top = []
        for t in x['top'][:MAX_TOP]:
            what = clean_site(t['what']) or public(t['what'])
            if what:
                top.append({'what': what, 'ip': public(t['ip']) or '', 'port': num(t['port'], 65536), 'in': num(t['in']),
                            'out': num(t['out']), 'n': num(t['n']), 'new': t['new'] is True})
        devs.append({'ip': ip, 'name': clean_name(x['name']) or ip, 'in': num(x['in']), 'out': num(x['out']), 'n': num(x['n']),
                     'hours': [num(h) for h in hours], 'top': top, 'new': [s for s in map(clean_site, x['new'][:MAX_NEW]) if s],
                     'new_n': num(x['new_n'], 100000),
                     'dests': [[public(ip2), num(b)] for ip2, b in x['dests'][:MAX_DESTS] if public(ip2)]})
    return {'at': at, 'hours': HOURS, 'learning': d.get('learning') is True, 'devices': devs}


def load_who():
    spec = importlib.util.spec_from_loader('gd_who', importlib.machinery.SourceFileLoader('gd_who', WHO))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write(path, data, mode=0o640):
    tmp = path + '.new'
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode), 'w') as f:
        json.dump(data, f, separators=(',', ':'))
    os.replace(tmp, path)


def build():
    now = time.time()
    try:
        with open(STATE) as f:
            st = json.load(f)
        seen, since = st['seen'], st['since']
        first = False
    except (OSError, ValueError, KeyError, TypeError):
        seen, since, first = {}, now - LEARN_DAYS * 86400, True
    who = load_who()
    if first:                                   # learn what each device normally uses from the records already kept
        learn(who.load(since), seen)
        since = min([v[0] for v in seen.values()] + [now])     # learning starts at the oldest record there really is
    rows = list(who.load(now - HOURS * 3600))
    data = check(summarize(rows, now, seen, since), now)
    seen = {k: v for k, v in seen.items() if v[1] >= now - FORGET_DAYS * 86400}
    write(STATE, {'since': since, 'seen': seen}, 0o600)
    write(OUT, data)


def send():
    try:
        with open(os.open(OUT, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as f:
            data = check(json.loads(f.read(400_000)), time.time())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return                                   # nothing fresh: the page says the summary is old
    folder = os.path.dirname(TARGET)
    r = subprocess.run(['qm', 'guest', 'exec', VM, '--pass-stdin', '1', '--timeout', '15', '--', 'sh', '-c',
                        f'install -d -o root -g gdmap -m 750 {folder} && umask 027 && cat > {TARGET}.new && chgrp gdmap {TARGET}.new && mv {TARGET}.new {TARGET}'],
                       input=json.dumps(data, separators=(',', ':')).encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=25)
    if r.returncode or json.loads(r.stdout or b'{}').get('exitcode') != 0:
        sys.exit('could not hand the device summary to the monitoring VM')


if __name__ == '__main__':
    {'build': build, 'send': send}[sys.argv[1] if len(sys.argv) > 1 else 'build']()
