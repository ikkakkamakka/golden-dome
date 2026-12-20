#!/usr/bin/env python3
"""Golden Dome network check: does the network still match /etc/golden-dome/golden-dome.env?

Runs every 15 minutes (gd-netcheck.timer). Compares the router (default gateway), the home network, this machine's
address and, if GD_HOME_IP is set, your public IP with the saved settings. When one of them changes it writes ONE line
to /var/log/golden-dome/netcheck.json (Wazuh rule 100460 turns it into an alert); when they match again it writes one
"ok" line. It only reports: it never edits the settings, the never-block list or the router. Fix with: sudo ./setup.sh
"""
import ipaddress
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

LOG = Path(os.environ.get('GD_NETCHECK_LOG', '/var/log/golden-dome/netcheck.json'))
STATE = Path(os.environ.get('GD_NETCHECK_STATE', '/var/lib/gd-netcheck/last.json'))


def default_route(route_file='/proc/net/route'):
    try:
        for line in Path(route_file).read_text().splitlines()[1:]:
            f = line.split()
            if len(f) > 3 and f[1] == '00000000' and int(f[3], 16) & 2:
                return f[0], socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
    except (OSError, ValueError):
        pass
    return None, None


def interface_addrs(iface):
    """[(address, network), ...] of an interface (it may have more than one)."""
    try:
        r = subprocess.run(['ip', '-j', '-4', 'addr', 'show', 'dev', iface], capture_output=True, text=True, timeout=10)
        found = []
        for entry in json.loads(r.stdout or '[]'):
            for a in entry.get('addr_info', []):
                i = ipaddress.ip_interface('%s/%s' % (a['local'], a['prefixlen']))
                found.append((str(i.ip), str(i.network)))
        return found
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return []


def public_ip():
    """This network's public address as Cloudflare sees it, or None. Anything that is not a plain IP is ignored."""
    try:
        with urllib.request.urlopen('https://1.1.1.1/cdn-cgi/trace', timeout=8) as r:
            for line in r.read(2000).decode('ascii', 'replace').splitlines():
                if line.startswith('ip='):
                    return str(ipaddress.ip_address(line[3:].strip()))
    except (OSError, ValueError):
        pass
    return None


def observe(env, route=default_route, addrs=interface_addrs, public=public_ip):
    """What the network looks like now, for each setting that is filled in. None = could not tell (not a change)."""
    iface, gw = route()
    found = addrs(iface) if iface else []
    now = {}
    if env.get('GD_ROUTER'):
        now['router'] = (env['GD_ROUTER'], gw)
    if env.get('GD_LAN'):
        want = str(ipaddress.ip_network(env['GD_LAN'], strict=False))
        nets = [n for _, n in found]
        now['network'] = (want, want if want in nets else (nets[0] if nets else None))
    if env.get('GD_MONITOR_HOST'):
        ips = [a for a, _ in found]
        now['this machine'] = (env['GD_MONITOR_HOST'], env['GD_MONITOR_HOST'] if env['GD_MONITOR_HOST'] in ips else (ips[0] if ips else None))
    home = [x.strip() for x in env.get('GD_HOME_IP', '').split(',') if x.strip()]
    if home:
        seen = public()
        now['public IP'] = (','.join(home), None if seen is None else (','.join(home) if seen in home else seen))
    return now


def differences(now):
    return {k: {'was': want, 'now': got} for k, (want, got) in now.items() if got is not None and got != want}


def check(env, state_file=STATE, log_file=LOG, **probes):
    diff = differences(observe(env, **probes))
    try:
        last = json.loads(state_file.read_text())
    except (OSError, ValueError):
        last = {}
    if diff == last:
        return None                                  # nothing new: stay quiet (one line per change, not every 15 minutes)
    if diff:
        what = ', '.join('%s %s -> %s' % (k, v['was'], v['now']) for k, v in sorted(diff.items()))
        event = {'gd_net': 'changed', 'what': what, 'changes': diff, 'fix': 'sudo ./setup.sh (re-detects and asks you)'}
        if 'public IP' in diff:
            event['note'] = 'Your new public IP is NOT on the never-block list until you run setup again.'
    else:
        event = {'gd_net': 'ok', 'what': 'network matches the settings again'}
    event['ts'] = int(time.time())
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open('a') as f:
        f.write(json.dumps(event, sort_keys=True) + '\n')
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(diff))
    return event


def main():
    env = {k: v for k, v in os.environ.items() if k.startswith('GD_')}
    event = check(env)
    print(json.dumps(event) if event else 'no change')
    return 0


if __name__ == '__main__':
    sys.exit(main())
