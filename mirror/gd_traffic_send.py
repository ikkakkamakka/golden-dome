#!/usr/bin/python3 -I
"""Golden Dome: hands gd_traffic.py's one file to the monitoring VM through the guest agent (gd-traffic-send.timer).
gd_traffic.py reads packets from strangers, so its file is checked here and rebuilt from plain numbers and addresses only."""
import ipaddress
import json
import os
import subprocess
import sys
import time

SRC, VM, TARGET = '/run/gd-traffic/now.json', '100', '/run/gd-traffic/hosts.json'


def clean(raw, now):
    d = json.loads(raw)
    at = d['at']
    if type(at) is not int or not now - 60 < at < now + 60:
        raise ValueError('old')
    hosts = []
    for ip, i, o in d['hosts'][:80]:
        a = ipaddress.IPv4Address(ip if type(ip) is str else '')
        if a.is_global and type(i) is int and type(o) is int and 0 <= i < 1 << 40 and 0 <= o < 1 << 40:
            hosts.append([str(a), i, o])
    return {'at': at, 'hosts': hosts}


def main():
    try:
        with open(os.open(SRC, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as f:
            data = clean(f.read(20000), time.time())
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return                               # nothing new: the map hides the lines by itself after two minutes
    folder = os.path.dirname(TARGET)
    r = subprocess.run(['qm', 'guest', 'exec', VM, '--pass-stdin', '1', '--timeout', '15', '--', 'sh', '-c',
                        f'install -d -o root -g gdmap -m 750 {folder} && umask 027 && cat > {TARGET}.new && chgrp gdmap {TARGET}.new && mv {TARGET}.new {TARGET}'],
                       input=json.dumps(data).encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=25)
    if r.returncode or json.loads(r.stdout or b'{}').get('exitcode') != 0:
        sys.exit('could not hand the traffic amounts to the monitoring VM')


if __name__ == '__main__':
    main()
