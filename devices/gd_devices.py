#!/usr/bin/env python3
"""Golden Dome: note which home device is behind each internet connection, to go with Zeek's records. Standard library only.

Zeek sees the traffic after the router has put its own address on it. The router knows the device, so this keeps one
connection open to it (a key that can only run gd-conns there), checks every line strictly and writes it down. Log only:
no alerts, nothing sent anywhere. One file an hour in /var/log/gd-devices, packed, deleted after 14 days. Look things up with gd-who.
"""
import gzip
import ipaddress
import json
import os
import re
import select
import shutil
import subprocess
import sys
import time

LOG = os.environ.get('GD_DEVICES', '/var/log/gd-devices')
KEEP, MOST = 14 * 86400, 1_000_000_000            # seconds, bytes
QUIET = 100                                       # seconds without a word before the connection counts as lost
# fixed addresses, not in the router's list: GD_DEVICE_NAMES=192.168.1.101=proxmox,192.168.1.102=monitor
NAMES = {'router': 'Router', **dict(p.split('=', 1) for p in os.environ.get('GD_DEVICE_NAMES', '').split(',') if '=' in p)}
HOME = ipaddress.ip_network(os.environ.get('GD_LAN', '192.168.1.0/24'))
GUEST = ipaddress.ip_network(os.environ.get('GD_GUEST_LAN') or '192.168.2.0/24')     # guest Wi-Fi: never recorded (the router's own DHCP and DNS replies to guests showed up)
SSH = ['ssh', '-T', '-F', 'none', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=/etc/gd-devices/known_hosts',
       '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=3',
       '-i', os.environ.get('CREDENTIALS_DIRECTORY', '/etc/gd-devices') + '/key', 'root@' + os.environ.get('GD_ROUTER', '192.168.1.2')]


def parse(line):
    """One line from the router -> ('C', record) or ('N', address, name), or None for anything unexpected."""
    w = line.split(' ')
    try:
        if w[0] == 'C' and len(w) == 7 and w[1] in ('tcp', 'udp') and w[6] in ('out', 'in'):
            if w[2] != 'router' and ipaddress.IPv4Address(w[2]) not in HOME:
                return None
            if not re.fullmatch(r'\d{1,5} [\d.]{7,15} \d{1,5}', ' '.join(w[3:6]), re.A):
                return None
            if ipaddress.IPv4Address(w[4]) in GUEST:
                return None
            ports = int(w[3]), int(w[5])
            if max(ports) > 65535:
                return None
            return 'C', {'proto': w[1], 'device': w[2], 'port': ports[0], 'remote': str(ipaddress.IPv4Address(w[4])), 'rport': ports[1], 'dir': w[6]}
        if w[0] == 'N' and len(w) == 3 and ipaddress.IPv4Address(w[1]) in HOME and re.fullmatch(r'[A-Za-z0-9._-]{1,40}', w[2]):
            return 'N', w[1], w[2]
    except ValueError:
        pass
    return None


def tidy(now=None):
    """Pack finished hours, delete what is too old, then the oldest until it fits."""
    now, files = now or time.time(), []
    this = name_for(now)
    for f in sorted(os.listdir(LOG)):
        if not re.fullmatch(r'devices\.\d{4}-\d\d-\d\d-\d\d\.log(\.gz)?', f) or f == this:
            continue
        p = os.path.join(LOG, f)
        if f.endswith('.log'):
            at = os.stat(p).st_mtime
            with open(p, 'rb') as a, gzip.open(p + '.part', 'wb') as b:
                shutil.copyfileobj(a, b)
            os.replace(p + '.part', p + '.gz'); os.utime(p + '.gz', (at, at)); os.remove(p); p += '.gz'
        files.append((os.stat(p).st_mtime, os.stat(p).st_size, p))
    size = sum(f[1] for f in files)
    for at, n, p in sorted(files):
        if at < now - KEEP or size > MOST:
            os.remove(p); size -= n


def name_for(t):
    return time.strftime('devices.%Y-%m-%d-%H.log', time.gmtime(t))


class Book:
    """Writes the records; at most 300 a second on average, so a misbehaving router cannot fill the disk."""
    def __init__(self):
        self.names, self.file, self.hour, self.allowed, self.at, self.skipped = dict(NAMES), None, None, 3000.0, time.time(), 0

    def take(self, line, now=None):
        now = now or time.time()
        got = parse(line)
        if got is None:
            return
        if got[0] == 'N':
            if got[1] not in NAMES and (got[1] in self.names or len(self.names) < 300):
                self.names[got[1]] = got[2]
            return
        self.allowed, self.at = min(3000.0, self.allowed + max(0, now - self.at) * 300), now
        if self.allowed < 1:
            self.skipped += 1
            return
        self.allowed -= 1
        if name_for(now) != self.hour:
            if self.file:
                self.file.close()
            self.hour = name_for(now)
            self.file = open(os.path.join(LOG, self.hour), 'a', encoding='utf-8')
            tidy(now)
        r = got[1]
        self.file.write(json.dumps({'ts': round(now, 2), **r, 'name': self.names.get(r['device'], '')}) + '\n')

    def flush(self):
        if self.file:
            self.file.flush()


def listen(book):
    p = subprocess.Popen(SSH, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    rest, heard, fd = b'', time.time(), p.stdout.fileno()
    try:
        while True:
            if not select.select([fd], [], [], 10)[0]:
                if time.time() - heard > QUIET:
                    print('the router went quiet'); return
                continue
            block = os.read(fd, 65536)
            if not block:
                return
            heard = time.time()
            *lines, rest = (rest + block).split(b'\n')
            if len(rest) > 500:
                print('unexpected answer from the router'); return
            for l in lines:
                book.take(l.decode('ascii', 'replace'))
            book.flush()
    finally:
        p.kill(); p.wait()


def main():
    book = Book()
    tidy()
    while True:
        at = time.time()
        listen(book); book.flush()
        print('connection ended after %d s, %d records skipped so far' % (time.time() - at, book.skipped), flush=True)
        time.sleep(5 if time.time() - at > 600 else 30)


if __name__ == '__main__':
    sys.exit(main())
