#!/usr/bin/python3 -I
"""Golden Dome: how much traffic goes to and from each outside address, for the faint lines on the threat map.
Listens on gdmirror0 (a copy of the router's traffic) and reads packet headers only: addresses and sizes, never contents.
It keeps the last minute in memory and writes one small file, /run/gd-traffic/now.json. No history, no names, no network access."""
import collections
import ctypes
import ipaddress
import json
import os
import signal
import socket
import struct
import sys
import time

IFACE, OUT = 'gdmirror0', '/run/gd-traffic/now.json'
EVERY, KEEP = 10, 6                  # a new bucket every 10 s; six of them make the last minute
SAMPLE = 16                          # every new connection is seen; of all other packets one in 16 is enough to estimate the amount
TOP, MOST = 80, 20000                # addresses written out; addresses counted per bucket (a flood can't fill the memory)
SNAP = 64
AD = 0xfffff000                      # the kernel's extra facts about a packet (linux/filter.h)
LD_W, LD_H, LD_B, LDX_IP, LD_B_X, AND, JEQ, JSET, RET = 0x20, 0x28, 0x30, 0xb1, 0x50, 0x54, 0x15, 0x45, 0x06


def program():
    """Filter run in the kernel: IPv4 on the router's internet side (VLAN 2), new connections always, the rest sampled."""
    drop, take, sample = 18, 17, 14
    ops = [(LD_H, 12), (JEQ, 0x0800, None, drop), (LD_W, AD + 48), (JEQ, 0, drop, None), (LD_W, AD + 44), (AND, 0xfff), (JEQ, 2, None, drop),
           (LD_B, 23), (JEQ, 6, None, sample), (LD_H, 20), (JSET, 0x1fff, sample, None), (LDX_IP, 14), (LD_B_X, 27), (JSET, 0x02, take, sample),
           (LD_W, AD + 56), (AND, SAMPLE - 1), (JEQ, 0, None, drop), (RET, SNAP), (RET, 0)]
    out = b''
    for i, o in enumerate(ops):
        code, k, yes, no = (*o, None, None)[:4]
        out += struct.pack('HBBI', code, 0 if yes is None else yes - i - 1, 0 if no is None else no - i - 1, k)
    return out, len(ops)


def private(a):                      # a: four bytes
    return a[0] == 10 or a[0] == 127 or a[0] >= 224 or a[:2] == b'\xc0\xa8' or a[0] == 172 and 16 <= a[1] < 32 or a[0] == 100 and 64 <= a[1] < 128 or a[:2] == b'\xa9\xfe' or a[0] == 0


def count(pkt, into):
    """Add one packet to a bucket {address: [bytes in, bytes out]}."""
    if len(pkt) < 34 or pkt[12:14] != b'\x08\x00' or pkt[14] >> 4 != 4:
        return
    src, dst = pkt[26:30], pkt[30:34]
    inside = private(src)
    if inside == private(dst):       # router to router, or not ours
        return
    size = int.from_bytes(pkt[16:18], 'big') + 14
    flags = 14 + (pkt[14] & 15) * 4 + 13
    fresh = pkt[23] == 6 and not int.from_bytes(pkt[20:22], 'big') & 0x1fff and len(pkt) > flags and pkt[flags] & 0x02
    far = dst if inside else src
    row = into.get(far)
    if row is None:
        if len(into) >= MOST:
            return
        row = into[far] = [0, 0]
    row[1 if inside else 0] += size if fresh else size * SAMPLE


def report(buckets, now):
    total = {}
    for b in buckets:
        for a, (i, o) in b.items():
            t = total.setdefault(a, [0, 0]); t[0] += i; t[1] += o
    top = sorted(total.items(), key=lambda x: -sum(x[1]))[:TOP]
    return {'at': round(now), 'hosts': [[str(ipaddress.IPv4Address(a)), i, o] for a, (i, o) in top]}


def write(data, path=OUT):
    with open(path + '.new', 'w') as f:
        json.dump(data, f, separators=(',', ':'))
    os.replace(path + '.new', path)


def main():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)                  # 0: nothing arrives until the filter is in place
    code, n = program()
    buf = ctypes.create_string_buffer(code, len(code))
    s.setsockopt(socket.SOL_SOCKET, 26, struct.pack('HL', n, ctypes.addressof(buf)))       # SO_ATTACH_FILTER
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((IFACE, 0x0003))                                                  # ETH_P_ALL
    s.settimeout(1)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    buckets, due = collections.deque([{}], KEEP), time.monotonic() + EVERY
    while True:
        try:
            count(s.recv(SNAP), buckets[-1])
        except socket.timeout:
            pass
        if time.monotonic() >= due:
            write(report(buckets, time.time()))
            buckets.append({}); due = time.monotonic() + EVERY


if __name__ == '__main__':
    main()
