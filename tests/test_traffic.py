"""The traffic lines: counting packets, checking the file on its way to the map, and what the page may see."""
import json
import os
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / 'mirror'), str(ROOT / 'attackmap')]
import gd_traffic as t  # noqa: E402
import gd_traffic_send as send  # noqa: E402
import gd_attackmap as gd  # noqa: E402


def packet(src, dst, size=1000, proto=6, flags=0x10, frag=0):
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, size, 1, frag, 64, proto, 0, bytes(map(int, src.split('.'))), bytes(map(int, dst.split('.'))))
    return (b'\0' * 12 + b'\x08\x00' + ip + struct.pack('>HHIIBBH', 1, 443, 0, 0, 0x50, flags, 0) + b'\0' * 60)[:t.SNAP]


def run_filter(pkt, vlan, rand):
    """A tiny copy of the kernel's filter machine, for the instructions we use."""
    code, n = t.program()
    ops = [struct.unpack_from('HBBI', code, i * 8) for i in range(n)]
    a = x = pc = 0
    while True:
        op, jt, jf, k = ops[pc]; pc += 1
        if op == t.LD_H: a = int.from_bytes(pkt[k:k + 2], 'big')
        elif op == t.LD_B: a = pkt[k]
        elif op == t.LD_B_X: a = pkt[x + k]
        elif op == t.LDX_IP: x = 4 * (pkt[k] & 15)
        elif op == t.LD_W: a = {48: int(vlan is not None), 44: vlan or 0, 56: rand}[k - t.AD]
        elif op == t.AND: a &= k
        elif op == t.JEQ: pc += jt if a == k else jf
        elif op == t.JSET: pc += jt if a & k else jf
        elif op == t.RET: return k


class Counting(unittest.TestCase):
    def test_filter(self):
        syn, data = packet('192.168.40.60', '8.8.8.8', flags=2), packet('8.8.8.8', '192.168.40.60')
        self.assertEqual(run_filter(syn, 2, 5), t.SNAP)            # a new connection is always seen
        self.assertEqual(run_filter(data, 2, 5), 0)
        self.assertEqual(run_filter(data, 2, 32), t.SNAP)          # others are sampled
        self.assertEqual(run_filter(packet('192.168.40.60', '8.8.8.8', proto=17), 2, 3), 0)
        self.assertEqual(run_filter(packet('192.168.40.60', '8.8.8.8', flags=2, frag=5), 2, 3), 0)
        for other in (None, 1):                                    # the second copy of the same packet is not counted
            self.assertEqual(run_filter(syn, other, 0), 0)
        self.assertEqual(run_filter(data[:12] + b'\x86\xdd' + data[14:], 2, 0), 0)

    def test_count(self):
        b = {}
        t.count(packet('192.168.40.60', '8.8.8.8', 1000), b)
        t.count(packet('8.8.8.8', '192.168.40.60', 500), b)
        t.count(packet('192.168.40.60', '1.1.1.1', 60, flags=2), b)
        t.count(packet('192.168.40.60', '192.168.40.1'), b)
        t.count(packet('8.8.8.8', '1.1.1.1'), b)
        for junk in (b'', b'x' * 20, b'\0' * 64):
            t.count(junk, b)
        self.assertEqual(b, {bytes([8] * 4): [514 * 16, 1014 * 16], bytes([1] * 4): [0, 74]})

    def test_flood_is_bounded(self):
        b = {i.to_bytes(4, 'big'): [1, 1] for i in range(t.MOST)}
        t.count(packet('192.168.40.60', '8.8.8.8'), b)
        self.assertEqual(len(b), t.MOST)
        self.assertEqual(len(t.report([b], 5)['hosts']), t.TOP)


class Handover(unittest.TestCase):
    def test_clean(self):
        now = time.time()
        ok = {'at': int(now), 'hosts': [['8.8.8.8', 5, 6], ['192.168.1.1', 1, 1], ['9.9.9.9', -1, 2], ['1.1.1.1', True, 2]], 'extra': 'x'}
        self.assertEqual(send.clean(json.dumps(ok), now), {'at': int(now), 'hosts': [['8.8.8.8', 5, 6]]})
        for bad in ('', '[]', '{}', '{"at":1,"hosts":[]}', json.dumps({'at': int(now), 'hosts': [['$(id)', 1, 1]]}), json.dumps({'at': int(now), 'hosts': [[1, 1, 1]]})):
            with self.assertRaises((ValueError, KeyError, TypeError)):
                send.clean(bad, now)


class Page(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        gd.TRAFFIC = os.path.join(self.dir.name, 'hosts.json')
        self.store = gd.Store(None)
        places = {'8.8.8.8': (37.4, -122.1, 'US'), '8.8.4.4': (40.7, -74.0, 'US'), '9.9.9.9': (47.4, 8.5, 'CH')}
        self.store.locate = lambda ip: dict(zip(('lat', 'lon', 'iso'), places[ip]), country='Land', city='Town') if ip in places else None

    def put(self, hosts, at=None):
        with open(gd.TRAFFIC, 'w') as f:
            json.dump({'at': int(time.time()) if at is None else at, 'hosts': hosts}, f)

    def test_countries_only(self):
        self.put([['8.8.8.8', 100, 10], ['8.8.4.4', 900, 90], ['9.9.9.9', 5, 5], ['7.7.7.7', 1, 1], ['nonsense', 1, 1], ['8.8.8.8', -5, 1]])
        d = gd.traffic(self.store)
        self.assertEqual(d['lines'], [{'iso': 'US', 'country': 'Land', 'lat': 41, 'lon': -74, 'in': 1000, 'out': 100},
                                      {'iso': 'CH', 'country': 'Land', 'lat': 47, 'lon': 8, 'in': 5, 'out': 5}])
        text = json.dumps(d)
        for secret in ('8.8.8.8', '8.8.4.4', '9.9.9.9', 'Town'):
            self.assertNotIn(secret, text)

    def test_prefers_a_line_you_can_see(self):
        self.store.home = {'lat': 37.0, 'lon': -121.0, 'label': 'HOME'}
        self.put([['8.8.8.8', 9000, 0], ['8.8.4.4', 5, 5]])
        self.assertEqual([(l['lat'], l['in']) for l in gd.traffic(self.store)['lines']], [(41, 9005)])
        self.put([['8.8.8.8', 9000, 0]])
        self.assertEqual([l['lat'] for l in gd.traffic(self.store)['lines']], [37])

    def test_old_missing_or_broken(self):
        self.assertEqual(gd.traffic(self.store)['lines'], [])
        self.put([['8.8.8.8', 1, 1]], at=int(time.time()) - 500)
        self.assertEqual(gd.traffic(self.store)['lines'], [])
        for text in ('', '[]', '{"at": "x"}', '{"at": %d, "hosts": [[1]]}' % time.time(), '[' * 5000):
            Path(gd.TRAFFIC).write_text(text)
            self.assertEqual(gd.traffic(self.store)['lines'], [], text[:30])


if __name__ == '__main__':
    unittest.main()
