"""Device names for Zeek's records. Run: python tests/test_devices.py"""
import importlib.machinery, importlib.util, json, os, pathlib, sys, tempfile, time, unittest
D = pathlib.Path(__file__).resolve().parent.parent / 'devices'
sys.path.insert(0, str(D))
import gd_devices as g
l = importlib.machinery.SourceFileLoader('gd_who', str(D / 'gd-who')); w = importlib.util.module_from_spec(importlib.util.spec_from_loader('gd_who', l)); l.exec_module(w)
GOOD = 'C tcp 192.168.1.103 51000 17.253.1.1 443 out'


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.d = pathlib.Path(d.name); g.LOG = d.name


class Lines(Base):
    def test_good(self):
        self.assertEqual(g.parse(GOOD)[1]['remote'], '17.253.1.1'); self.assertEqual(g.parse('C udp router 5 9.9.9.9 443 out')[1]['device'], 'router')
        self.assertEqual(g.parse('N 192.168.1.103 iPhone'), ('N', '192.168.1.103', 'iPhone'))

    def test_hostile(self):
        for bad in ('', '.', 'C', 'C tcp', GOOD + ' x', GOOD.replace('tcp', 'icmp'), GOOD.replace('192.168.1.103', '8.8.8.8'), GOOD.replace('443', '70000'), GOOD.replace('443', '-1'),
                    GOOD.replace('17.253.1.1', '999.1.1.1'), GOOD.replace('17.253.1.1', '../../etc'), GOOD.replace('out', '"}\n'), 'N 192.168.1.103 <b>x</b>', 'N 1.2.3.4 a', 'N 192.168.1.3 ' + 'a' * 41, '\x1b[2J', GOOD.replace('443', '٤٤')):
            self.assertIsNone(g.parse(bad), bad)

    def test_flood_is_limited(self):
        b = g.Book()
        for i in range(9000): b.take(GOOD, 1e9)
        b.file.close(); self.assertEqual(b.skipped, 6000)

    def test_fixed_names_stay(self):
        b = g.Book(); b.take('N 192.168.1.101 evil'); self.assertEqual(b.names['192.168.1.101'], 'iMac golden-dome')


class Files(Base):
    def test_hours_pack_and_expire(self):
        now = 1797480000; b = g.Book()
        b.take(GOOD, now); b.take(GOOD, now + 3600); b.file.close()
        old = self.d / 'devices.2026-11-01-00.log.gz'; old.write_bytes(b'x'); os.utime(old, (now - 15 * 86400,) * 2); (self.d / 'other.txt').write_text('x')
        g.tidy(now + 3600)
        self.assertEqual(sorted(p.name for p in self.d.iterdir()), [g.name_for(now) + '.gz', g.name_for(now + 3600), 'other.txt'])


class Who(Base):
    def test_join(self):
        z = self.d / 'z'; (z / 'current').mkdir(parents=True); (z / 'archive').mkdir(); w.ZEEK, w.DEV = str(z), str(self.d); t = time.time() - 600
        b = g.Book(); b.take('N 192.168.1.103 iPhone', t); b.take(GOOD, t + 1)
        b.take(GOOD.replace('.103', '.198'), t + 300); b.take('C tcp 192.168.1.102 8443 5.6.7.8 999 in', t + 5); b.file.close()
        c = lambda uid, ts, a, ap, r, rp: json.dumps({'uid': uid, 'ts': ts, 'proto': 'tcp', 'id.orig_h': a, 'id.orig_p': ap, 'id.resp_h': r, 'id.resp_p': rp, 'duration': 5, 'resp_bytes': 10, 'orig_bytes': 1})
        (z / 'current' / 'conn.log').write_text('\n'.join([c('a', t, '192.168.40.60', 51000, '17.253.1.1', 443), c('b', t + 299, '192.168.40.60', 51000, '17.253.1.1', 443), c('c', t + 4, '5.6.7.8', 999, '192.168.40.60', 8443), c('d', t, '192.168.40.60', 1, '1.2.3.4', 5), '{"ts":']))
        (z / 'current' / 'ssl.log').write_text(json.dumps({'uid': 'a', 'server_name': 'apple.com\x1b[2J'}))
        r = list(w.load(t - 1))
        self.assertEqual([(x[1], x[2], x[3]) for x in r], [('192.168.1.103', 'iPhone', '17.253.1.1'), ('192.168.1.198', '', '17.253.1.1'), ('192.168.1.102', 'monitor-vm', '5.6.7.8'), ('', '', '1.2.3.4')])
        self.assertNotIn('\x1b', w.clean(r[0][5]))


class Guest(unittest.TestCase):
    def test_guest_network_is_never_recorded(self):
        self.assertIsNone(g.parse('C udp router 67 192.168.2.100 68 out'))
        self.assertIsNone(g.parse('C udp router 62124 192.168.2.1 53 out'))
        self.assertIsNone(g.parse('C tcp 192.168.2.100 443 1.2.3.4 51000 out'))
        self.assertEqual(g.parse('C udp router 123 162.159.200.1 123 out')[0], 'C')


if __name__ == '__main__':
    unittest.main()
