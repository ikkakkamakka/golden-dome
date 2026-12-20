"""Rain fetcher against honest and hostile pictures, and what the map server passes on. Run: python tests/test_gd_rain.py"""
import json, pathlib, struct, sys, tempfile, time, unittest, urllib.error, zlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd
import gd_rain as g
import gd_sky as s

W, H = g.W, g.H
SLOT = 1797530400
NOW = SLOT + 6000


def chunk(k, b):
    return struct.pack('>I', len(b)) + k + b + struct.pack('>I', zlib.crc32(k + b))


def box(lat0, lat1, lon0, lon1, red):
    rows = []
    for y in range(H):
        lat = 90 - (y + .5) * 180 / H
        row = bytearray(W * 4)
        if lat0 < lat < lat1:
            a, b = int((lon0 + 180) * W / 360), int((lon1 + 180) * W / 360)
            row[a * 4:b * 4] = bytes([red, 100, 100, 255]) * (b - a)
        rows.append(b'\0' + bytes(row))
    return s.SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', W, H, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(b''.join(rows))) + chunk(b'IEND', b'')


def at(pic, lat, lon):
    return pic[int((90 - lat) * H / 180) * W + int((lon + 180) * W / 360)]


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.dir = pathlib.Path(t.name)
        for m, k in ((s, 'OUT'), (g, 'OUT'), (gd, 'SKY')):
            self.addCleanup(setattr, m, k, getattr(m, k)); setattr(m, k, t.name)
        self.sky(SLOT)

    def sky(self, slot):
        (self.dir / 'sky.json').write_text(json.dumps({'clouds': slot}))

    def out(self):
        return json.loads((self.dir / 'rain.json').read_text()), s.read_png((self.dir / 'rain.png').read_bytes(), W, H)


EU, WORLD = box(-30, 30, -20, 20, 60), box(-18, 18, -180, 180, 250)


class Fetch(Base):
    def test_each_source_where_it_can_see(self):
        asked = []
        def web(u, *a): asked.append(u); return WORLD if 'gibs' in u else EU
        self.assertEqual(g.main(web, NOW), 0)
        d, p = self.out()
        self.assertEqual((d['clouds'], d['from']['fes'], d['from']['iodc']), (SLOT, SLOT, SLOT))
        self.assertLessEqual(d['from']['nasa'], SLOT)
        self.assertEqual(at(p, 0, 0), g.PALE[60]); self.assertEqual(at(p, 0, 45), 0)                       # the satellite sees no rain there, whatever NASA says
        self.assertEqual(at(p, 0, -120), g.WARM[250]); self.assertEqual(at(p, 60, -120), 0)
        self.assertTrue(all(u.startswith('https://') for u in asked))
        n = len(asked); made = d['made']; g.main(web, NOW + 60)
        self.assertEqual(len(asked), n); self.assertEqual(self.out()[0]['made'], made)                     # nothing better to find: nobody asked, nothing rewritten

    def test_hostile(self):
        for evil in (b'', b'<ServiceException/>', b'<svg onload=alert(1)>', EU[:-60], EU.replace(b'IEND', b'EVIL'), box(0, 0, 0, 0, 9), box(-90, 90, -180, 180, 9)):
            self.assertIsNone(g.get_one('fes', SLOT, 0, NOW, lambda *a: evil))
        g.main(lambda *a: b'evil', NOW); self.assertFalse((self.dir / 'rain.png').exists())

    def test_one_down_then_better(self):
        def down(u, *a):
            if 'eumetsat' in u: raise OSError('down')
            return WORLD
        self.assertEqual(g.main(down, NOW), 0); self.assertEqual(at(self.out()[1], 0, 45), g.WARM[250])    # NASA fills in
        self.assertEqual(g.main(lambda u, *a: WORLD if 'gibs' in u else EU, NOW + 900), 0); self.assertEqual(at(self.out()[1], 0, 45), 0)
        def dead(u, *a): raise urllib.error.URLError('down')
        self.sky(SLOT + 10800); g.main(dead, NOW + 10800); d = self.out()[0]
        self.assertEqual((d['clouds'], list(d['from'])), (SLOT + 10800, ['nasa']))                         # rain of another hour is not shown as today's, NASA's may be a little old

    def test_no_clouds(self):
        for bad in (0, SLOT - 9 * 86400, 'x', None, [1]):
            self.sky(bad); self.assertEqual(g.main(lambda *a: self.fail('asked'), NOW), 0)


class Sky(unittest.TestCase):
    def test_bright_edge_of_the_view_is_not_cloud(self):
        ir = bytearray(b'\x78' * (W * H))
        for y in range(H):
            lat = 90 - (y + .5) * 180 / H
            if abs(lat) > 75: ir[y * W:(y + 1) * W] = bytes(W)
            elif abs(lat) > 70: ir[y * W:(y + 1) * W] = b'\xfa' * W
            elif 40 < lat < 45: ir[y * W:(y + 1) * W] = b'\xe6' * W
        c = s.cloud_cover(ir)
        self.assertEqual(at(c, 72, 10), 0); self.assertEqual(at(c, -72, 10), 0); self.assertGreater(at(c, 42, 10), 150)


class Server(Base):
    def test_only_times(self):
        now = int(time.time())
        for d, ok in (({'clouds': now - 9000, 'made': now}, True), ({'clouds': now - 9 * 86400, 'made': now}, False), ({'clouds': '<b>', 'made': now}, False), ({'clouds': now}, False),
                      ({'clouds': True, 'made': now}, False), ([], False)):
            (self.dir / 'rain.json').write_text(json.dumps(d)); self.assertEqual('rain' in gd.sky(), ok, d)


if __name__ == '__main__':
    unittest.main()
