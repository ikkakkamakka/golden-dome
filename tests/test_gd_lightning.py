"""Lightning fetcher against honest and hostile pictures, and what the map server passes on. Run: python tests/test_gd_lightning.py"""
import json, pathlib, struct, sys, tempfile, time, unittest, urllib.error, zlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd
import gd_lightning as g
import gd_sky as s

W, H, NOW = g.W, g.H, 1797526600


def chunk(k, b):
    return struct.pack('>I', len(b)) + k + b + struct.pack('>I', zlib.crc32(k + b))


def px(lat, lon):
    return int((lon + 180) * W / 360), int((90 - lat) * H / 180)


def numbered(spots, plte=b'\xf0\xf0\xf0\xff\xff\xcc', trns=b'\0', extra=b'', value=1):
    rows = [bytearray(W) for _ in range(H)]
    for lat, lon in spots:
        x, y = px(lat, lon); rows[y][x] = value
    raw = b''.join(b'\0' + bytes(r) for r in rows)
    return s.SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', W, H, 8, 3, 0, 0, 0)) + (chunk(b'PLTE', plte) if plte else b'') + (chunk(b'tRNS', trns) if trns is not None else b'') \
        + extra + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')


def color(spots):
    rows = [bytearray(W * 4) for _ in range(H)]
    for lat, lon in spots:
        x, y = px(lat, lon); rows[y][x * 4:x * 4 + 4] = b'\xfe\xf9\xbd\xff'
    return s.SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', W, H, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(b''.join(b'\0' + bytes(r) for r in rows))) + chunk(b'IEND', b'')


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.dir = pathlib.Path(t.name)
        for m, k in ((s, 'OUT'), (g, 'OUT'), (gd, 'SKY')):
            self.addCleanup(setattr, m, k, getattr(m, k)); setattr(m, k, t.name)

    def out(self):
        return json.loads((self.dir / 'lightning.json').read_text())


class Fetch(Base):
    def test_both_sources(self):
        asked = []
        def web(u, *a):
            asked.append(u); return color([(10.2, 20.3), (10.3, 20.4)]) if 'eumetsat' in u else numbered([(-19.5, 131.5), (10.2, 20.3)])
        self.assertEqual(g.main(web, NOW), 0)
        cells = self.out()['cells']; self.assertEqual(len(cells), 2)
        self.assertTrue(abs(cells[0][0] - 10.25) < .2 and abs(cells[0][1] - 20.35) < .2 and cells[0][2] == 2, cells)      # the source that saw more of it
        self.assertTrue(abs(cells[1][0] + 19.5) < .2 and abs(cells[1][1] - 131.5) < .2)
        n = len(asked); g.main(web, NOW + 5); self.assertEqual(len(asked), n)                                            # nothing newer yet: not asked again

    def test_hostile(self):
        for evil in (b'', b'<?xml version="1.0"?><ServiceExceptionReport/>', b'<svg onload=alert(1)>', numbered([]), numbered([(1, 1)], plte=None, trns=None), numbered([(1, 1)], trns=None),
                     numbered([(1, 1)], value=9), numbered([(1, 1)], plte=b'\0' * 7), numbered([(1, 1)], extra=chunk(b'PLTE', b'\0' * 6)), numbered([(1, 1)])[:-40],
                     numbered([(1, 1)], extra=chunk(b'EVIL', b'x'))):
            for name in g.SOURCES:
                st = {}; g.newest(name, st, NOW, lambda *a: evil); self.assertEqual(st, {}, evil[:60])
        with self.assertRaises(s.Bad):
            g.cells(bytearray(b'\1' * (W * H)))
        with self.assertRaises(s.Bad):
            s.read_png(numbered([(1, 1)]), W, H)                                                                         # the cloud reader still refuses these

    def test_one_down_and_old_reports_dropped(self):
        def half(u, *a):
            if 'noaa' in u: raise OSError('down')
            return color([(5, 5)])
        self.assertEqual(g.main(half, NOW), 0); self.assertEqual(len(self.out()['cells']), 1)
        def none(u, *a): raise urllib.error.URLError('down')
        self.assertEqual(g.main(none, NOW + 900), 1); self.assertEqual(len(self.out()['cells']), 1)
        g.main(none, NOW + 7200); self.assertEqual(self.out(), {'at': 0, 'cells': []})


class Server(Base):
    def put(self, d):
        (self.dir / 'lightning.json').write_text(d if isinstance(d, str) else json.dumps(d)); return gd.lightning(time.time())

    def test_only_numbers_in_range(self):
        now = int(time.time()); good = {'at': now, 'cells': [[1.5, 2, 3]]}
        self.assertEqual(self.put(good), good); self.assertEqual(gd.sky()['lightning'], good)
        self.assertEqual(self.put(dict(good, evil='<script>')), good)
        for cells in ([[91, 0, 1]], [[0, 181, 1]], [[0, 0, 0]], [[0, 0, 100]], [[0, 0, 1.5]], [['x', 0, 1]], [[0, 0]], [[True, 0, 1]], 'abc', None, [[0, 0, 1]] * 1001, [[float('nan'), 0, 1]]):
            self.assertIsNone(self.put({'at': now, 'cells': cells}), str(cells)[:40])
        for d in ('', '[]', '[' * 50000, {'at': now - 9999, 'cells': []}, {'at': now + 9999, 'cells': []}, {'at': 'x', 'cells': []}):
            self.assertIsNone(self.put(d))
        (self.dir / 'lightning.json').unlink(); self.assertNotIn('lightning', gd.sky())


if __name__ == '__main__':
    unittest.main()
