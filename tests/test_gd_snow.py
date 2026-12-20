"""Snow and ice fetcher against honest and hostile files, and what the map server passes on. Run: python tests/test_gd_snow.py"""
import gzip, json, pathlib, sys, tempfile, time, unittest, urllib.error
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd
import gd_sky as s
import gd_snow as g

NOW = 1797526600
DAY0 = NOW // 86400 * 86400


def rows(n=200):
    """water, with a block of bare land, a block of snow and a block of ice"""
    r = [bytearray(b'1' * n) for _ in range(n)]
    for y in range(n):
        for x in range(n):
            if x < n // 4: r[y][x] = ord('2')
            elif x < n // 2 and y > n // 2: r[y][x] = ord('4')
            elif abs(x - n / 2) < 12 and abs(y - n / 2) < 12: r[y][x] = ord('3')
    return [bytes(x) for x in r]


def packed(r, head=b'a header line\n'):
    return gzip.compress(head + b'\n'.join(r) + b'\n')


def ocean(lit=lambda x, y: y > 850 and x < 900):
    return bytes(255 if lit(x, y) else 0 for y in range(g.H) for x in range(g.W))


class Grid(unittest.TestCase):
    def test_honest(self):
        self.assertEqual(g.grid(packed(rows()), 200), rows())

    def test_hostile(self):
        r = rows()
        for evil in (b'', b'<html>moved</html>', gzip.compress(b''), gzip.compress(b'<script>alert(1)</script>'), packed(r)[:-200], packed(r[:-1]), packed(r + r[:1]),
                     packed([r[0][:-1] + b'7'] + r[1:]), packed([r[0][:-1] + b'<'] + r[1:]), packed([b'1' * 200] * 200), packed([b'4' * 200] * 200), packed([b'0' * 200] * 200),
                     gzip.compress(b'1' * 50_000_000)):
            with self.assertRaises(s.Bad):
                g.grid(evil, 200)

    def test_places(self):
        """One marked square ends up at the latitude and longitude it belongs to."""
        n, cell, half = 600, 40000.0, 300
        r = [bytearray(b'1' * n) for _ in range(n)]
        for y in range(half - 4, half + 5):
            for x in range(half - 4, half + 5): r[y][x] = ord('3')                     # the pole
        for y in range(half - 130, half - 90):
            for x in range(half - 10, half + 10): r[y][x] = ord('4')                   # straight down: 80 W, 110 squares = 4400 km from the pole, near 50 N
        pic = g.north([bytes(x) for x in r], 360, 180, n, cell)
        self.assertEqual(len(pic), 360 * 90)
        self.assertEqual(min(pic[:360]), 255)
        self.assertEqual(pic[40 * 360 + 100], 255)
        self.assertEqual(pic[40 * 360 + 280], 0)                                       # the other side of the world


class South(unittest.TestCase):
    def test_bounds(self):
        self.assertEqual(len(g.south(ocean())), g.W * g.H // 2)
        for lit in (lambda x, y: False, lambda x, y: True, lambda x, y: y > 850 or y == 520, lambda x, y: y == 1000 and x < 9):
            with self.assertRaises(s.Bad):
                g.south(ocean(lit))


class Run(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.dir = pathlib.Path(t.name)
        for m, k in ((s, 'OUT'), (g, 'OUT'), (gd, 'SKY')):
            self.addCleanup(setattr, m, k, getattr(m, k)); setattr(m, k, t.name)
        half = g.W * g.H // 2
        for k, v in (('get_north', lambda now, have, get: None if have >= DAY0 else (DAY0, get('n') and bytes([200]) * half)),
                     ('get_south', lambda now, have, get: None if have >= DAY0 else (DAY0, get('s') and bytes([90]) * half))):
            self.addCleanup(setattr, g, k, getattr(g, k)); setattr(g, k, v)

    def out(self):
        p = s.read_png((self.dir / 'snow.png').read_bytes(), g.W, g.H)
        return json.loads((self.dir / 'snow.json').read_text()), p[0], p[-1]

    def test_kept_and_dropped(self):
        def half(u, *a):
            if u == 's': raise OSError('down')
            return b'x'
        def none(u, *a): raise urllib.error.URLError('down')
        self.assertEqual(g.main(half, NOW), 0); self.assertEqual(self.out(), ({'north': DAY0, 'south': 0}, 200, 0))
        self.assertEqual(g.main(lambda *a: b'x', NOW), 0); self.assertEqual(self.out(), ({'north': DAY0, 'south': DAY0}, 200, 90))
        self.assertEqual(g.main(none, NOW), 0)                                         # already today's: nobody is asked
        g.main(none, NOW + 12 * 86400)                                                 # ten days without news: cleared
        self.assertEqual(self.out()[1:], (200, 90) if self.out()[0]['north'] else (0, 0))
        (self.dir / 'snow.png').write_bytes(b'junk'); self.assertEqual(g.known(NOW)['north'][0], 0)

    def test_server(self):
        now = int(time.time())
        for d, ok in (({'north': now}, True), ({'north': now - 40 * 86400}, False), ({'north': now + 9 * 86400}, False), ({'north': '<b>'}, False), ({'north': True}, False), ([], False)):
            (self.dir / 'snow.json').write_text(json.dumps(d)); self.assertEqual('snow' in gd.sky(), ok, d)


class Dates(unittest.TestCase):
    def test_goes_back_a_day_and_never_asks_for_old(self):
        asked = []
        def web(u, *a): asked.append(u); raise urllib.error.HTTPError(u, 404, 'no', {}, None)
        self.assertIsNone(g.get_north(NOW, DAY0 - 2 * 86400, web)); self.assertEqual(len(asked), 2)
        self.assertTrue(all(u.startswith('https://noaadata.apps.nsidc.org/NOAA/G02156/4km/2026/ims2026') for u in asked), asked)


if __name__ == '__main__':
    unittest.main()
