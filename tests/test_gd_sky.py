"""The sky fetcher against honest and hostile data. Run: python tests/test_gd_sky.py"""
import json, os, pathlib, struct, sys, tempfile, time, unittest, zlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_sky as s

NOW = 1797450000.0
iso = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


def chunk(k, b):
    return struct.pack('>I', len(b)) + k + b + struct.pack('>I', zlib.crc32(k + b))


def png(w, h, raw, ctype=6, depth=8, extra=b'', lace=0):
    return s.SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, depth, ctype, 0, 0, lace)) + extra + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')


def ova(v=10, at=NOW, n=None):
    c = [[lon, lat, v] for lon in range(360) for lat in range(-90, 91)]
    return json.dumps({'Forecast Time': iso(at), 'coordinates': c[:n]}).encode()


class Png(unittest.TestCase):
    def test_round_trip(self):
        g = bytearray((x * 7 + y * 3) % 256 for y in range(20) for x in range(30))
        self.assertEqual(s.read_png(s.write_png(g, 30, 20), 30, 20), g)

    def test_all_filters_match_pillow(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest('no Pillow')
        import io, random
        r = random.Random(1)
        im = Image.frombytes('RGBA', (64, 48), bytes(min(255, max(0, (i // 4) % 200 + r.randint(0, 20))) for i in range(64 * 48 * 4)))
        b = io.BytesIO(); im.save(b, 'PNG')
        self.assertEqual(bytes(s.read_png(b.getvalue(), 64, 48)), im.getchannel('R').tobytes())
        self.assertEqual(Image.open(io.BytesIO(s.write_png(im.getchannel('R').tobytes(), 64, 48))).tobytes(), im.getchannel('R').tobytes())

    def bad(self, data, w=2, h=2):
        with self.assertRaises(s.Bad):
            s.read_png(data, w, h)

    def test_refuses(self):
        raw = (b'\0' + bytes(8)) * 2
        self.assertEqual(len(s.read_png(png(2, 2, raw), 2, 2)), 4)
        self.bad(b'<?xml version="1.0"?><ServiceException/>'); self.bad(b''); self.bad(b'<svg onload=alert(1)>')
        self.bad(png(2, 2, raw), 3, 2)                                  # other size
        self.bad(png(2, 2, raw, depth=16)); self.bad(png(2, 2, raw, ctype=3)); self.bad(png(2, 2, raw, lace=1))
        self.bad(png(2, 2, raw[:-1])); self.bad(png(2, 2, raw + b'x'))  # too little, too much
        self.bad(png(2, 2, b'\x09' + raw[1:]))                          # unknown filter
        self.bad(png(2, 2, raw, extra=chunk(b'EVIL', b'x')))
        self.bad(png(2, 2, raw)[:-6]); self.bad(png(2, 2, raw).replace(b'IDAT', b'IDAT', 1)[:40])
        p = bytearray(png(2, 2, raw)); p[20] ^= 1; self.bad(bytes(p))   # checksum
        self.bad(s.SIG + struct.pack('>I', 0xFFFFFFFF) + b'IHDR' + bytes(20))

    def test_bomb_is_not_unpacked(self):
        bomb = png(2, 2, bytes(60_000_000))
        t = time.perf_counter(); self.bad(bomb); self.assertLess(time.perf_counter() - t, 0.5)

    def test_hidden_text_does_not_survive(self):
        raw = (b'\0' + bytes(8)) * 2
        p = png(2, 2, raw, extra=chunk(b'tEXt', b'a\0<script>')) + b'<script>tail'
        self.assertNotIn(b'script', s.write_png(s.read_png(p, 2, 2), 2, 2))


class Clouds(unittest.TestCase):
    def test_cold_shows_warm_does_not(self):
        w, h = 512, 256
        ir = bytearray([70]) * (w * h)
        for y in range(60, 90):
            for x in range(100, 140): ir[y * w + x] = 170               # a storm
            for x in range(300, 340): ir[y * w + x] = 30                # hot desert
        c = s.cloud_cover(ir, w, h)
        self.assertGreater(c[75 * w + 120], 200); self.assertEqual(c[75 * w + 320], 0); self.assertEqual(c[200 * w + 400], 0)

    def test_empty_refused(self):
        with self.assertRaises(s.Bad):
            s.cloud_cover(bytearray(512 * 256), 512, 256)


class Forecasts(unittest.TestCase):
    def test_grid(self):
        d = json.loads(ova(0)); d['coordinates'][10 * 181 + 160] = [10, 70, 100]
        _, g = s.aurora(json.dumps(d).encode(), NOW)
        self.assertEqual(g[20 * 360 + 190], 255); self.assertEqual(sum(g), 255)

    def test_hostile(self):
        for data in (b'', b'[]', b'{}', b'[' * 100000, ova(n=100), ova(v=1e9), ova(v=-1), ova(v='9'), ova(v=None), ova(v=True),
                     ova(at=NOW - 86400), ova(at=NOW + 86400), ova().replace(b'10]', b'NaN]'), b'{"Forecast Time": 5}'):
            with self.assertRaises(s.Bad):
                s.aurora(data, NOW)

    def test_kp(self):
        row = lambda kp, at=NOW: json.dumps([{'time_tag': iso(at)[:-1], 'Kp': kp}]).encode()
        self.assertEqual(s.kp_index(row(2.33), NOW)[1], 2.33)
        for d in (row(99), row('<b>'), row(5, NOW - 2 * 86400), b'[]', b'[1]', b'{}'):
            with self.assertRaises(s.Bad):
                s.kp_index(d, NOW)


HEAD = 'OBJECT_NAME,OBJECT_ID,EPOCH,MEAN_MOTION,ECCENTRICITY,INCLINATION,RA_OF_ASC_NODE,ARG_OF_PERICENTER,MEAN_ANOMALY,NORAD_CAT_ID,MEAN_MOTION_DOT'


def csv(at=NOW - 3600, **k):
    v = dict(zip(HEAD.split(','), ['ISS (ZARYA)', '1998-067A', iso(at)[:-1] + '.045088', '15.499', '.0007', '51.63', '115.9', '136.8', '223.3', '25544', '.0000563']))
    v.update(k)
    return (HEAD + '\r\n' + ','.join(v.values()) + '\r\n').encode()


class Station(unittest.TestCase):
    def test_orbit(self):
        o = s.orbit(csv(), NOW)
        self.assertEqual(o[1:], [15.499, 0.0007, 51.63, 115.9, 136.8, 223.3, 0.0000563]); self.assertAlmostEqual(o[0], NOW - 3599.955, 2)

    def test_hostile(self):
        for d in (b'', b'No GP data found', b'\xff\xfe', csv() + csv(), csv(NORAD_CAT_ID='1'), csv(MEAN_MOTION='nan'), csv(MEAN_MOTION='1e9'),
                  csv(INCLINATION='98'), csv(MEAN_ANOMALY='<script>'), csv(ECCENTRICITY='inf'), csv(NOW - 9 * 86400), csv(NOW + 2 * 86400), csv(EPOCH='x'), b'a,' * 2000 + b'\n' + b'1,' * 2000):
            with self.assertRaises(s.Bad):
                s.orbit(d, NOW)


class Round(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(); s.OUT = self.d.name; self.addCleanup(self.d.cleanup)

    def test_bad_data_keeps_the_last_good(self):
        kp = json.dumps([{'time_tag': iso(NOW), 'Kp': 3}]).encode()
        s.main(lambda u, *a: ova() if 'ovation' in u else kp if 'k-index' in u else b'<xml/>', NOW)
        good = pathlib.Path(s.OUT, 'aurora.png').read_bytes()
        self.assertEqual(s.known(), {'aurora': int(NOW), 'kp': 3.0, 'kp_at': int(NOW), 'station_try': int(NOW)})
        self.assertEqual(s.main(lambda *a: b'evil', NOW + 60), 0)       # clouds "not out yet" is no failure
        self.assertEqual(pathlib.Path(s.OUT, 'aurora.png').read_bytes(), good)
        self.assertEqual(s.known()['kp'], 3.0)
        self.assertEqual(sorted(os.listdir(s.OUT)), ['aurora.png', 'sky.json'])

    def test_station_is_asked_once_a_day_even_after_an_error(self):
        asked, answer = [], [OSError('HTTP Error 403')]
        def get(u, *a):
            if 'celestrak' not in u: return b''
            asked.append(u)
            if isinstance(answer[0], Exception): raise answer[0]
            return answer[0]
        for i in range(47): s.main(get, NOW + i * 1800)
        self.assertEqual(len(asked), 1)
        answer[0] = csv(NOW); s.main(get, NOW + 86400); self.assertEqual(s.known()['station'][1], 15.499)
        answer[0] = b'evil'; s.main(get, NOW + 2 * 86400); self.assertEqual((len(asked), s.known()['station'][1]), (3, 15.499))

    def test_https_only(self):
        for u in ('http://view.eumetsat.int/', 'file:///etc/passwd'):
            with self.assertRaises(s.Bad):
                s.fetch(u, 10, 5)


if __name__ == '__main__':
    unittest.main()
