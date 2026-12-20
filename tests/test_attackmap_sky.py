"""What the map server passes on about clouds and space weather, even if the files were tampered with."""
import json, os, pathlib, sys, tempfile, time, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd
import gd_sky


class Sky(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); gd.SKY = d.name; self.d = pathlib.Path(d.name)

    def told(self, text):
        (self.d / 'sky.json').write_bytes(text if isinstance(text, bytes) else json.dumps(text).encode())
        return {k: v for k, v in gd.sky().items() if k != 'now'}

    def test_good(self):
        t = int(time.time())
        self.assertEqual(self.told({'clouds': t, 'aurora': t, 'kp_at': t, 'kp': 2.33}), {'clouds': t, 'aurora': t, 'kp_at': t, 'kp': 2.33})

    def test_station(self):
        t = time.time(); good = [t - 3600.5, 15.499, 0.0007, 51.63, 115.9, 136.8, 223.3, 0.00005]
        self.assertEqual(self.told({'station': good}), {'station': good})
        for i, v in ((0, t - 9 * 86400), (0, None), (0, '<b>'), (0, True), (1, 3), (2, 0.5), (3, 98), (4, -1), (5, 361), (6, '9'), (7, 1)):
            self.assertEqual(self.told({'station': good[:i] + [v] + good[i + 1:]}), {}, (i, v))
        for v in (good[:-1], good + [1], 'x', {}, [good] * 8):
            self.assertEqual(self.told({'station': v}), {}, v)

    def test_missing_or_hostile(self):
        self.assertEqual(list(gd.sky()), ['now'])
        for bad in (b'', b'\xff\xfe', b'[]', b'null', b'[' * 4000, b' ' * 5000 + b'{}', {'clouds': '<script>', 'kp': 99, 'aurora': True, 'kp_at': 1, 'x': 'y'},
                    b'{"kp": NaN}', b'{"kp": 1e999}', {'kp': '5'}, {'clouds': int(time.time()) + 10 ** 7}):
            self.assertEqual(self.told(bad), {}, bad)

    def test_pictures(self):
        p = '/sky/aurora.png'
        self.assertIsNone(gd.sky_picture(p))
        good = gd_sky.write_png(bytes(360 * 181), 360, 181)
        for body, ok in ((good, True), (b'<svg onload=alert(1)>', False), (gd_sky.write_png(bytes(100), 10, 10), False), (good + bytes(300_000), False), (b'', False)):
            (self.d / 'aurora.png').write_bytes(body)
            self.assertEqual(gd.sky_picture(p) is not None, ok)


if __name__ == '__main__':
    unittest.main()
