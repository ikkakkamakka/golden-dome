"""The daily recap: calendar days at home, counted from the attacker database."""
import datetime
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd  # noqa: E402

DAY = datetime.date(2026, 12, 16)
NOW = gd.midnight(DAY) + 10 * 3600


class Recap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.h = gd.History(str(pathlib.Path(self.tmp.name) / 'a.db'))
        self.addCleanup(self.h.db.close)
        self.k = 0

    def put(self, ts, ip='4.4.4.4', kind='blocked', layer='home', iso='US', **extra):
        self.k += 1
        self.h.add(dict({'ts': ts, 'ip': ip, 'kind': kind, 'layer': layer, 'iso': iso, 'country': iso, 'city': '', 'port': 22, 'level': 12}, **extra), str(self.k))

    def test_days_split_at_local_midnight(self):
        m = gd.midnight(DAY)
        self.put(m - 1); self.put(m); self.put(m + 5)
        r = self.h.recap(NOW)
        self.assertEqual((r['yesterday']['n'], r['today']['n']), (1, 2))
        self.assertEqual([d['n'] for d in r['days']], [None] * 5 + [1, 2])

    def test_numbers(self):
        y = gd.midnight(DAY - datetime.timedelta(days=1))
        for i in range(3):
            self.put(y + 15 * 3600 + i, ip='5.5.5.5', kind='edge', layer='edge', iso='NL')
        self.put(y + 60); self.put(y + 7200, kind='ids'); self.put(y + 9000, ip='6.6.6.6', kind='critical', iso='')
        d = self.h.recap(NOW)['yesterday']
        self.assertEqual((d['n'], d['ips'], d['countries'], d['edge'], d['home'], d['stopped'], d['breaches']), (6, 3, 2, 3, 3, 4, 1))   # a critical alert at home counts as a breach

        self.assertEqual((d['top']['ip'], d['top']['n'], d['from']['iso'], d['busiest']), ('5.5.5.5', 3, 'NL', {'ts': y + 15 * 3600, 'n': 3}))

    def test_only_explicit_home_breach_counts(self):
        self.put(NOW - 90, kind='critical', level=15)
        self.put(NOW - 60, kind='breach', layer='edge')
        self.put(NOW - 30, kind='breach')
        self.assertEqual(self.h.recap(NOW)['today']['breaches'], 1)

    def test_quiet_day_and_empty_record(self):
        r = self.h.recap(NOW)
        self.assertEqual((r['today']['n'], r['today']['top'], r['today']['busiest'], r['days'][0]['n']), (0, None, None, None))

    def test_days_follow_the_clock_change(self):
        try:
            import zoneinfo
            zone = zoneinfo.ZoneInfo('America/New_York')       # any zone with daylight saving; clocks go back on 1 Nov 2026
        except Exception:                                      # noqa: BLE001 - no time zone data (Windows without tzdata)
            self.skipTest('no time zone data here')
        saved, gd.HOME_TZ = gd.HOME_TZ, zone
        try:
            a, b = gd.midnight(datetime.date(2026, 11, 1)), gd.midnight(datetime.date(2026, 11, 2))
        finally:
            gd.HOME_TZ = saved
        self.assertEqual(b - a, 25 * 3600)

    def test_database_off(self):
        h = gd.History(str(pathlib.Path(self.tmp.name) / 'missing' / 'a.db'))
        self.assertIsNone(h.recap(NOW))


if __name__ == '__main__':
    unittest.main()
