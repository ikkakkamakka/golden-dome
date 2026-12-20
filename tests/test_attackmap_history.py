"""After a restart the map reloads yesterday's archived alerts as well as today's."""
import calendar
import gzip
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd  # noqa: E402


def alert(ts, ip='8.8.4.4'):
    return (json.dumps({'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ts)) + '.000+0000',
                        'rule': {'id': '100330', 'level': 3, 'groups': ['gd_router'], 'description': 'x'},
                        'agent': {'name': 'a'}, 'data': {'srcip': ip, 'dstport': '22'}}) + '\n').encode()


class History(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.alerts = pathlib.Path(self.tmp.name) / 'alerts.json'
        self.alerts.write_bytes(b'')
        old = gd.ALERTS
        gd.ALERTS = str(self.alerts)
        self.addCleanup(setattr, gd, 'ALERTS', old)
        self.now = time.time()
        d = time.localtime(self.now - 86400)
        self.plain = self.alerts.parent / str(d.tm_year) / calendar.month_abbr[d.tm_mon] / ('ossec-alerts-%02d.json' % d.tm_mday)
        self.plain.parent.mkdir(parents=True)
        self.zipped = self.plain.with_name(self.plain.name + '.gz')
        self.store = gd.Store(None)
        self.store.locate = lambda ip: {'lat': 1, 'lon': 1, 'country': 'X', 'iso': 'XX', 'city': ''}

    def count(self):
        gd.load_yesterday(self.store, self.now)
        return len(self.store.since(0)[0])

    def test_compressed_archive_keeps_only_last_24_hours(self):
        self.zipped.write_bytes(gzip.compress(alert(self.now - 90000) + alert(self.now - 80000) + b'junk "srcip"\n' + alert(self.now - 70000)))
        self.assertEqual(self.count(), 2)

    def test_archive_not_compressed_yet(self):
        self.plain.write_bytes(alert(self.now - 50000))
        self.assertEqual(self.count(), 1)

    def test_same_file_as_today_is_not_read_twice(self):
        self.alerts.write_bytes(alert(self.now - 50000))
        os.link(self.alerts, self.plain)
        self.assertEqual(self.count(), 0)

    def test_missing_archive_is_fine(self):
        self.assertEqual(self.count(), 0)

    def test_damaged_archive_does_not_stop_the_map(self):
        self.zipped.write_bytes(gzip.compress(alert(self.now - 50000) * 500)[:-30])
        self.count()
        self.zipped.write_bytes(b'not gzip')
        self.count()


if __name__ == '__main__':
    unittest.main()
