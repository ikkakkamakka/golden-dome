"""The attacker database behind the attacker card."""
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


def line(ts, ip='4.4.4.4', n=1, group='gd_router', level=3, **data):
    return (json.dumps({'id': '%d.%d' % (ts, n), 'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ts)) + '.000+0000',
                        'rule': {'id': '100330', 'level': level, 'groups': [group], 'description': 'x'},
                        'agent': {'name': 'a'}, 'data': dict({'srcip': ip, 'dstport': '22'}, **data)}) + '\n').encode()


class Attackers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = pathlib.Path(self.tmp.name)
        self.addCleanup(setattr, gd, 'ALERTS', gd.ALERTS)
        gd.ALERTS = str(self.dir / 'alerts.json')
        self.path = str(self.dir / 'a.db')
        self.now = int(time.time())
        self.open()

    def open(self):
        if getattr(self, 'store', None) and self.store.history.db:
            self.store.history.flush(); self.store.history.db.close()
        self.store = gd.Store(None, gd.History(self.path))
        self.store.locate = lambda ip: {'lat': 1, 'lon': 1, 'country': 'X', 'iso': 'XX', 'city': ''}
        self.addCleanup(lambda h=self.store.history: h.db and h.db.close())

    def take(self, *lines):
        for x in lines:
            gd.take_line(x, self.store)

    def one(self, ip='4.4.4.4'):
        return self.store.history.attacker(ip)

    def test_counts_across_days_and_survives_a_restart_without_double_counting(self):
        a, b = line(self.now - 5 * 86400), line(self.now - 60, n=2)
        self.take(a, b); self.open(); self.take(a, b)
        r = self.one()
        self.assertEqual((r['n'], r['first'], r['last']), (2, self.now - 5 * 86400, self.now - 60))
        self.assertEqual([tuple(d) for d in r['days']], [(0, 1), (5, 1)])
        self.assertEqual(r['tried'][0]['port'], 22)

    def test_key_is_not_sent_to_the_page(self):
        self.take(line(self.now))
        self.assertNotIn('key', self.store.since(0)[0][0])

    def test_same_cloudflare_request_counts_once(self):
        for n in (1, 2):
            self.take(line(self.now, n=n, group='gd_cloudflare', cf_ray='abc', cf_action='block', cf_host='h', cf_path='/p'))
        self.assertEqual(self.one()['n'], 1)

    def test_drills_and_their_side_alerts_are_left_out(self):
        drill = line(self.now, n=2, group='suricata', level=12, alert={'signature': gd.DRILL_SIG + ' x'})
        self.take(line(self.now - 2, n=1), drill, line(self.now + 2, n=3), line(self.now + 60, n=4))
        self.assertEqual(self.one()['n'], 1)

    def test_outbound_is_not_an_attacker(self):
        self.take(line(self.now, ip='192.168.1.5', dstip='4.4.4.4'))
        self.assertEqual(self.one()['n'], 0)

    def test_notices_and_cloudflare_replies_are_left_out_but_a_breach_is_kept(self):
        self.take(line(self.now, group='suricata', level=6, alert={'signature': 'ET INFO TLS Handshake Failure'}),
                  line(self.now, ip='104.21.90.233', n=2), line(self.now, ip='1.1.1.1', n=3), line(self.now, ip='172.67.1.1', n=4, level=12))
        self.assertEqual([self.one(i)['n'] for i in ('4.4.4.4', '104.21.90.233', '1.1.1.1', '172.67.1.1')], [0, 0, 0, 1])

    def test_archives_are_read_once(self):
        f = self.dir / '2026' / 'Dec' / 'ossec-alerts-11.json.gz'
        f.parent.mkdir(parents=True); f.write_bytes(gzip.compress(line(self.now - 400000) + line(self.now - 399000, n=2) + b'junk "srcip"\n'))
        gd.import_archives(self.store)
        self.assertEqual(self.one()['n'], 2)
        self.assertEqual(len(self.store.since(0)[0]), 0)             # history only, not on the map
        f.write_bytes(gzip.compress(line(self.now - 5)))
        gd.import_archives(self.store)
        self.assertEqual(self.one()['n'], 2)

    def test_cut_short_archive_is_tried_again(self):
        f = self.dir / '2026' / 'Dec' / 'ossec-alerts-11.json.gz'
        f.parent.mkdir(parents=True); f.write_bytes(gzip.compress(line(self.now - 400000))[:-9])
        gd.import_archives(self.store)
        self.assertFalse(self.store.history.imported('2026/Dec/ossec-alerts-11.json.gz'))

    def test_damaged_database_is_set_aside(self):
        self.store.history.db.close(); self.store.history.db = None
        for x in ('-wal', '-shm'):
            if os.path.exists(self.path + x):
                os.remove(self.path + x)
        pathlib.Path(self.path).write_bytes(b'not a database' * 500)
        self.open(); self.take(line(self.now))
        self.assertEqual(self.one()['n'], 1)
        self.assertEqual(len(list(self.dir.glob('a.db.bad-*'))), 1)

    def test_map_works_without_a_database(self):
        self.store.history.db.close()
        self.store = gd.Store(None, gd.History(str(self.dir / 'missing' / 'a.db')))
        self.store.locate = lambda ip: {'lat': 1, 'lon': 1, 'country': 'X', 'iso': 'XX', 'city': ''}
        self.take(line(self.now))
        self.assertEqual(len(self.store.since(0)[0]), 1)
        self.assertIsNone(self.one()); self.assertIsNone(self.store.history.overall())

    def test_overall_puts_the_most_persistent_first(self):
        self.take(line(self.now, ip='5.5.5.5'), line(self.now, n=2), line(self.now - 9, n=3))
        o = self.store.history.overall()
        self.assertEqual((o['attacks'], o['attackers'], o['since'], o['top'][0]['ip']), (3, 2, self.now - 9, '4.4.4.4'))


if __name__ == '__main__':
    unittest.main()
