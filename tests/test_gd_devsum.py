import importlib.machinery
import importlib.util
import json
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_loader('gd_devsum', importlib.machinery.SourceFileLoader('gd_devsum', str(HERE / 'devices' / 'gd_devsum.py')))
ds = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ds)

NOW = 1_800_000_000.0
OLD = NOW - 20 * 86400          # learning began long ago, so "new" can be judged


def row(ago, dev='192.168.1.103', name='iPhone', remote='17.253.1.1', port=443, site='a.apple.com', i=1000, o=100):
    return (NOW - ago, dev, name, remote, port, site, i, o)


class Summary(unittest.TestCase):
    def test_guest_network_and_strangers_are_left_out(self):
        rows = [row(60), row(60, dev='192.168.2.100', name='guest-phone'), row(60, dev='8.8.8.8'), row(60, dev='')]
        d = ds.summarize(rows, NOW, {}, OLD)
        self.assertEqual([x['ip'] for x in d['devices']], ['192.168.1.103'])

    def test_older_than_a_day_is_not_counted(self):
        d = ds.summarize([row(60), row(25 * 3600)], NOW, {}, OLD)
        self.assertEqual(d['devices'][0]['n'], 1)

    def test_sites_are_grouped_and_hours_add_up(self):
        rows = [row(60, site='rr1---sn-x.googlevideo.com', i=500), row(120, site='rr2---sn-y.googlevideo.com', i=700), row(7200, site='www.bbc.co.uk', i=50)]
        d = ds.summarize(rows, NOW, {}, OLD)['devices'][0]
        self.assertEqual([t['what'] for t in d['top']], ['googlevideo.com', 'bbc.co.uk'])
        self.assertEqual(d['top'][0]['in'], 1200)
        self.assertEqual(sum(d['hours']), d['in'] + d['out'])
        self.assertEqual(len(d['hours']), 24)

    def test_new_only_after_enough_learning(self):
        seen = {'192.168.1.103|apple.com': [NOW - 10 * 86400, NOW - 86400]}
        rows = [row(60), row(60, site='brand-new.example.org')]
        d = ds.summarize(rows, NOW, seen, OLD)['devices'][0]
        self.assertEqual(d['new'], ['example.org'])
        self.assertEqual(d['new_n'], 1)
        d2 = ds.summarize(rows, NOW, {}, NOW - 86400)['devices'][0]      # only one day learned: nothing called new
        self.assertEqual(d2['new'], [])

    def test_learn_marks_older_use(self):
        seen = {}
        ds.learn([row(5 * 86400, site='cdn.example.org')], seen)
        d = ds.summarize([row(60, site='x.example.org')], NOW, seen, OLD)['devices'][0]
        self.assertEqual(d['new'], [])

    def test_hostile_site_names_are_dropped(self):
        rows = [row(60, site='<script>alert(1)</script>'), row(60, site='évil.com'), row(60, site='1.2.3.4'), row(60, site='a' * 200 + '.com')]
        d = ds.summarize(rows, NOW, {}, OLD)['devices'][0]
        self.assertEqual([t['what'] for t in d['top']], ['17.253.1.1'])        # falls back to the plain address
        self.assertTrue(all(t['ip'] == '17.253.1.1' for t in d['top']))   # kept only for the flag

    def test_device_names_are_plain(self):
        d = ds.summarize([row(60, name='<b>Bob\'s "phone"</b>')], NOW, {}, OLD)['devices'][0]
        self.assertEqual(d['name'], 'bBobs phoneb')

    def test_private_destinations_are_not_listed(self):
        d = ds.summarize([row(60, remote='192.168.40.1', site='')], NOW, {}, OLD)['devices'][0]
        self.assertEqual(d['top'], [])
        self.assertEqual(d['dests'], [])


class Check(unittest.TestCase):
    def good(self):
        return json.loads(json.dumps(ds.summarize([row(60), row(120, site='x.example.org')], NOW, {}, OLD)))

    def test_round_trip(self):
        d = self.good()
        self.assertEqual(ds.check(d, NOW), ds.check(ds.check(d, NOW), NOW))
        self.assertEqual(len(ds.check(d, NOW)['devices']), 1)

    def test_old_summary_refused(self):
        d = self.good(); d['at'] = int(NOW - 3600)
        with self.assertRaises(ValueError):
            ds.check(d, NOW)

    def test_bad_parts_dropped(self):
        d = self.good()
        x = d['devices'][0]
        x['name'] = '<img src=x onerror=1>'
        x['top'][0]['what'] = 'javascript:alert(1)'
        x['top'][0]['in'] = -5
        x['dests'].append(['10.0.0.1', 5])
        x['new'] = ['ok.example.com', '<bad>']
        d['devices'].append(dict(x, ip='192.168.2.5'))
        c = ds.check(d, NOW)
        self.assertEqual(len(c['devices']), 1)
        y = c['devices'][0]
        self.assertNotIn('<', y['name'])
        self.assertNotIn('javascript:alert(1)', [t['what'] for t in y['top']])
        self.assertNotIn(['10.0.0.1', 5], y['dests'])
        self.assertEqual(y['new'], ['ok.example.com'])

    def test_wrong_shapes_raise_cleanly(self):
        for bad in ({}, {'at': int(NOW)}, {'at': int(NOW), 'devices': [{'ip': '192.168.1.5'}]}):
            with self.assertRaises((KeyError, TypeError, ValueError, AttributeError)):
                ds.check(bad, NOW)


if __name__ == '__main__':
    unittest.main()


class MapServer(unittest.TestCase):
    """attackmap/gd_attackmap.py devices(): the second check, on the monitoring VM."""
    @classmethod
    def setUpClass(cls):
        import os, sys, tempfile
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ['GD_DEVSUM'] = os.path.join(cls.tmp.name, 's.json')
        sys.path.insert(0, str(HERE / 'attackmap'))
        import gd_attackmap as gd
        gd.DEVSUM = os.environ['GD_DEVSUM']
        cls.gd = gd
        cls.store = type('S', (), {'locate': lambda self, ip: {'iso': 'US', 'country': 'United States', 'lat': 0, 'lon': 0} if ip.startswith('17.') else None})()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def put(self, d):
        with open(self.gd.DEVSUM, 'w') as f:
            json.dump(d, f)

    def test_addresses_become_countries(self):
        import time
        d = ds.summarize([(time.time() - 60, '192.168.1.103', 'iPhone', '17.253.1.1', 443, 'a.apple.com', 5000, 10)], time.time(), {}, OLD)
        self.put(d)
        out = self.gd.devices(self.store)
        x = out['devices'][0]
        self.assertFalse(out['old'])
        self.assertNotIn('dests', x)
        self.assertEqual(x['countries'], [{'iso': 'US', 'country': 'United States', 'b': 5010}])
        self.assertEqual(x['top'][0]['iso'], 'US')

    def test_hostile_file_is_cleaned(self):
        import time
        self.put({'at': int(time.time()), 'devices': [
            {'ip': '192.168.1.5', 'name': '<script>', 'in': 'x', 'out': -1, 'n': 1, 'hours': [0] * 24, 'new': ['<b>', 'ok.example.com'], 'new_n': 2,
             'top': [{'what': '"><img>', 'ip': '', 'port': 1, 'in': 1, 'out': 1, 'n': 1, 'new': 'yes'}], 'dests': [['17.0.0.1', 'lots']]},
            {'ip': '192.168.2.9', 'name': 'guest', 'in': 1, 'out': 1, 'n': 1, 'hours': [0] * 24, 'new': [], 'new_n': 0, 'top': [], 'dests': []}]})
        out = self.gd.devices(self.store)
        self.assertEqual(len(out['devices']), 1)
        x = out['devices'][0]
        self.assertEqual((x['name'], x['in'], x['out'], x['top'], x['new']), ('script', 0, 0, [], ['ok.example.com']))

    def test_broken_file_gives_empty(self):
        with open(self.gd.DEVSUM, 'w') as f:
            f.write('{not json')
        self.assertEqual(self.gd.devices(self.store)['devices'], [])

    def test_kiosk_is_refused_by_default(self):
        self.assertIn('192.168.1.101', self.gd.DEVICES_DENY)
