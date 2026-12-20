import importlib
import json
import os
import pathlib
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'cloudflare'))
Z1, Z2 = 'a' * 32, 'b' * 32


def load(zones_env):
    os.environ['GD_CF_ZONES'] = zones_env
    import gd_cf_edge
    return importlib.reload(gd_cf_edge)


def rows(host, ray, ts=None, ip='45.33.32.85'):
    ts = ts or datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return {'data': {'viewer': {'zones': [{'firewallEventsAdaptive': [
        {'action': 'block', 'clientIP': ip, 'clientRequestHTTPHost': host, 'clientRequestPath': '/.env', 'datetime': ts, 'rayName': ray}]}]}}}


class Zones(unittest.TestCase):
    def tearDown(self):
        os.environ.pop('GD_CF_ZONES', None)

    def test_star_lists_every_visible_zone_and_checks_answers(self):
        m = load('*')
        pages = {1: {'success': True, 'result_info': {'total_pages': 2}, 'result': [
                     {'name': 'example-lab.org', 'id': Z1}, {'name': 'evil"name', 'id': Z2}, {'name': 'ok.org', 'id': 'not-an-id'}]},
                 2: {'success': True, 'result_info': {'total_pages': 2}, 'result': [{'name': 'Second.NET', 'id': Z2}]}}
        m.call = lambda path, body=None: pages[int(path.split('&page=')[1])]
        self.assertEqual(m.zones(), {'second.net': Z2, 'example-lab.org': Z1})

    def test_named_list_and_default(self):
        m = load('one.com, two.com')
        m.call = lambda path, body=None: {'success': True, 'result': [{'id': Z1 if 'name=one' in path else Z2}]}
        self.assertEqual(m.zones(), {'one.com': Z1, 'two.com': Z2})
        os.environ.pop('GD_CF_ZONES')
        import gd_cf_edge
        self.assertEqual(importlib.reload(gd_cf_edge).ZONES, ['example-lab.org'])

    def test_nothing_visible_is_an_error(self):
        m = load('*')
        m.call = lambda path, body=None: {'success': True, 'result': []}
        with self.assertRaises(RuntimeError):
            m.zones()

    def test_old_state_moves_to_the_old_zone_only(self):
        m = load('*')
        st = {'since': '2026-12-17T09:00:00Z', 'rays': ['r1']}
        self.assertEqual(m.zone_state(st, Z2, False), {})
        self.assertIn('since', st)                          # not lost to another zone
        self.assertEqual(m.zone_state(st, Z1, True), {'since': '2026-12-17T09:00:00Z', 'rays': ['r1']})
        self.assertNotIn('since', st)

    def test_cycle_polls_each_zone_and_one_failure_does_not_stop_others(self):
        m = load('*')
        with tempfile.TemporaryDirectory() as d:
            m.OUT = os.path.join(d, 'edge.json')

            def call(path, body):
                if body['variables']['zone'] == Z1:
                    raise RuntimeError('HTTP 500 from Cloudflare')
                return rows('second.net', 'ray2')
            m.call = call
            st = {}
            self.assertEqual(m.cycle({'example-lab.org': Z1, 'second.net': Z2}, st), 1)
            lines = [json.loads(x) for x in open(m.OUT)]
            self.assertEqual([(x['cf_host'], x['cf_ray']) for x in lines], [('second.net', 'ray2')])
            self.assertEqual(st['zones'][Z2]['rays'], ['ray2'])
            m.cycle({'second.net': Z2}, st)                    # same event again: not written twice
            self.assertEqual(len(open(m.OUT).readlines()), 1)


if __name__ == '__main__':
    unittest.main()
