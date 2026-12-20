"""Tests for setup/gd_netcheck.py: it reports a change once, stays quiet while nothing new happens, says when it is fixed,
and never treats "could not tell" as a change."""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'setup'))
sys.dont_write_bytecode = True
import gd_netcheck as nc  # noqa: E402

ENV = {'GD_ROUTER': '192.168.1.1', 'GD_LAN': '192.168.1.0/24', 'GD_MONITOR_HOST': '192.168.1.20', 'GD_HOME_IP': '203.0.113.7'}


def probes(gw='192.168.1.1', addrs=(('192.168.1.20', '192.168.1.0/24'),), public='203.0.113.7'):
    return dict(route=lambda: ('eth0', gw), addrs=lambda iface: list(addrs), public=lambda: public)


class NetCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = pathlib.Path(self.tmp.name)
        self.state, self.log = d / 'state.json', d / 'log' / 'netcheck.json'

    def tearDown(self):
        self.tmp.cleanup()

    def run_check(self, env=ENV, **kw):
        return nc.check(env, state_file=self.state, log_file=self.log, **probes(**kw))

    def lines(self):
        return [json.loads(l) for l in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_all_matches_is_quiet(self):
        self.assertIsNone(self.run_check())
        self.assertEqual(self.lines(), [])

    def test_new_router_reported_once_then_fixed(self):
        e = self.run_check(gw='10.0.0.1', addrs=(('10.0.0.5', '10.0.0.0/24'),))
        self.assertEqual(e['gd_net'], 'changed')
        self.assertEqual(set(e['changes']), {'router', 'network', 'this machine'})
        self.assertIn('router 192.168.1.1 -> 10.0.0.1', e['what'])
        self.assertIsNone(self.run_check(gw='10.0.0.1', addrs=(('10.0.0.5', '10.0.0.0/24'),)))   # same again: quiet
        self.assertEqual(self.run_check()['gd_net'], 'ok')                                       # back to normal
        self.assertEqual([l['gd_net'] for l in self.lines()], ['changed', 'ok'])

    def test_public_ip_change_warns_about_never_block_list(self):
        e = self.run_check(public='198.51.100.9')
        self.assertEqual(list(e['changes']), ['public IP'])
        self.assertIn('never-block', e['note'])

    def test_unknown_is_not_a_change(self):
        self.assertIsNone(self.run_check(public=None))
        self.assertIsNone(nc.check(ENV, state_file=self.state, log_file=self.log,
                                   route=lambda: (None, None), addrs=lambda i: [], public=lambda: None))

    def test_extra_address_on_same_interface_is_fine(self):
        self.assertIsNone(self.run_check(addrs=(('172.17.0.1', '172.17.0.0/16'), ('192.168.1.20', '192.168.1.0/24'))))

    def test_empty_settings_are_not_checked(self):
        self.assertIsNone(self.run_check(env={'GD_ROUTER': '192.168.1.1'}, public='198.51.100.9',
                                         addrs=(('10.9.9.9', '10.9.9.0/24'),)))

    def test_rule_file_matches_the_log_field(self):
        rules = (ROOT / 'wazuh/golden_dome_netcheck_rules.xml').read_text()
        self.assertIn('<field name="gd_net">^changed$</field>', rules)
        self.assertIn('rule id="100460" level="10"', rules)


if __name__ == '__main__':
    unittest.main()
