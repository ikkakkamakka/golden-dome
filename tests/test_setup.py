"""Tests for setup/gd_setup.py against a scratch folder standing in for / (no root, no systemd, no Wazuh needed).
Commands are only printed in this mode; files are really written under the scratch folder."""
import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest

SCRATCH = tempfile.TemporaryDirectory(prefix='gd-setup-test-')
os.environ['GD_SETUP_ROOT'] = SCRATCH.name
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'setup'))
sys.dont_write_bytecode = True
import gd_setup as gs  # noqa: E402

DETECTED = {'GD_LAN': '192.168.1.0/24', 'GD_ROUTER': '192.168.1.1', 'GD_ROUTER_TYPE': 'none', 'GD_MONITOR_HOST': '192.168.1.20',
            'GD_MAP_URL': 'http://192.168.1.20:8088', 'GD_HOME_IP': '203.0.113.7', 'GD_TZ': 'Europe/London', 'GD_PC_AGENT': 'DESKTOP-1',
            'GD_LAYOUT': 'onebox', 'GD_HOST_LABEL': 'HOST', '_router_looks': 'unknown router (watch-only)', '_iface': 'eth0',
            '_dns': '192.168.1.1', '_agents': 'DESKTOP-1'}
OSSEC_CONF = '<ossec_config>\n  <global>\n  </global>\n</ossec_config>\n'


def scratch(path):
    return pathlib.Path(SCRATCH.name) / path.lstrip('/')


def fresh():
    import shutil
    for child in pathlib.Path(SCRATCH.name).iterdir():
        shutil.rmtree(child) if child.is_dir() else child.unlink()
    scratch('/var/ossec/etc/shared/default').mkdir(parents=True)
    scratch('/var/ossec/etc/ossec.conf').write_text(OSSEC_CONF)
    scratch('/var/ossec/etc/shared/default/agent.conf').write_text('<agent_config>\n</agent_config>\n')


def run(*argv, answers=()):
    feed = iter(answers)
    buf = io.StringIO()
    old = gs.detect
    gs.detect = lambda lookup_public=True: dict(DETECTED)
    try:
        with contextlib.redirect_stdout(buf):
            code = gs.main(list(argv), ask=lambda prompt='': next(feed, ''))
    finally:
        gs.detect = old
    return code, buf.getvalue()


class Detection(unittest.TestCase):
    def test_default_route(self):
        f = scratch('/route')
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text('Iface\tDestination\tGateway\tFlags\n'
                     'eth0\t0001A8C0\t00000000\t0001\n'
                     'eth0\t00000000\t0101A8C0\t0003\n')
        self.assertEqual(gs.default_route(str(f)), ('eth0', '192.168.1.1'))

    def test_router_guess(self):
        self.assertEqual(gs.guess_router('192.168.1.1', lambda u: '<a href="/cgi-bin/luci">LuCI</a>')[0], 'openwrt')
        kind, looks = gs.guess_router('192.168.1.1', lambda u: '<title>OPNsense</title>')
        self.assertIsNone(kind)
        self.assertIn('OPNsense', looks)
        self.assertEqual(gs.guess_router('192.168.1.1', lambda u: 1 / 0)[0], None)

    def test_public_ip(self):
        self.assertEqual(gs.public_ip(lambda u: 'fl=1\nip=203.0.113.9\nts=1\n'), '203.0.113.9')
        self.assertEqual(gs.public_ip(lambda u: 'ip=not-an-ip\n'), '')


class Settings(unittest.TestCase):
    def test_render_keeps_comments_and_quotes(self):
        text = gs.render_env({'GD_LAN': '10.0.0.0/24', 'GD_HOME_LABEL': 'MY DOME', 'GD_NEW_THING': 'x'})
        self.assertIn('GD_LAN=10.0.0.0/24\n', text)
        self.assertIn('GD_HOME_LABEL="MY DOME"\n', text)
        self.assertIn('# Golden Dome settings', text)
        self.assertIn('GD_NEW_THING=x', text)
        self.assertEqual(text.count('GD_LAN='), 1)

    def test_values_round_trip(self):
        p = scratch('/x.env')
        p.write_text(gs.render_env({'GD_HOME_LABEL': 'MY DOME', 'GD_ROUTER': '192.168.1.1'}))
        self.assertEqual(gs.read_env(p)['GD_HOME_LABEL'], 'MY DOME')

    def test_confirm_lets_you_fix_a_value(self):
        answers = iter(['2', '192.168.1.254', ''])
        with contextlib.redirect_stdout(io.StringIO()):
            s = gs.confirm(DETECTED, ask=lambda p='': next(answers))
        self.assertEqual(s['GD_ROUTER'], '192.168.1.254')

    def test_confirm_refuses_nonsense(self):
        answers = iter(['1', 'not a network', ''])
        with contextlib.redirect_stdout(io.StringIO()):
            s = gs.confirm(DETECTED, ask=lambda p='': next(answers))
        self.assertEqual(s['GD_LAN'], '192.168.1.0/24')

    def test_suggested_parts(self):
        self.assertEqual(gs.choose_parts(DETECTED, yes=True), ['rules', 'map', 'health', 'storage'])
        self.assertIn('defend', gs.choose_parts(dict(DETECTED, GD_ROUTER_TYPE='openwrt'), yes=True))
        with self.assertRaises(SystemExit):
            gs.choose_parts(DETECTED, given='map,toaster')

    def test_router_scripts_get_your_network(self):
        text = gs.router_script('gd-conns', {'GD_LAN': '10.20.0.0/16'})
        self.assertIn(r'/^10\.20\./', text)
        self.assertNotIn('GD_LAN_RE', text)

    def test_rules_get_your_addresses(self):
        f = ROOT / 'wazuh/golden_dome_ids_rules.xml'
        text = gs.rule_text(f, {'GD_HOME_IP': '203.0.113.7,203.0.113.8', 'GD_ADMIN_PC': '192.168.1.50'})
        self.assertIn('<srcip>203.0.113.7</srcip>', text)
        self.assertIn(r'192\.168\.1\.50 - -', text)
        empty = gs.rule_text(f, {})
        self.assertIn('<srcip>0.0.0.0</srcip>', empty)
        self.assertNotIn('GD_', empty.replace('GD_ADMIN_PC', ''))


class InstallAndRemove(unittest.TestCase):
    def setUp(self):
        fresh()

    def test_dry_run_changes_nothing(self):
        code, text = run('--dry-run', '--yes', '--no-public-ip')
        self.assertEqual(code, 0)
        self.assertIn('Dry run: nothing was changed', text)
        self.assertFalse(scratch('/etc/golden-dome/golden-dome.env').exists())
        self.assertFalse(scratch('/opt/gd-attackmap').exists())
        self.assertEqual(scratch('/var/ossec/etc/ossec.conf').read_text(), OSSEC_CONF)

    def test_install_then_uninstall_everything(self):
        code, text = run('--yes', '--no-public-ip', '--parts', 'rules,map,health,storage,defend')
        self.assertEqual(code, 0, text)
        env = gs.read_env(scratch('/etc/golden-dome/golden-dome.env'))
        self.assertEqual((env['GD_ROUTER'], env['GD_TZ'], env['GD_ROUTER_TYPE']), ('192.168.1.1', 'Europe/London', 'none'))
        for f in ('/opt/gd-attackmap/gd_attackmap.py', '/opt/gd-attackmap/static/index.html', '/etc/systemd/system/gd-attackmap.service',
                  '/opt/gd-sky/gd_sky.py', '/etc/systemd/system/gd-sky.service.d/dns.conf', '/usr/local/sbin/gd-health-lights',
                  '/opt/gd-defend/gd_router.py', '/var/ossec/etc/rules/golden_dome_ids_rules.xml',
                  '/var/ossec/etc/decoders/golden_dome_router_decoders.xml'):
            self.assertTrue(scratch(f).exists(), f)
        conf = scratch('/var/ossec/etc/ossec.conf').read_text()
        self.assertIn('<location>/var/log/gd-defend/actions.json</location>', conf)
        self.assertIn('<location>/var/log/golden-dome/netcheck.json</location>', conf)
        self.assertTrue(scratch('/etc/systemd/system/gd-netcheck.timer').exists())
        self.assertTrue(scratch('/var/ossec/etc/rules/golden_dome_netcheck_rules.xml').exists())
        self.assertIn('Sysmon/Operational', scratch('/var/ossec/etc/shared/default/agent.conf').read_text())
        self.assertIn('IPAddressAllow=192.168.1.1', scratch('/etc/systemd/system/gd-sky.service.d/dns.conf').read_text())
        self.assertIn('<srcip>203.0.113.7</srcip>', scratch('/var/ossec/etc/rules/golden_dome_ids_rules.xml').read_text())
        manifest = json.loads(scratch('/var/lib/golden-dome/installed.json').read_text())
        self.assertEqual(set(manifest), {'_settings', 'rules', 'map', 'health', 'storage', 'defend'})

        for d in ('/var/lib/gd-sky', '/var/lib/gd-netcheck', '/var/log/golden-dome'):      # pretend the services ran
            scratch(d).mkdir(parents=True, exist_ok=True)
        code, again = run('--yes', '--no-public-ip', '--parts', 'rules,map')         # re-running is safe
        self.assertEqual(code, 0)
        self.assertEqual(scratch('/var/ossec/etc/ossec.conf').read_text().count('gd-defend/actions.json'), 1)

        code, text = run('--uninstall')
        self.assertEqual(code, 0, text)
        for f in ('/opt/gd-attackmap', '/opt/gd-sky', '/etc/systemd/system/gd-attackmap.service', '/usr/local/sbin/gd-health-lights',
                  '/var/ossec/etc/rules/golden_dome_ids_rules.xml', '/etc/golden-dome/golden-dome.env'):
            self.assertFalse(scratch(f).exists(), f)
        self.assertNotIn('gd-defend', scratch('/var/ossec/etc/ossec.conf').read_text())
        self.assertNotIn('Sysmon', scratch('/var/ossec/etc/shared/default/agent.conf').read_text())
        self.assertFalse(scratch('/var/lib/golden-dome').exists())
        for d in ('/var/lib/gd-sky', '/var/lib/gd-netcheck', '/var/log/golden-dome'):      # made by systemd on first run
            self.assertFalse(scratch(d).exists(), d)
        self.assertEqual(list(scratch('/var/ossec/etc').glob('*.gd-backup-*')), [])

    def test_uninstall_one_part(self):
        run('--yes', '--no-public-ip', '--parts', 'map,health')
        run('--uninstall', 'health')
        self.assertFalse(scratch('/usr/local/sbin/gd-health-lights').exists())
        self.assertTrue(scratch('/opt/gd-attackmap/gd_attackmap.py').exists())

    def test_no_wazuh_stops_with_the_install_command(self):
        scratch('/var/ossec/etc/ossec.conf').unlink()
        code, text = run('--yes', '--no-public-ip', '--parts', 'map')
        self.assertEqual(code, 1)
        self.assertIn('wazuh-install.sh -a', text)
        self.assertFalse(scratch('/opt/gd-attackmap').exists())

    def test_openwrt_defend_uses_a_restricted_key(self):
        global DETECTED
        saved = DETECTED
        DETECTED = dict(DETECTED, GD_ROUTER_TYPE='openwrt')
        try:
            code, text = run('--yes', '--no-public-ip', '--parts', 'defend')
        finally:
            DETECTED = saved
        self.assertEqual(code, 0, text)
        self.assertIn('ssh root@192.168.1.1', text)
        self.assertIn('192.168.1.1 ssh-ed25519', scratch('/etc/gd-defend/known_hosts').read_text())


if __name__ == '__main__':
    unittest.main()
