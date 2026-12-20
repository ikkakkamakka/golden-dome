"""Tests for defend/gd_router.py (router backends) and how gd_defend uses them. No router needed."""
import pathlib, subprocess, sys, time, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'defend'))
sys.dont_write_bytecode = True
import gd_router as r
import gd_defend as g

T0 = 1797350000.0


def ssh_alert(ip, at=T0):
    return {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(at)) + '.000+0000',
            'rule': {'id': '100310', 'level': 12, 'description': 'test'}, 'agent': {'name': 'x'}, 'data': {'srcip': ip}}


class Pick(unittest.TestCase):
    def test_default_is_none(self):
        self.assertIsInstance(r.backend(''), r.NoRouter)

    def test_known_names(self):
        self.assertIsInstance(r.backend('OpenWrt'), r.OpenWrt)
        self.assertIsInstance(r.backend('none'), r.NoRouter)

    def test_unknown_name_stops(self):
        with self.assertRaises(SystemExit):
            r.backend('netgear')


class OpenWrtCommand(unittest.TestCase):
    def test_ssh_is_locked_down(self):
        seen = {}
        def run(cmd, **k):
            seen['cmd'] = cmd
            return subprocess.CompletedProcess(cmd, 0, 'ok blocked 45.33.32.156\n', '')
        ok, text = r.OpenWrt('192.0.2.1', 2222, '/etc/gd-defend', run).ask('add', '45.33.32.156')
        self.assertEqual((ok, text), (True, 'ok blocked 45.33.32.156'))
        cmd = seen['cmd']
        for want in ('BatchMode=yes', 'StrictHostKeyChecking=yes', 'IdentitiesOnly=yes', 'root@192.0.2.1', 'add 45.33.32.156'):
            self.assertIn(want, cmd)
        self.assertEqual(cmd[cmd.index('-p') + 1], '2222')

    def test_no_answer(self):
        def run(cmd, **k):
            raise subprocess.TimeoutExpired(cmd, 12)
        self.assertEqual(r.OpenWrt('192.0.2.1', run=run).ask('ping'), (False, 'router did not answer'))


class WatchOnly(unittest.TestCase):
    def setUp(self):
        self.log = []
        self.d = g.Defender(ask=r.NoRouter().ask, write=self.log.append, now=lambda: T0, never=lambda now: set())

    def test_records_but_never_blocks(self):
        self.assertEqual(self.d.handle(ssh_alert('45.33.32.156')), 'watched')
        self.assertEqual(self.d.active, {})
        self.assertIn('no router', self.log[0]['note'])
        self.assertIsNone(self.d.handle(ssh_alert('45.33.32.156')))      # quiet for an hour, like a block

    def test_never_list_still_wins(self):
        d = g.Defender(ask=r.NoRouter().ask, write=self.log.append, now=lambda: T0, never=lambda now: set())
        self.assertEqual(d.handle(ssh_alert('1.1.1.1')), 'refused')


if __name__ == '__main__':
    unittest.main()
