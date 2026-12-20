"""Tests for defend/gd_defend.py. No router, network or Wazuh needed.  Run: python tests/test_gd_defend.py"""
import json, os, pathlib, re, sys, tempfile, time, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'defend'))
sys.dont_write_bytecode = True
import gd_defend as g

T0 = 1797350000.0


def alert(rule, at=T0, **paths):
    a = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(at)) + '.000+0000',
         'rule': {'id': rule, 'level': 12, 'description': 'test'}, 'agent': {'name': 'x'}}
    for p, v in paths.items():
        d = a
        *head, last = p.split('__')
        for k in head:
            d = d.setdefault(k, {})
        d[last] = v
    return a


def ids(src, dst, **k): return alert('100320', data__src_ip=src, data__dest_ip=dst, **k)
def ssh(src, **k): return alert('100310', data__srcip=src, **k)


class Target(unittest.TestCase):
    def check(self, a, want):
        self.assertEqual(str(g.target(a)), str(want))

    def test_each_trigger(self):
        self.check(ids('45.33.32.156', '192.168.1.101'), '45.33.32.156')
        self.check(ids('192.168.1.102', '45.33.32.156'), '45.33.32.156')           # outbound
        self.check(ssh('45.33.32.156'), '45.33.32.156')
        self.check(alert('100316', data__srcip='::ffff:45.33.32.156'), '45.33.32.156')
        self.check(alert('100301', data__win__eventdata__ipAddress='45.33.32.156'), '45.33.32.156')
        self.check(alert('100402', data__win__eventdata__destinationIp='45.33.32.156',
                         data__win__eventdata__sourceIp='192.168.1.198'), '45.33.32.156')
        self.check(ssh('2a00:800:1010::1'), '2a00:800:1010::1')

    def test_home_and_reserved_never(self):
        for ip in ('192.168.1.198', '192.168.40.1', '10.0.0.1', '172.20.1.1', '100.101.1.1', '127.0.0.1', '169.254.1.1', '224.0.0.1',
                   '255.255.255.255', '0.0.0.0', 'fe80::1', 'fd7a::1', '::1', 'ff02::1', '::ffff:192.168.1.5', '-', '', 'evil; reboot',
                   '45.33.32.156; reboot', '45.33.32.0/24', None, 7, ['45.33.32.156']):
            with self.subTest(ip):
                self.check(ssh(ip), None)

    def test_both_home_or_both_outside(self):
        self.check(ids('192.168.1.5', '192.168.1.101'), None)
        self.check(ids('45.33.32.156', '45.33.32.148'), None)

    def test_other_rules_ignored(self):
        for r in ('100321', '100401', '100344', '100341', '100380', '100305', '5710'):
            self.check(alert(r, data__srcip='45.33.32.156', data__src_ip='45.33.32.156'), None)


class Lists(unittest.TestCase):
    def test_python_list(self):
        for ip in ('203.0.113.75', '1.1.1.1', '198.51.100.22', '104.20.23.154', '172.64.1.1', '2606:4700::1', '2001:4860:4860::8888'):
            self.assertTrue(g.protected(g.ipaddress.ip_address(ip)), ip)
        self.assertFalse(g.protected(g.ipaddress.ip_address('45.33.32.156')))
        self.assertTrue(g.protected(g.ipaddress.ip_address('45.33.32.156'), {g.ipaddress.ip_address('45.33.32.156')}))

    def test_router_list_covers_ours(self):
        text = (ROOT / 'router' / 'gd-block').read_text()
        nets = []
        for block in re.findall(r'set never\d .*?elements = \{(.*?)\}', text, re.S):
            nets += [g.ipaddress.ip_network(x) for x in re.findall(r'[0-9a-f:.]+(?:/\d+)?', block)]
        self.assertGreater(len(nets), 40)
        for n in g.NEVER:
            self.assertTrue(any(n.version == r.version and n.subnet_of(r) for r in nets), n)


class Acting(unittest.TestCase):
    def setUp(self):
        self.t, self.log, self.calls, self.reply = T0, [], [], (True, 'ok blocked')
        def ask(*w):
            self.calls.append(w)
            return self.reply
        self.d = g.Defender(ask=ask, write=self.log.append, now=lambda: self.t, never=lambda now: {g.ipaddress.ip_address('45.45.45.45')})

    def outcomes(self): return [e['outcome'] for e in self.log]

    def test_block_once_then_again_after_expiry(self):
        self.assertEqual(self.d.handle(ssh('45.33.32.156', at=T0 - 2)), 'blocked')
        self.assertEqual(self.calls, [('add', '45.33.32.156')])
        self.assertEqual(self.log[0]['response_s'], 2)
        self.assertIsNone(self.d.handle(ssh('45.33.32.156')))
        self.t += 3601
        self.assertEqual(self.d.handle(ssh('45.33.32.156', at=self.t)), 'blocked')

    def test_never_list_is_not_sent_to_router(self):
        for ip in ('1.1.1.1', '104.20.23.154', '45.45.45.45'):
            self.assertEqual(self.d.handle(ssh(ip)), 'refused')
            self.assertIsNone(self.d.handle(ssh(ip)))
        self.assertEqual(self.calls, [])

    def test_old_alert_ignored(self):
        self.assertIsNone(self.d.handle(ssh('45.33.32.156', at=T0 - 301)))
        self.assertIsNone(self.d.handle(dict(ssh('45.33.32.156'), timestamp='junk')))
        self.assertEqual(self.calls, [])

    def test_hourly_limit_warns_once(self):
        for i in range(15):
            self.d.handle(ssh(f'45.33.32.{i + 1}'))
        self.assertEqual(self.outcomes(), ['blocked'] * 10 + ['limit'])
        self.assertEqual(len(self.calls), 10)
        self.t += 3601
        self.assertEqual(self.d.handle(ssh('45.33.32.99', at=self.t)), 'blocked')

    def test_active_limit(self):
        self.d.active = {f'45.34.0.{i}': {'expires': T0 + 999} for i in range(50)}
        self.assertEqual(self.d.handle(ssh('45.33.32.156')), 'limit')
        self.assertEqual(self.calls, [])

    def test_router_down(self):
        self.reply = (False, 'router did not answer')
        self.assertEqual(self.d.handle(ssh('45.33.32.156')), 'failed')
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.d.active, {})
        self.assertIsNone(self.d.handle(ssh('45.33.32.156')))
        self.t += 61
        self.reply = (True, 'ok blocked')
        self.assertEqual(self.d.handle(ssh('45.33.32.156', at=self.t)), 'blocked')

    def test_router_refuses_or_errors(self):
        self.reply = (False, 'refused never-block list')
        self.assertEqual(self.d.handle(ssh('45.33.32.156')), 'refused')
        self.reply = (False, 'error could not add')
        self.assertEqual(self.d.handle(ssh('45.33.32.157')), 'failed')
        self.assertEqual(self.d.active, {})

    def test_port_4444_mentions_vpn(self):
        self.d.handle(alert('100402', data__win__eventdata__destinationIp='45.33.32.156'))
        self.assertIn('VPN', self.log[0]['note'])

    def test_sync_follows_router(self):
        self.d.handle(ssh('45.33.32.156')); self.d.handle(ssh('45.33.32.157'))
        self.reply = (True, '{"nftables":[{"metainfo":{}},{"set":{"name":"bad4","elem":[{"elem":{"val":"45.33.32.157","timeout":3600,"expires":100}}]}}]}\n'
                            '{"nftables":[{"set":{"name":"bad6"}}]}')
        self.assertTrue(self.d.sync())
        self.assertEqual(list(self.d.active), ['45.33.32.157'])
        self.assertEqual(self.d.active['45.33.32.157']['rule'], '100310')
        self.assertEqual(self.d.active['45.33.32.157']['expires'], T0 + 100)
        self.reply = (False, 'router did not answer')
        self.assertFalse(self.d.sync())
        self.assertEqual(list(self.d.active), ['45.33.32.157'])


class Tailing(unittest.TestCase):
    def test_starts_at_end_and_survives_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'alerts.json')
            open(p, 'wb').write(b'old\n')
            t = g.Tail(p)
            self.assertEqual(t.lines(), [])
            with open(p, 'ab') as f: f.write(b'new1\nhal')
            self.assertEqual(t.lines(), [b'new1'])
            with open(p, 'ab') as f: f.write(b'f\n')
            self.assertEqual(t.lines(), [b'half'])
            if os.name == 'nt':                       # Windows cannot rotate an open file: test shrinking instead
                open(p, 'wb').write(b'day2\n')
            else:
                os.rename(p, p + '.1'); open(p, 'wb').write(b'day2\n')
            got = t.lines() + t.lines()
            self.assertEqual(got, [b'day2'])
            t.f.close()

    def test_parse(self):
        line = json.dumps(ssh('45.33.32.156'), separators=(',', ':')).encode()
        self.assertEqual(str(g.target(g.parse(line))), '45.33.32.156')
        self.assertIsNone(g.parse(b'{"id":"100310" broken'))
        fake = json.dumps({'rule': {'id': '5710'}, 'full_log': '{"id":"100310"}', 'data': {'srcip': '45.33.32.156'}}, separators=(',', ':')).encode()
        self.assertIsNone(g.target(g.parse(fake) or {}))


if __name__ == '__main__':
    unittest.main()
