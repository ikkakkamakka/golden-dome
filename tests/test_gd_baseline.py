"""Tests for defend/gd_baseline.py. No network or Wazuh needed.  Run: python tests/test_gd_baseline.py"""
import ipaddress, json, os, pathlib, struct, sys, tempfile, time, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'defend'))
sys.dont_write_bytecode = True
import gd_baseline as g

T0 = 1797336000 // 86400 * 86400
DAY = 86400
DISCORD = r'C:\Users\alice\AppData\Local\Discord\app-1.0.9273\Discord.exe'
PS = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'


class FakeCountry:
    def get(self, ip):
        return {'45': 'US', '80': 'GB', '5.': 'RU'}.get(str(ip)[:2], '??')


def ev(at, data, host='WORKSTATION', **more):
    return dict({'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(at)) + '.000+0000',
                 'agent': {'name': host}, 'data': data}, **more)


def sysmon(at, code, **fields):
    fields = {k: v.replace('\\', '\\\\') if isinstance(v, str) else v for k, v in fields.items()}     # as Wazuh writes them
    return ev(at, {'win': {'system': {'eventID': str(code), 'channel': 'Microsoft-Windows-Sysmon/Operational'}, 'eventdata': fields}})


def start(at, parent, child): return sysmon(at, 1, parentImage=parent, image=child, commandLine='x --password hunter2')
def net(at, image, ip, port='443', proto='tcp', initiated='true'):
    return sysmon(at, 3, image=image, sourceIp='192.168.1.198', destinationIp=ip, destinationPort=port, protocol=proto, initiated=initiated)
def login(at, user, ip, host='golden-dome'):
    return ev(at, {'dstuser': user, 'srcip': ip}, host, rule={'groups': ['sshd', 'authentication_success']})


class Base(unittest.TestCase):
    def setUp(self):
        self.out = []
        self.reader = g.Reader(FakeCountry())
        self.w = g.Watcher(g.Memory(':memory:', learn=14, trust=5), self.reader, self.out.append)

    def seen(self):
        return [e for e in self.out if e['gd_baseline'] == 'first seen']

    def normal_life(self, days=20):
        for d in range(days):
            at = T0 + d * DAY
            self.w.handle(start(at, r'C:\Windows\explorer.exe', DISCORD))
            self.w.handle(start(at, r'C:\Windows\explorer.exe', PS))
            self.w.handle(net(at, DISCORD, '45.33.32.156'))
            self.w.handle(net(at, PS, '45.33.32.156'))
            self.w.handle(login(at, 'root', '192.168.1.198'))
        return T0 + days * DAY


class Paths(unittest.TestCase):
    def same(self, a, b): self.assertEqual(g.path(a), g.path(b))
    def differ(self, a, b): self.assertNotEqual(g.path(a), g.path(b))

    def test_updates_and_random_folders_are_the_same_program(self):
        self.same(DISCORD, DISCORD.replace('9273', '9300'))
        self.same(r'C:\Users\a\AppData\Local\Temp\54lbhw5x.tje\x.exe', r'C:\Users\a\AppData\Local\Temp\r5fseeyw.mij\x.exe')
        self.same(r'C:\Users\a\AppData\Local\Temp\bpz000t4.3ji\x.exe', r'C:\Users\a\AppData\Local\Temp\r5fseeyw.mij\x.exe')
        self.same(r'C:\Windows\SystemTemp\unzip45684_111\cr_e3540.tmp\x.exe', r'C:\Windows\SystemTemp\unzip98765_222\cr_0b12f.tmp\x.exe')
        self.same(r'C:\Windows\Temp\{e1234567-89ab-45d4-ab18-0123456789e3}\x.exe', r'C:\Windows\Temp\{00000007-1111-2222-b2bf-cfcc5ab1234b}\x.exe')
        self.same(r'C:\x\claude-code\2.1.345\a93061786b48\claude.exe', r'C:\x\claude-code\2.1.347\e269f208bade\claude.exe')
        self.same('C:\\\\Windows\\\\System32\\\\cmd.exe', r'c:\windows\system32\CMD.EXE')
        self.same(r'C:\Program Files\WindowsApps\OpenAI.Codex_26.1209.2770.0_x64__2p2nqsd0c76g0\codex.exe',
                  r'C:\Program Files\WindowsApps\OpenAI.Codex_27.1.1.0_x64__2p2nqsd0c76g0\codex.exe')

    def test_look_alikes_stay_different(self):
        self.differ(r'C:\Windows\System32\svchost.exe', r'C:\Windows\svchost.exe')
        self.differ(r'C:\Windows\System32\svchost.exe', r'C:\Windows\System32\svch0st.exe')
        self.differ(r'C:\Windows\System32\svchost.exe', r'C:\Users\a\AppData\Local\Temp\svchost.exe')
        self.differ(r'C:\Users\a\AppData\Local\Temp\evil.exe', r'C:\Users\a\AppData\Local\Temp\good.exe')
        self.differ(r'C:\Program Files\WindowsApps\A_1.0.0.0_x64__2p2nqsd0c76g0\a.exe', r'C:\Program Files\WindowsApps\A_1.0.0.0_x64__9z9z9z9z9z9z9\a.exe')

    def test_odd_input(self):
        for v in (None, 7, [], {}, '', '\x00\n\x1b[31m', 'x' * 100000, '\\\\?\\C:\\a.exe'):
            p = g.path(v)
            self.assertLessEqual(len(p), g.MAX_TEXT)
            self.assertTrue(p.isprintable())

    def test_domain(self):
        for name, want in (('www.example.com', 'example.com'), ('a.b.example.co.uk', 'example.co.uk'), ('Example.COM.', 'example.com'), ('localhost', None), ('', None)):
            self.assertEqual(g.domain(name), want)


class Pairs(Base):
    def p(self, e): return self.reader.pairs(e)

    def test_connections(self):
        d = g.path(DISCORD)
        self.assertEqual(self.p(net(T0, DISCORD, '45.33.32.156')), [('connects', d, 'US port 443')])
        self.assertEqual(self.p(net(T0, DISCORD, '45.33.32.156', '19310', 'udp')), [('connects', d, 'US port high/udp')])
        self.assertEqual(self.p(net(T0, DISCORD, '192.168.1.101', '22')), [('connects', d, '192.168.1.101 port 22')])
        self.assertEqual(self.p(net(T0, DISCORD, '10.0.0.30')), [('connects', d, 'private 10.0.0.0/24 port 443')])
        self.assertEqual(self.p(net(T0, DISCORD, '45.33.32.156', initiated='false')), [('connects', d, 'US port 443')])
        e = sysmon(T0, 3, image=DISCORD, sourceIp='80.1.2.3', destinationIp='192.168.1.198', destinationPort='5000', initiated='false', protocol='tcp')
        self.assertEqual(self.p(e), [('accepts', d, 'GB port 5000')])
        for ip in ('127.0.0.1', '::1', '0:0:0:0:0:0:0:1', 'fe80::1', '239.255.255.250', 'nonsense', None):
            self.assertEqual(self.p(net(T0, DISCORD, ip)), [])

    def test_browsers_only_skipped_at_their_real_place(self):
        real = r'C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe'
        self.assertEqual(self.p(net(T0, real, '45.33.32.156')), [])
        self.assertEqual(len(self.p(net(T0, r'C:\Users\a\AppData\Local\Temp\brave.exe', '45.33.32.156'))), 1)
        self.assertEqual(len(self.p(start(T0, real, PS))), 1)

    def test_other_kinds(self):
        d = g.path(DISCORD)
        self.assertEqual(self.p(sysmon(T0, 22, image=DISCORD, queryName='gw.discord.gg')), [('looks up', d, 'discord.gg')])
        self.assertEqual(self.p(sysmon(T0, 11, image=DISCORD, targetFilename=r'C:\Users\x\AppData\Local\Temp\a\b\c.DLL')),
                         [('writes program', d, r'c:\users\*\appdata\local\temp\*.dll')])
        self.assertEqual(self.p(sysmon(T0, 11, image=DISCORD, targetFilename=r'C:\x\photo.png')), [])
        self.assertEqual(self.p(sysmon(T0, 8, sourceImage=DISCORD, targetImage=PS)), [('runs code in', d, g.path(PS))])
        self.assertEqual(self.p(sysmon(T0, 6, imageLoaded=r'C:\a\b.sys', signed='false')), [('loads driver', 'windows', r'UNSIGNED c:\a\b.sys')])
        self.assertEqual(self.p(sysmon(T0, 7, image=DISCORD, imageLoaded=r'C:\a\b.dll', signed='false')), [('loads unsigned', d, r'c:\a\b.dll')])
        self.assertEqual(self.p(sysmon(T0, 7, image=DISCORD, imageLoaded=r'C:\a\b.dll', signed='true')), [])
        a = self.p(sysmon(T0, 13, image=r'C:\W\services.exe', targetObject=r'HKLM\Services\CDPUserSvc_10c2f2\ImagePath'))
        self.assertEqual(a, self.p(sysmon(T0, 13, image=r'C:\W\services.exe', targetObject=r'HKLM\Services\CDPUserSvc_77aa01\ImagePath')))

    def test_devices_and_logins(self):
        s = lambda a, b, sport, dport, sig='SURICATA x': ev(T0, {'event_type': 'alert', 'src_ip': a, 'dest_ip': b, 'src_port': sport, 'dest_port': dport, 'alert': {'signature': sig}}, 'golden-dome')
        self.assertEqual(self.p(s('192.168.1.102', '45.33.32.156', 50000, 80)), [('device contacts', '192.168.1.102', 'US port 80')])
        self.assertEqual(self.p(s('192.168.1.102', '45.33.32.156', 443, 50000)), [])
        self.assertEqual(self.p(s('45.33.32.156', '192.168.1.102', 80, 50000, 'ET MALWARE y')), [('network warning', '192.168.1.102', 'ET MALWARE y')])
        self.assertEqual(self.p(login(T0, 'root', '192.168.1.198')), [('login', 'root', '192.168.1.198')])
        self.assertEqual(self.p(login(T0, 'root', '45.33.32.156')), [('login', 'root', 'US 45.33.32.0/24')])

    def test_malformed_events(self):
        for data in (None, [], 'x', {'win': 5}, {'win': {'system': [], 'eventdata': 'x'}}, {'event_type': 'alert'},
                     {'event_type': 'alert', 'src_ip': 5, 'dest_ip': {}, 'alert': 'x'}, {'srcip': ['x'], 'dstuser': {}}):
            for rule in ({}, {'groups': ['authentication_success']}, {'groups': None}, 'x'):
                self.assertEqual(self.p(ev(T0, data, rule=rule)), [])
                self.w.handle(ev(T0, data, rule=rule))
        for code in (1, 3, 6, 7, 8, 11, 13, 22):
            for junk in ({}, {'image': 5}, {'image': 'a.exe', 'destinationIp': [], 'destinationPort': 'x', 'targetFilename': 3}):
                self.w.handle(ev(T0, {'win': {'system': {'eventID': str(code), 'channel': 'Sysmon'}, 'eventdata': junk}}))
        self.assertIsNone(g.parse(b'{"a":'))
        self.assertIsNone(g.parse(b'[' * 100000))
        self.assertIsNone(g.parse(b'[1]'))


class Learning(Base):
    def test_silent_while_learning_and_for_known_pairs(self):
        self.normal_life()
        self.assertEqual(self.seen(), [])

    def test_known_program_starts_powershell(self):
        at = self.normal_life()
        self.w.handle(start(at, DISCORD, PS))
        self.w.handle(start(at + 5, DISCORD, PS))
        (e,) = self.seen()
        self.assertEqual((e['outcome'], e['kind']), ('new behaviour', 'starts'))
        self.assertIn('would_phone', e)

    def test_everyday_helpers_are_not_phone_cases(self):
        at = self.normal_life()
        self.w.handle(start(at, DISCORD, r'C:\Windows\System32\reg.exe'))
        self.assertEqual(self.seen()[0]['outcome'], 'new behaviour')
        self.assertNotIn('would_phone', self.seen()[0])

    def test_new_program_is_only_noted(self):
        at = self.normal_life()
        new = r'C:\Program Files\New\new.exe'
        self.w.handle(start(at, new, PS))
        self.w.handle(start(at, r'C:\Windows\explorer.exe', r'C:\Program Files\Other\o.exe'))
        self.assertEqual([e['outcome'] for e in self.seen()], ['new program', 'new behaviour'])
        self.assertFalse(any('would_phone' in e for e in self.seen()))

    def test_destinations(self):
        at = self.normal_life()
        self.w.handle(net(at, DISCORD, '5.8.8.8'))                      # new country, web port: logged only
        self.w.handle(net(at, DISCORD, '5.8.8.8', '8443'))              # unusual port: candidate
        self.w.handle(net(at, DISCORD, '192.168.1.5', '8443'))         # at home: logged only
        self.w.handle(net(at, PS, '5.8.8.8', '8443'))                   # script tool: logged only
        self.assertEqual(['would_phone' in e for e in self.seen()], [False, True, False, False])

    def test_login_from_new_address(self):
        at = self.normal_life()
        self.w.handle(login(at, 'root', '192.168.1.77'))
        self.assertIn('would_phone', self.seen()[0])

    def test_each_kind_learns_on_its_own_clock(self):
        at = self.normal_life()
        self.w.handle(sysmon(at, 22, image=DISCORD, queryName='a.example.com'))       # first lookup event ever seen
        self.assertEqual(self.seen(), [])

    def test_never_stores_command_lines(self):
        at = self.normal_life()
        self.w.handle(start(at, DISCORD, PS))
        self.assertNotIn('hunter2', json.dumps(self.out) + '\n'.join(self.w.memory.db.iterdump()))

    def test_flood_is_bounded(self):
        at = self.normal_life()
        old, g.MAX_PAIRS = g.MAX_PAIRS, 500
        try:
            for i in range(3000):
                self.w.handle(start(at, r'C:\a\p%s.exe' % i, r'C:\b\q%s.exe' % i))
                self.w.handle(sysmon(at, 1, image=r'C:\c\z%s.exe' % i))
        finally:
            g.MAX_PAIRS = old
        count = lambda t: self.w.memory.db.execute('SELECT count(*) FROM ' + t).fetchone()[0]
        self.assertLessEqual(count('pair'), 500)
        self.assertLessEqual(count('actor'), 500)
        self.assertLessEqual(len(self.seen()), g.MAX_HOURLY)
        self.assertEqual(sum(e['gd_baseline'] == 'memory full' for e in self.out), 1)

    def test_daily_summary(self):
        self.normal_life(3)
        days = [e for e in self.out if e['gd_baseline'] == 'summary']
        self.assertEqual(len(days), 2)
        self.assertEqual(days[0]['events'], 5)

    def test_memory_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            name = os.path.join(d, 'b.db')
            m = g.Memory(name)
            self.assertEqual(m.note('h', 'starts', 'a\\a', 'b\\b', T0), 'learning')
            m.set('k', 'v'); m.commit(); m.db.close()
            m = g.Memory(name)
            self.assertIsNone(m.note('h', 'starts', 'a\\a', 'b\\b', T0 + 1))
            self.assertEqual((m.get('k'), m.size, m.actors), ('v', 1, 2))
            m.commit(); m.db.close()


class Files(unittest.TestCase):
    def test_tail_resumes_and_follows_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, 'a.json')
            open(f, 'wb').write(b'old\n')
            t = g.Tail(f)
            self.assertEqual(t.lines(), [])                    # first start: begins at the end
            with open(f, 'ab') as h: h.write(b'one\ntw')
            self.assertEqual(t.lines(), [b'one'])
            place = t.where(); t.f.close()
            with open(f, 'ab') as h: h.write(b'o\nthree\n')
            t = g.Tail(f, place)
            self.assertEqual(t.lines(), [b'two', b'three'])    # half line is read again in full
            t.f.close()
            t = g.Tail(f, [place[0] + 1, 3])                   # another file now: read it from the start
            self.assertEqual(t.lines()[0], b'old')
            if os.name != 'nt':
                os.rename(f, f + '.1')
                open(f, 'wb').write(b'new day\n')
                self.assertEqual(t.lines(), [])
                self.assertEqual(t.lines(), [b'new day'])
            t.f.close()

    def test_country_file(self):
        """A tiny hand-made country file: 45.0.0.0/8 is US, everything else unknown."""
        s = lambda x: bytes([0x40 | len(x)]) + x.encode()
        data = b'\xe1' + s('country') + b'\xe1' + s('iso_code') + s('US')
        for bits in (24, 28, 32):
            nodes, rows = 8, []
            for i in range(8):
                want = (45 >> (7 - i)) & 1
                rows.append([nodes if b != want else (i + 1 if i < 7 else nodes + 16) for b in (0, 1)])
            enc = {24: lambda a, b: a.to_bytes(3, 'big') + b.to_bytes(3, 'big'),
                   28: lambda a, b: a.to_bytes(3, 'big') + b'\0' + b.to_bytes(3, 'big'), 32: lambda a, b: struct.pack('>II', a, b)}[bits]
            u = lambda n: b'\xa1' + bytes([n])
            meta = b'\xe3' + s('node_count') + u(nodes) + s('record_size') + u(bits) + s('ip_version') + u(4)
            with tempfile.TemporaryDirectory() as d:
                f = os.path.join(d, 'm')
                open(f, 'wb').write(b''.join(enc(*r) for r in rows) + b'\0' * 16 + data + b'\xab\xcd\xefMaxMind.com' + meta)
                c = g.Country(f)
                self.assertEqual(c.get(ipaddress.ip_address('45.1.2.3')), 'US')
                self.assertEqual(c.get(ipaddress.ip_address('46.1.2.3')), '??')
                self.assertEqual(c.get(ipaddress.ip_address('2001:db8::1')), '??')
                if c.buf: c.buf.close()

    def test_bad_country_file(self):
        sys.stderr, old = open(os.devnull, 'w'), sys.stderr
        try:
            with tempfile.TemporaryDirectory() as d:
                f = os.path.join(d, 'm')
                for junk in (b'x', os.urandom(5000) + b'\xab\xcd\xefMaxMind.com' + os.urandom(50), b'\xab\xcd\xefMaxMind.com' + b'\x20\x00' * 9):
                    open(f, 'wb').write(junk)
                    c = g.Country(f)
                    self.assertEqual(c.get(ipaddress.ip_address('45.1.2.3')), '??')
                    if c.buf: c.buf.close()
                self.assertEqual(g.Country(f + 'missing').get(ipaddress.ip_address('45.1.2.3')), '??')
        finally:
            sys.stderr.close(); sys.stderr = old


if __name__ == '__main__':
    unittest.main()
