"""Tests for the Sysmon details, secret hiding and muting in wazuh/custom-golden-dome-pushover.

Nothing is sent: send() is replaced and all paths point at a temporary folder. Works on Windows and Linux.
Run: python tests/test_pushover_sysmon.py
"""
import importlib.machinery, importlib.util, json, pathlib, sys, tempfile, types, unittest

try:
    import fcntl  # noqa: F401
except ImportError:                                    # Windows: the script only uses it for locking
    sys.modules['fcntl'] = types.SimpleNamespace(flock=lambda *a: None, LOCK_EX=2)

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'wazuh' / 'custom-golden-dome-pushover'
loader = importlib.machinery.SourceFileLoader('gdpush', str(SCRIPT))
push = importlib.util.module_from_spec(importlib.util.spec_from_loader('gdpush', loader))
sys.dont_write_bytecode = True
loader.exec_module(push)
try:
    push.ZoneInfo('America/Denver')
except Exception:                                      # Windows Python without time zone data
    push.ZoneInfo = lambda name: push.timezone.utc


def alert(rule='92213', level=15, image=r'C:\\Program Files\\App\\app.exe', sysmon=True, **event):
    data = {'win': {'system': {'channel': 'Microsoft-Windows-Sysmon/Operational' if sysmon else 'Security'},
                    'eventdata': dict(event, **({'image': image} if image else {}))}}
    return {'rule': {'id': rule, 'level': level, 'description': 'Something happened'},
            'agent': {'id': '002', 'name': 'WORKSTATION'}, 'timestamp': '2026-12-15T14:00:00.000+0000', 'data': data}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        (root / 'cred.json').write_text('{"token": "x", "user": "y"}')
        (root / 'state').mkdir()
        self.root, self.sent, self.now = root, [], 1000000.0
        places = {'/var/ossec/etc/golden-dome-pushover.json': root / 'cred.json',
                  '/var/ossec/queue/golden-dome-pushover': root / 'state'}
        push.Path = lambda p: places.get(str(p), pathlib.Path(p))
        push.PUSH_LOG = str(root / 'pushes.json')
        push.send = lambda cred, title, message: self.sent.append(message)
        push.time = types.SimpleNamespace(time=lambda: self.now, strftime=lambda *a: '')

    def tearDown(self):
        self.tmp.cleanup()

    def fire(self, a):
        f = self.root / 'alert.json'
        f.write_text(json.dumps(a))
        sys.argv = ['x', str(f)]
        push.main()


class Details(Base):
    def test_program_command_parent_file(self):
        self.fire(alert(image=r'C:\\Windows\\System32\\cmd.exe', commandLine=r'cmd.exe /c C:\\Users\\alice\\run.bat',
                        parentImage=r'C:\\Windows\\explorer.exe', targetFilename=r'C:\\Users\\alice\\x.exe'))
        m = self.sent[0]
        for want in (r'Program: C:\Windows\System32\cmd.exe', r'Command: cmd.exe /c ~\run.bat',
                     r'Started by: C:\Windows\explorer.exe', r'File: ~\x.exe', 'Rule 92213, severity 15'):
            self.assertIn(want, m)

    def test_long_values_fit_and_keep_rule_line(self):
        self.fire(alert(commandLine='a ' * 3000, targetFilename='C:\\\\' + 'd\\\\' * 900 + 'end.exe', parentImage='p' * 3000))
        self.assertLessEqual(len(self.sent[0]), 1000)
        self.assertIn('end.exe', self.sent[0])
        self.assertTrue(self.sent[0].endswith('severity 15'))

    def test_non_sysmon_unchanged(self):
        a = alert(rule='100305', level=12, image=None, sysmon=False, serviceName='Svc')
        self.fire(a)
        self.assertIn('Service: Svc', self.sent[0])
        self.assertNotIn('Program:', self.sent[0])

    def test_level_below_12_not_sent(self):
        self.fire(alert(level=10))
        self.assertEqual(self.sent, [])


class PlainNames(Base):
    def first_line(self, a):
        self.sent.clear(); self.now += 100000; self.fire(a)
        return self.sent[0].split('\n')[0]

    def test_names(self):
        ps, pf = r'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', r'C:\\Program Files\\Autodesk\\AdODIS\\V1\\7za.exe'
        tmp = r'C:\\Users\\alice\\AppData\\Local\\Temp\\ab\\tool.exe'
        for want, a in (
                ('tool.exe saved by Autodesk program', alert(image=pf, targetFilename=tmp)),
                ('tool.exe saved by PowerShell', alert(image=ps, targetFilename=tmp)),
                ('x.exe saved by tool.exe (in a temp folder)', alert(image=tmp, targetFilename=r'C:\\Users\\Public\\x.exe')),
                ('A program file was saved in a risky folder', alert(image=None)),
                ('New Windows service installed: HWiNFO Kernel Driver', alert('100305', 12, None, False, serviceName='HWiNFO Kernel Driver')),
                ('tool.exe (in a temp folder) ran a Windows compatibility fix', alert('92058', 12, r'C:\\Windows\\System32\\sdbinst.exe', parentImage=tmp)),
                ('svchost.exe was started by an unexpected program: tool.exe (in a temp folder)',
                 alert('100368', 12, r'C:\\Windows\\System32\\svchost.exe', parentImage=tmp)),
                ('PowerShell went online (malware often uses it)', alert('100401', 12, ps)),
                ('Unsigned driver loaded: bad.sys', alert('100411', 12, None, imageLoaded=r'C:\\Windows\\bad.sys')),
                ('A built-in server account was used: nobody (by runuser)', {'rule': {'id': '40101', 'level': 12, 'description': 'x'}, 'data': {'dstuser': 'nobody'},
                                                                           'predecoder': {'program_name': 'runuser'}, 'agent': {'name': 'monitor-vm'}}),
                ('Something happened', alert('99999', 12, None, False))):
            with self.subTest(want):
                self.assertEqual(self.first_line(a), want)

    def test_wazuhs_own_words_and_the_map_entry_are_kept(self):
        self.fire(alert())
        self.assertIn('\nWazuh: Something happened\nRule 92213, severity 15', self.sent[0])
        entry = json.loads((self.root / 'pushes.json').read_text())
        self.assertTrue(entry['plain'] and self.sent[0].startswith(entry['desc']))

    def test_a_lookalike_folder_is_not_called_by_the_vendors_name(self):
        for fake in (r'C:\\Users\\alice\\Program Files\\Autodesk\\x.exe', r'D:\\Program Files\\Autodesk\\x.exe',
                     r'C:\\Program Files\\Autodesk\\..\\..\\Temp\\x.exe', r'C:\\Windows\\Temp\\powershell.exe', r'C:\\x\\powershell.exe'):
            with self.subTest(fake):
                self.assertNotRegex(push.who(fake), 'Autodesk program|^PowerShell')

    def test_names_never_claim_safety(self):
        for text in push.PLAIN.values():
            self.assertNotRegex(text.lower(), r'\b(safe|normal|harmless|ok|expected)\b')
            self.assertLess(len(text), 50)

    def test_odd_events_still_go_out(self):
        for a in (alert(targetFilename='\\\\'), alert(targetFilename=['x']), alert(image='\u202egpj.exe', targetFilename='a\nb'),
                  {'rule': {'id': '100302', 'level': 12}, 'data': {'win': 'x'}}):
            self.sent.clear(); self.now += 100000
            self.fire(a)
            self.assertEqual(len(self.sent), 1)
            self.assertNotIn('\u202e', self.sent[0].split('\n')[0])


class Defense(Base):
    def action(self, rule, ip, **data):
        return {'rule': {'id': rule, 'level': 12, 'description': f'Golden Dome: attacker {ip} blocked at the router for 1 hour'},
                'agent': {'id': '000', 'name': 'monitor-vm'}, 'timestamp': '2026-12-15T14:00:00.000+0000',
                'data': dict({'gd_defend': 'action', 'srcip': ip, 'reason': 'SSH password guessing'}, **data)}

    def test_every_attacker_gets_a_push(self):
        self.fire(self.action('100380', '45.33.32.1', response_s='1.200000', note='VPN'))
        self.fire(self.action('100380', '45.33.32.2'))
        self.fire(self.action('100380', '45.33.32.2'))
        self.assertEqual(len(self.sent), 2)
        for want in ('45.33.32.1', 'Why: SSH password guessing', 'Blocked 1.2 s after the alert', 'Note: VPN'):
            self.assertIn(want, self.sent[0])

    def test_failures_do_not_flood(self):
        for i in range(5):
            self.fire(self.action('100381', f'45.33.32.{i}'))
        self.assertEqual(len(self.sent), 1)


class Secrets(Base):
    def test_hidden(self):
        for cmd in ('tool --password hunter2x', 'tool --password=hunter2x', 'tool /password:hunter2x', 'tool PASSWORD="hunter2x y"',
                    'curl -H "Authorization: Bearer hunter2x" http://a', 'curl -u me:hunter2x http://a', 'git clone https://me:hunter2x@host/r',
                    'net use z: \\\\\\\\nas\\\\s /user:me hunter2x', 'plink -pw hunter2x host', 'mysql -p hunter2x', 'mysql -phunter2x',
                    'set API_KEY=hunter2x', "ps -c $secret='hunter2x'", 'tool --client-secret hunter2x', 'tool {"token":"hunter2x"}',
                    'powershell -enc ' + 'hunter2x' * 8):
            with self.subTest(cmd):
                self.assertNotIn('hunter2x', push.redact(push.tidy(cmd)))

    def test_quotes_as_wazuh_stores_them(self):
        for cmd in (r'tool --password \"hunter2x two words\"', r'\"C:\\\\a b\\\\t.exe\" -pw \"hunter2x two words\" host',
                    r'curl -H \"Authorization: Bearer hunter2x\" http://a', r'tool {\"token\":\"hunter2x words\"}'):
            with self.subTest(cmd):
                out = push.redact(push.tidy(cmd))
                self.assertNotIn('hunter2x', out)
                self.assertNotIn('words', out)

    def test_ordinary_options_kept(self):
        for cmd in ('DllHost.exe /Processid:{AB-12}', 'powershell -NoProfile -Path x.ps1', 'smss.exe 00000124 -Uabc 1 4', 'svchost.exe -k Net -p -s TapiSrv'):
            self.assertEqual(push.redact(push.tidy(cmd)), cmd)

    def test_ordinary_command_kept(self):
        cmd = r'svchost.exe -k netsvcs -s Schedule C:\Windows\System32\x.dll'
        self.assertEqual(push.redact(cmd), cmd)


class Muting(Base):
    def test_same_program_muted_15_min(self):
        self.fire(alert()); self.fire(alert())
        self.assertEqual(len(self.sent), 1)
        self.now += 901
        self.fire(alert())
        self.assertEqual(len(self.sent), 2)

    def test_other_program_not_muted(self):
        self.fire(alert()); self.fire(alert(image=r'C:\\Users\\alice\\evil.exe'))
        self.assertEqual(len(self.sent), 2)

    def test_cap_warns_then_stops(self):
        for i in range(9):
            self.fire(alert(image=f'C:\\\\p{i}.exe'))
        self.assertEqual(len(self.sent), 5)
        self.assertIn('Many programs', self.sent[4])
        self.assertNotIn('Many programs', self.sent[3])
        self.fire(alert(rule='92403', level=12))      # a different rule still gets through
        self.assertEqual(len(self.sent), 6)


if __name__ == '__main__':
    unittest.main()
