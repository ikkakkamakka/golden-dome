import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'defend'))
import gd_report_drafts as r  # noqa: E402


def ev(**k):
    e = {'ts': '2026-12-16T10:00:00.000+0000', 'rule': '100340', 'ip': '45.33.32.85', 'path': '/wp-config.php.bak', 'host': 'example.com', 'ray': 'abc'}
    e.update(k)
    return e


RDAP = {'name': 'NET-X', 'startAddress': '45.33.32.0', 'endAddress': '45.33.32.255', 'entities': [
    {'roles': ['registrant'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Example Hosting <b>Ltd</b>']]]},
    {'roles': ['administrative'], 'entities': [{'roles': ['abuse'], 'vcardArray': ['vcard', [['email', {}, 'text', 'Abuse@Example.net']]]}]}]}


class Qualify(unittest.TestCase):
    def test_config_hunting_counts(self):
        self.assertIn('wp-config', r.qualify(ev()))
        self.assertTrue(r.qualify(ev(path='/.env')))
        self.assertTrue(r.qualify(ev(path='/.git/config')))

    def test_homepage_and_bots_do_not(self):
        for p in ('/', '/favicon.ico', '/auth/login', '/identity', None):
            self.assertIsNone(r.qualify(ev(path=p)))

    def test_own_private_tailscale_and_bad_addresses_never(self):
        for ip in ('203.0.113.75', '192.168.1.101', '100.64.1.18', '10.0.0.1', 'nonsense', None):
            self.assertIsNone(r.qualify(ev(ip=ip)))

    def test_test_events_and_drills_left_out(self):
        self.assertIsNone(r.qualify(ev(cfsrc='test')))
        self.assertIsNone(r.qualify(ev(rule='100320', sid='9100003', sig='drill')))
        self.assertTrue(r.qualify(ev(rule='100320', sid='2027000', sig='ET EXPLOIT x')))

    def test_login_guessing(self):
        self.assertEqual(r.qualify(ev(rule='100310', path=None)), 'SSH password guessing')

    def test_other_rules_ignored(self):
        self.assertIsNone(r.qualify(ev(rule='100321')))


class Registry(unittest.TestCase):
    def test_contact_name_range(self):
        name, email, net = r.abuse_contact(RDAP)
        self.assertEqual(email, 'abuse@example.net')
        self.assertEqual(name, 'Example Hosting bLtdb')        # markup characters dropped, never passed on
        self.assertEqual(net, '45.33.32.0/24')

    def test_hostile_answers_give_nothing(self):
        bad = {'name': 'x' * 500, 'startAddress': 'evil', 'entities': [{'roles': ['abuse'], 'vcardArray': ['vcard', [['email', {}, 'text', 'a@b.c\nBcc: x@y.z']]]}, 'junk']}
        name, email, net = r.abuse_contact(bad)
        self.assertIsNone(email)
        self.assertIsNone(net)
        self.assertLessEqual(len(name), 80)
        self.assertEqual(r.abuse_contact({}), (None, None, None))


class Drafts(unittest.TestCase):
    def test_grouped_by_owner_and_rendered(self):
        evs = [ev(), ev(ip='45.33.32.86', path='/.env', ts='2026-12-16T09:00:00Z'), ev(path='/'), ev(ip='203.0.113.75')]
        g = r.group(evs, lambda ip: ('Example Hosting', 'abuse@example.net', '45.33.32.0/24'))
        self.assertEqual(list(g), ['abuse@example.net'])
        rows = g['abuse@example.net']['rows']
        self.assertEqual([x['ip'] for x in rows], ['45.33.32.86', '45.33.32.85'])      # oldest first
        text = r.render(g['abuse@example.net'])
        self.assertIn('To: abuse@example.net', text)
        self.assertIn('2026-12-16 09:00:00 UTC', text)
        self.assertIn('DRAFT', text)
        self.assertNotIn('203.0.113.75', text)

    def test_no_contact_says_so(self):
        g = r.group([ev()], lambda ip: (None, None, None))
        self.assertIn('no abuse contact found', r.render(next(iter(g.values()))))


if __name__ == '__main__':
    unittest.main()
