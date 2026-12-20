"""Attacker lists: honest and hostile downloads, labels, and late replies. Run: python tests/test_gd_lists.py"""
import json, os, pathlib, sys, tempfile, time, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd
import gd_lists as g

A = '2026-12-17T06:00:00.000+0000'


def drop(n=400, extra=''):
    return '\n'.join('{"cidr":"5.%d.%d.0/24","sblid":"x"}' % (i // 250, i % 250) for i in range(n)) + extra + '\n{"type":"metadata"}\n'


def web(url, limit, seconds):
    p = lambda n, k='ipv4Prefix': {'prefixes': [{k: '34.%d.0.0/16' % (i % 250)} for i in range(n)]}
    if 'spamhaus' in url:
        return (drop() if 'v4' in url else '{"cidr":"2a14:c380:12::/48"}\n').encode()
    if 'research' in url:
        return json.dumps([{'ipv4': '71.6.1.%d' % i, 'type': 'shodan' if i % 2 else '<script>'} for i in range(60)]).encode()
    if 'cloudflare' in url:
        return json.dumps({'result': {'ipv4_cidrs': ['104.16.0.0/13', '172.64.0.0/13', '162.158.0.0/15', '131.0.72.0/22', '141.101.64.0/18'], 'ipv6_cidrs': []}}).encode()
    if 'goog.json' in url:
        return json.dumps(p(60)).encode()
    if 'cloud.json' in url:
        return json.dumps({'prefixes': [{'ipv4Prefix': '34.0.%d.0/24' % (i % 250)} for i in range(250)]}).encode()
    if 'amazonaws' in url:
        return json.dumps({'prefixes': [{'ip_prefix': '52.%d.0.0/16' % (i % 100), 'service': 'EC2'} for i in range(300)]
                           + [{'ip_prefix': '99.86.%d.0/24' % i, 'service': 'CLOUDFRONT'} for i in range(30)], 'ipv6_prefixes': []}).encode()
    return json.dumps({'addresses': ['151.101.0.0/16', '146.75.0.0/17', '199.232.0.0/16', '23.235.32.0/20', '43.249.72.0/22'], 'ipv6_addresses': []}).encode()


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.dir = t.name
        old = g.OUT; g.OUT = t.name; self.addCleanup(setattr, g, 'OUT', old)


class Fetch(Base):
    def label(self, ip):
        return gd.Lists(self.dir).label(ip)

    def test_labels(self):
        self.assertEqual(g.main(web), 0)
        self.assertEqual(self.label('5.1.3.9'), {'cat': 'bad', 'name': 'SPAMHAUS'})
        self.assertEqual(self.label('2a14:c380:12::5')['cat'], 'bad')
        self.assertEqual(self.label('71.6.1.1'), {'cat': 'scanner', 'name': 'SHODAN'})
        self.assertEqual(self.label('71.6.1.2'), {'cat': 'scanner', 'name': ''})       # an unknown name is never shown
        self.assertEqual(self.label('34.0.7.7'), {'cat': 'rented', 'name': 'GOOGLE CLOUD'})     # also in Google's own list
        self.assertEqual(self.label('34.9.7.7'), {'cat': 'service', 'name': 'GOOGLE'})
        self.assertEqual(self.label('99.86.3.1')['name'], 'AMAZON CLOUDFRONT')
        self.assertEqual(self.label('193.163.125.242')['name'], 'DRIFTNET')
        for ip in ('203.0.113.4', '::1', 'junk', '', None):
            self.assertIsNone(self.label(ip))
        self.assertNotIn('script', (pathlib.Path(self.dir) / 'lists.json').read_text())

    def test_bad_list_keeps_the_last_good_one(self):
        g.main(web)
        for evil in (drop(400, '\n{"cidr":"0.0.0.0/0"}'), drop(400, '\n{"cidr":"192.168.1.0/24"}'), drop(400, '\n{"cidr":"1.2.3.4/8"}'), drop(400, '\n{"cidr":7}'),
                     drop(400, '\n[1]'), drop(3), drop(400, '\n<html>'), '', 'x' * 99):
            self.assertEqual(g.main(lambda u, l, s: evil.encode() if 'spamhaus' in u else web(u, l, s)), 0)
            self.assertEqual(self.label('5.1.3.9')['cat'], 'bad', evil[-40:])
            self.assertIsNone(self.label('192.168.1.1'))

    def test_everything_down(self):
        def no(*a):
            raise OSError('down')
        self.assertEqual(g.main(no), 1)
        self.assertEqual(self.label('193.163.125.242')['cat'], 'scanner')

    def test_old_and_damaged_files_are_not_used(self):
        g.main(web, time.time() - 15 * 86400); self.assertIsNone(self.label('5.1.3.9'))
        f = pathlib.Path(self.dir) / 'lists.json'
        for text in ('', '[]', '{"spamhaus":7}', '{"spamhaus":{"at":%d,"nets":["0.0.0.0/0"]}}' % time.time(), '[' * 99999):
            f.write_text(text); self.assertIsNone(self.label('5.1.3.9'), text[:30])


def alert(log, n, ip='45.79.114.127'):
    return {'timestamp': A, 'id': '1.%d' % n, 'rule': {'id': '100330', 'level': 3, 'groups': ['gd_router'], 'description': 'x'}, 'agent': {'name': 'a'},
            'data': {'srcip': ip, 'dstport': '63749'}, 'full_log': 'HomeRouter kernel: reject wan in: IN=eth0.2 SRC=%s %s URGP=0' % (ip, log)}


REPLIES = ['PROTO=TCP SPT=443 DPT=63749 WINDOW=63 RES=0x00 ACK', 'PROTO=TCP SPT=32400 DPT=61892 WINDOW=63 RES=0x00 ACK PSH', 'PROTO=TCP SPT=443 DPT=52964 WINDOW=6 RES=0x00 ACK FIN',
           'PROTO=TCP SPT=443 DPT=52964 WINDOW=6 RES=0x00 RST', 'PROTO=UDP SPT=443 DPT=52964 LEN=9']
KNOCKS = ['PROTO=TCP SPT=443 DPT=63749 WINDOW=63 RES=0x00 SYN', 'PROTO=TCP SPT=443 DPT=22 WINDOW=63 RES=0x00 ACK', 'PROTO=UDP SPT=50661 DPT=8222 LEN=9',
          'PROTO=UDP SPT=51820 DPT=53478 LEN=9', 'PROTO=TCP SPT=41561 DPT=8222 WINDOW=63 RES=0x00 SYN', '']


class LateReplies(Base):
    def test_told_apart(self):
        for r in REPLIES: self.assertTrue(gd.is_late_reply(alert(r, 1)), r)
        for k in KNOCKS: self.assertFalse(gd.is_late_reply(alert(k, 1)), k)
        other = alert(REPLIES[0], 1); other['rule']['groups'] = ['suricata']
        self.assertFalse(gd.is_late_reply(other))                                     # only the router's own drops

    def test_old_ones_leave_the_history_once(self):
        f = pathlib.Path(self.dir) / 'alerts.json'; old = gd.ALERTS; gd.ALERTS = str(f); self.addCleanup(setattr, gd, 'ALERTS', old)
        store = gd.Store(None, gd.History(os.path.join(self.dir, 'a.db'))); self.addCleanup(lambda: store.history.db.close())
        store.locate = lambda ip: {'lat': 1, 'lon': 1, 'country': 'X', 'iso': 'XX', 'city': ''}
        lines = [alert(x, i) for i, x in enumerate(REPLIES[:2] + KNOCKS[:3])]
        f.write_text('\n'.join(map(json.dumps, lines)))
        real, gd.is_late_reply = gd.is_late_reply, lambda a: False                    # as the map recorded them until now
        for l in lines:
            ev = gd.to_event(l, store); store.history.add(ev, ev.pop('key'))
        gd.is_late_reply = real
        self.assertEqual(store.history.overall()['attacks'], 5)
        self.assertIsNone(gd.to_event(lines[0], store))
        gd.import_archives(store)
        self.assertEqual(store.history.overall()['attacks'], 3)
        self.assertTrue(store.history.imported(gd.REPLIES_DONE))

    def test_recap_counts_attackers_by_list(self):
        h = gd.History(os.path.join(self.dir, 'b.db')); self.addCleanup(lambda: h.db.close())
        for i, ip in enumerate(('193.163.125.1', '193.163.125.1', '193.163.125.2', '45.79.1.1')):
            h.add({'ts': time.time(), 'ip': ip, 'kind': 'blocked', 'layer': 'home', 'level': 3}, 'k%d' % i)
        self.assertEqual(h.recap()['today']['lists'], {'scanner': 2, 'none': 1})


if __name__ == '__main__':
    unittest.main()
