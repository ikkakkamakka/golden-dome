"""Launch sites of repeat attackers, and plain alert names on the map."""
import importlib.machinery, importlib.util, json, os, pathlib, sys, tempfile, time, types, unittest
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'attackmap'))
sys.dont_write_bytecode = True
import gd_attackmap as gd


class Sites(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(d.cleanup)
        self.h = gd.History(os.path.join(d.name, 'a.db')); self.addCleanup(lambda: self.h.db.close())
        self.now, self.k = int(time.time()), 0

    def hit(self, ip, *ages, layer='home'):
        for age in ages:
            self.k += 1
            self.h.add({'ts': self.now - age, 'ip': ip, 'layer': layer, 'kind': 'edge' if layer == 'edge' else 'blocked', 'dir': 'in', 'level': 5,
                        'iso': 'NL', 'country': 'Netherlands', 'city': 'Amsterdam', 'sig': '', 'desc': 'x', 'port': 22}, 'k%d' % self.k)

    def seen(self):
        return {s['ip']: s['visits'] for s in self.h.sites(self.now)}

    def test_visits_not_attacks(self):
        self.hit('1.1.1.1', *range(0, 3000, 30))                      # one long burst
        self.hit('2.2.2.2', 10, 20, 4000, 90000)                      # three visits
        self.hit('3.3.3.3', 0, 3600)                                  # exactly an hour is still the same visit
        self.hit('4.4.4.4', 0, 3601)
        self.assertEqual(self.seen(), {'2.2.2.2': 3, '4.4.4.4': 2})

    def test_old_visits_stop_counting(self):
        day = 86400
        self.hit('1.1.1.1', 31 * day, 33 * day, 35 * day)
        self.hit('2.2.2.2', 1 * day, 29 * day, 40 * day)
        self.assertEqual(self.seen(), {'2.2.2.2': 2})

    def test_limit_order_and_split(self):
        for i in range(20):
            self.hit('5.5.5.%d' % i, 0, 5000)
        self.hit('9.9.9.9', 0, 5000, 10000, layer='edge')
        got = self.h.sites(self.now)
        self.assertEqual(len(got), gd.SITE_MAX); self.assertEqual(got[0]['ip'], '9.9.9.9')
        self.assertEqual((got[0]['n'], got[0]['edge'], got[1]['edge']), (3, 3, 0))

    def test_unknown_place_and_no_database(self):
        self.hit('2.2.2.2', 0, 5000)
        store = types.SimpleNamespace(history=self.h, locate=lambda ip: None)
        self.assertEqual(gd.sites(store), [])
        self.assertEqual(gd.sites(types.SimpleNamespace(history=None)), [])
        store.locate = lambda ip: {'lat': 1.0, 'lon': 2.0}
        self.assertEqual(gd.sites(store)[0]['lon'], 2.0); json.dumps(gd.sites(store))


class Names(unittest.TestCase):
    def test_same_list_as_the_phone(self):
        sys.modules.setdefault('fcntl', types.SimpleNamespace())
        loader = importlib.machinery.SourceFileLoader('gdpush2', str(ROOT / 'wazuh' / 'custom-golden-dome-pushover'))
        push = importlib.util.module_from_spec(importlib.util.spec_from_loader('gdpush2', loader)); loader.exec_module(push)
        self.assertEqual(push.PLAIN, gd.PLAIN)

    def test_old_entries_renamed_new_ones_kept(self):
        with tempfile.TemporaryDirectory() as d:
            gd.PUSHES = os.path.join(d, 'p.json')
            rows = [{'ts': 1, 'rule': '92213', 'desc': 'Executable file dropped in folder commonly used by malware'},
                    {'ts': 2, 'rule': '92213', 'desc': 'x.exe saved by Autodesk program', 'plain': True}, {'ts': 3, 'rule': '7', 'desc': 'Other'}]
            pathlib.Path(gd.PUSHES).write_text('\n'.join(map(json.dumps, rows)))
            got = [p['desc'] for p in gd.recent_pushes(None)]
        self.assertEqual(got, ['Other', 'x.exe saved by Autodesk program', gd.PLAIN['92213']])


if __name__ == '__main__':
    unittest.main()
