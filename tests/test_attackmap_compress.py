"""The attacker history stays small: floods fold into counts, old rows roll into one per address, day and attack."""
import os
import pathlib
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd  # noqa: E402

NOW = time.time()


def ev(ts, ip='203.0.113.9', kind='blocked', port=22, sig='', layer='home'):
    return {'ts': ts, 'ip': ip, 'kind': kind, 'port': port, 'sig': sig, 'layer': layer, 'dir': 'in', 'iso': 'NL', 'country': 'Netherlands', 'city': 'Amsterdam'}


class Compress(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, 'a.db')
        self.h = gd.History(self.path)
        self.addCleanup(lambda: self.h.db and self.h.db.close())
        self.h.rolled = NOW + 1e9                      # no automatic roll-up during the test

    def rows(self):
        return self.h.db.execute('select count(*), coalesce(sum(n),0) from attacks').fetchone()

    def test_flood_folds_after_limit(self):
        m = int(NOW) - int(NOW) % 60 - 120
        for i in range(500):
            self.h.add(ev(m + (i % 60)), 'k%d' % i)
        self.h.flush()
        rows, total = self.rows()
        self.assertEqual(rows, gd.FOLD_AFTER)
        self.assertEqual(total, 500)
        self.assertEqual(self.h.attacker('203.0.113.9')['n'], 500)

    def test_reading_again_does_not_count_twice(self):
        for i in range(5):
            self.h.add(ev(NOW - 100 - i), 'k%d' % i)
        for i in range(5):
            self.h.add(ev(NOW - 100 - i), 'k%d' % i)
        self.assertEqual(self.rows(), (5, 5))

    def test_different_attacks_are_not_folded(self):
        m = int(NOW) - int(NOW) % 60 - 120
        for i in range(60):
            self.h.add(ev(m + i % 60, port=1000 + i), 'p%d' % i)
        self.assertEqual(self.rows(), (60, 60))

    def test_rollup_keeps_totals_and_shrinks(self):
        old = NOW - 40 * 86400
        for i in range(300):
            self.h.add(ev(old + i * 7, port=22 if i % 2 else 23), 'o%d' % i)       # many minutes, two attacks, one day or two
        self.h.add(ev(NOW - 3600), 'new')
        self.h.flush()
        before = self.h.attacker('203.0.113.9')
        self.h.rollup(NOW)
        rows, total = self.rows()
        self.assertEqual(total, 301)
        self.assertLessEqual(rows, 5)
        after = self.h.attacker('203.0.113.9')
        self.assertEqual(after['n'], before['n'])
        self.assertEqual(after['first'], before['first'])
        self.assertEqual(sorted((t['port'], t['n']) for t in after['tried']), sorted((t['port'], t['n']) for t in before['tried']))
        self.assertEqual(self.h.rollup(NOW), 0)                                     # nothing left to roll
        self.assertEqual(self.rows()[1], 301)

    def test_rollup_in_steps(self):
        old = NOW - 50 * 86400
        for i in range(120):
            self.h.add(ev(old + i * 61, port=i % 3), 's%d' % i)
        self.h.flush()
        while self.h.rollup(NOW, batch=25):
            pass
        self.assertEqual(self.rows()[1], 120)
        self.assertLessEqual(self.rows()[0], 6)

    def test_old_file_gets_count_column(self):
        self.h.db.close()
        os.remove(self.path)
        for extra in ('-wal', '-shm'):
            if os.path.exists(self.path + extra):
                os.remove(self.path + extra)
        db = sqlite3.connect(self.path)
        db.executescript("""create table attacks (key text primary key, ts integer not null, ip text not null, layer text, kind text,
          port integer, what text, iso text, country text, city text) without rowid;""")
        db.execute("insert into attacks values ('x', ?, '203.0.113.9', 'home', 'blocked', 22, '', 'NL', 'Netherlands', 'Amsterdam')", (int(NOW) - 60,))
        db.commit(); db.close()
        self.h = gd.History(self.path)
        self.h.rolled = NOW + 1e9
        self.assertEqual(self.h.overall()['attacks'], 1)
        self.h.add(ev(NOW - 30), 'y')
        self.h.top_cache = (0, None)
        self.assertEqual(self.h.overall()['attacks'], 2)

    def test_recap_and_sites_use_counts(self):
        m = int(NOW) - int(NOW) % 60 - 300
        for i in range(100):
            self.h.add(ev(m + i % 60), 'r%d' % i)
        for i in range(3):
            self.h.add(ev(NOW - (i + 1) * 3 * 3600, port=80), 'v%d' % i)               # three visits hours apart
        self.h.flush()
        today = self.h.recap(NOW)['today']
        self.assertGreaterEqual(today['n'] + self.h.recap(NOW)['yesterday']['n'], 103)
        s = self.h.sites(NOW)
        self.assertEqual(s[0]['n'], 103)


if __name__ == '__main__':
    unittest.main()
