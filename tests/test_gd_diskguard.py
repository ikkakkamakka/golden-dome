"""The disk guard on monitor-vm: trims old archive days, pauses the full archive when nearly full, and switches it back."""
import importlib.util
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('gd_diskguard', ROOT / 'storage' / 'gd_diskguard.py')
dg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dg)
sys.path.insert(0, str(ROOT / 'attackmap'))
import gd_attackmap as gd  # noqa: E402


class Fake:
    def __init__(self, free):
        self.free, self.events, self.archive, self.restarts, self.trimmed = free, [], True, 0, 0

    def run(self, state):
        def trim(need):
            self.trimmed += 1
            return []

        def archive(on):
            changed = self.archive != on
            self.archive = on
            return changed

        def restart():
            self.restarts += 1
        return dg.run(state, free=lambda: self.free, trim_=trim, archive=archive, restart=restart,
                      emit=lambda kind, free, **m: self.events.append(kind))


class Guard(unittest.TestCase):
    def test_plenty_of_room_does_nothing(self):
        f = Fake(100)
        s = f.run({})
        self.assertEqual((f.events, f.restarts, f.trimmed, s['low'], s['paused']), ([], 0, 0, False, False))

    def test_low_trims_and_reports_once(self):
        f = Fake(15)
        s = f.run({})
        s = f.run(s)
        self.assertEqual(f.events, ['low'])
        self.assertEqual(f.trimmed, 2)
        self.assertFalse(s['paused'])
        f.free = 40
        s = f.run(s)
        self.assertFalse(s['low'])

    def test_nearly_full_pauses_then_resumes(self):
        f = Fake(5)
        s = f.run({})
        self.assertEqual((f.events, f.archive, f.restarts, s['paused']), (['low', 'paused'], False, 1, True))
        f.free = 25                                  # between the marks: stays paused
        s = f.run(s)
        self.assertTrue(s['paused'])
        f.free = 35
        s = f.run(s)
        self.assertEqual((f.events[-1], f.archive, f.restarts, s['paused']), ('resumed', True, 2, False))

    def test_trim_keeps_newest_days_and_live_file(self):
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t)
            (root / '2026' / 'Dec').mkdir(parents=True)
            for d in range(10, 20):
                for ext in ('json.gz', 'json.sum', 'log.sum'):
                    (root / '2026' / 'Dec' / ('ossec-archive-%02d.%s' % (d, ext))).write_text('x')
            (root / 'archives.json').write_text('live')
            calls = iter(range(100))
            gone = dg.trim(20, root=root, keep=3, free=lambda: 0 if next(calls) < 4 else 50)
            self.assertEqual(gone, ['2026-12-10', '2026-12-11', '2026-12-12', '2026-12-13'])
            left = sorted({f.name[14:16] for f in (root / '2026' / 'Dec').iterdir()})
            self.assertEqual(left, [str(d) for d in range(14, 20)])
            gone = dg.trim(20, root=root, keep=3, free=lambda: 0)
            self.assertEqual(len(gone), 3)
            self.assertTrue((root / 'archives.json').exists())
            self.assertEqual(len(dg.archive_days(root)), 3)

    def test_switch_in_config(self):
        with tempfile.TemporaryDirectory() as t:
            conf = pathlib.Path(t) / 'ossec.conf'
            conf.write_text('<a>\n    <logall>no</logall>\n    <logall_json>yes</logall_json>\n</a>\n')
            self.assertTrue(dg.set_archive(False, conf))
            self.assertIn('<logall_json>no</logall_json>', conf.read_text())
            self.assertIn('<logall>no</logall>', conf.read_text())
            self.assertFalse(dg.set_archive(False, conf))
            self.assertTrue(dg.set_archive(True, conf))
            self.assertIn('<logall_json>yes</logall_json>', conf.read_text())


class Light(unittest.TestCase):
    HOST = {'at': 999970, 'internet': True, 'router': True, 'ids': True, 'ids_age': 2, 'backup_age': 3600, 'disk': 17}

    def monitor(self, disk):
        up = {n: (True, 1_000_000) for n in gd.AGENTS.values()}
        return {x['id']: (x['state'], x['note']) for x in gd.judge(self.HOST, up, True, 5, True, 1_000_000, disk)}['monitor']

    def test_states(self):
        self.assertEqual(self.monitor(None)[0], 'ok')
        self.assertEqual(self.monitor({'free_gb': 90})[0], 'ok')
        self.assertEqual(self.monitor({'free_gb': 12.4}), ('warn', 'DISK LOW · 12 GB FREE'))
        self.assertEqual(self.monitor({'free_gb': 8, 'paused': True}), ('warn', 'DISK NEARLY FULL · EVENT ARCHIVE PAUSED'))


if __name__ == '__main__':
    unittest.main()
