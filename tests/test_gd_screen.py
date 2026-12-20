"""python tests/test_gd_screen.py - timing, breach wake and fault rules for the kiosk screen, and face-pose maths."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'kiosk'))
import gd_presence as P
import gd_screen as S


class Screen(unittest.TestCase):
    def at(self, d, t, looking, age=0.2):
        return d.want(t, (t - age, looking))[0]

    def test_on_at_start_then_off(self):
        d = S.Decider(0)
        self.assertTrue(self.at(d, 59, False))
        self.assertFalse(self.at(d, 61, False))

    def test_look_wakes_and_lingers_60s(self):
        d = S.Decider(0)
        self.assertFalse(self.at(d, 100, False))
        self.assertTrue(self.at(d, 101, True))
        self.assertTrue(self.at(d, 160, False))
        self.assertFalse(self.at(d, 162, False))

    def test_alert_holds_5_min_and_a_glance_does_not_shorten_it(self):
        d = S.Decider(0)
        d.extend(100 + S.ALERT_S, 'breach')
        self.assertTrue(self.at(d, 110, True))
        self.assertTrue(self.at(d, 399, False))
        self.assertFalse(self.at(d, 401, False))

    def test_faults_keep_it_on(self):
        d = S.Decider(0)
        self.assertTrue(d.want(500, None)[0])
        self.assertTrue(d.want(900, (884, False))[0])                # 16 s old
        self.assertFalse(S.Decider(0).want(900, (890, False))[0])    # 10 s old is still fresh
        self.assertTrue(S.Decider(0).want(900, (990, False))[0])     # time from the future = leftover file


class Feed(unittest.TestCase):
    def ev(self, **k):
        return dict({'kind': 'critical', 'dir': 'in', 'layer': 'home', 'ts': 1000}, **k)

    def msg(self, seq=5, events=(), pushes=(), now=1005):
        return {'seq': seq, 'events': list(events), 'pushes': list(pushes), 'now': now}

    def test_first_answer_never_wakes(self):
        self.assertIsNone(S.Feed().news(self.msg(events=[self.ev()], pushes=[{'ts': 1001}])))

    def test_breach_and_push(self):
        f = S.Feed(); f.news(self.msg())
        self.assertEqual(f.news(self.msg(6, [self.ev()])), 'breach')
        self.assertEqual(f.news(self.msg(6, pushes=[{'ts': 1002}])), 'phone alert')
        self.assertIsNone(f.news(self.msg(6, pushes=[{'ts': 1002}])))

    def test_ordinary_events_do_not_wake(self):
        f = S.Feed(); f.news(self.msg())
        for e in (self.ev(kind='blocked'), self.ev(dir='out'), self.ev(layer='edge'), self.ev(ts=100)):
            self.assertIsNone(f.news(self.msg(6, [e])), e)

    def test_backfilled_and_old_pushes_do_not_wake(self):
        f = S.Feed(); f.news(self.msg())
        self.assertIsNone(f.news(self.msg(pushes=[{'ts': 1002, 'backfill': True}, {'ts': 200}])))

    def test_map_restart(self):
        f = S.Feed(); f.news(self.msg(80))
        f.news(self.msg(2))
        self.assertEqual(f.seq, 2)


def face(nose=0.0, score=0.95, width=90, roll=False, tilt=0.5):
    """A made-up face: eyes 40 px apart, mouth 40 px below them, nose shifted sideways by `nose` eye distances."""
    pts = [(-20, 0), (20, 0), (nose * 40, 40 * tilt), (-15, 40), (15, 40)]
    if roll:
        pts = [(x * 0.866 - y * 0.5, x * 0.5 + y * 0.866) for x, y in pts]
    return [0, 0, width, 110] + [c + 200 for p in pts for c in p] + [score]


class Pose(unittest.TestCase):
    def test_facing(self):
        self.assertTrue(P.is_looking(face()))
        self.assertTrue(P.is_looking(face(roll=True)))
        self.assertTrue(P.is_looking(face(-0.2)))

    def test_not_facing(self):
        for f in (face(0.6), face(-0.6), face(score=0.5), face(width=15), face(tilt=1.1), [0.0] * 14 + [0.9]):
            self.assertFalse(P.is_looking(f))


if __name__ == '__main__':
    unittest.main()
