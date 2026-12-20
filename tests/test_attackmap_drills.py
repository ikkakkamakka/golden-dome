"""Old Golden Dome drills leave the map; real attacks and fresh drills stay."""
import pathlib
import sys
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd  # noqa: E402

DRILL = 'GOLDEN DOME TEST active defense drill'


def event(sig, age, layer='home', ip='203.0.113.9', kind='critical'):
    return {'ts': time.time() - age, 'ip': ip, 'lat': 1, 'lon': 1, 'country': 'X', 'iso': 'XX', 'port': 443,
            'sig': sig, 'layer': layer, 'kind': kind, 'level': 12}


class Drills(unittest.TestCase):
    def seen(self, *events):
        store = gd.Store(None)
        for e in events:
            store.add(e)
        return store, [e['sig'] for e in store.since(0)[0]]

    def test_old_drill_hidden_and_not_counted(self):
        store, sigs = self.seen(event(DRILL, 3600))
        self.assertEqual(sigs, [])
        self.assertEqual(store.stats()['events_24h'], 0)
        self.assertIsNone(store.stats()['last_event_ts'])

    def test_fresh_drill_shows(self):
        self.assertEqual(self.seen(event(DRILL, 10))[1], [DRILL])

    def test_real_attacks_always_show(self):
        store, sigs = self.seen(event('ET EXPLOIT something', 3600), event(None, 3600))
        self.assertEqual(sigs, ['ET EXPLOIT something', None])
        self.assertEqual(store.stats()['events_24h'], 2)

    def test_website_visitor_cannot_hide_as_a_drill(self):
        self.assertEqual(len(self.seen(event(DRILL, 3600, layer='edge'))[1]), 1)

    def test_side_alerts_go_with_the_drill(self):
        side = 'ET INFO Dotted Quad Host ZIP Request'
        _, sigs = self.seen(event(side, 3601, kind='alert'), event(DRILL, 3600),
                            event(side, 3000, kind='alert'), event(side, 3600, kind='alert', ip='203.0.113.10'))
        self.assertEqual(sigs, [side, side])       # another time, and another address, both stay

    def test_serious_alert_next_to_a_drill_stays(self):
        self.assertEqual(self.seen(event(DRILL, 3600), event('ET real', 3600))[1], ['ET real'])

    def test_sequence_still_advances(self):
        store, _ = self.seen(event(DRILL, 3600), event('real', 3600))
        evs, last = store.since(1)
        self.assertEqual(([e['sig'] for e in evs], last), (['real'], 2))


if __name__ == '__main__':
    unittest.main()
