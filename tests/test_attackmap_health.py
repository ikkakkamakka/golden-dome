"""The health lights: what each check turns into."""
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'attackmap'))
import gd_attackmap as gd  # noqa: E402

NOW = 1_000_000
HOST = {'at': NOW - 30, 'internet': True, 'router': True, 'pi': True, 'kuma': True, 'ids': True, 'ids_age': 2, 'backup_age': 5 * 3600, 'disk': 17}
UP = {n: (True, NOW) for n in gd.AGENTS.values()}


def lights(host=None, agents=UP, blocking=True, age=5, up=True, **change):
    h = dict(HOST, **change) if host is None else host
    return {x['id']: (x['state'], x['note']) for x in gd.judge(h, agents, blocking, age, up, NOW)}


class Health(unittest.TestCase):
    def test_all_well(self):
        self.assertEqual({s for s, _ in lights().values()}, {'ok'})
        self.assertEqual(lights()['backup'][1], 'LAST ONE 5 HOURS AGO')

    def test_single_faults_change_only_their_own_light(self):
        for change, key, state in (
                (dict(internet=False), 'internet', 'down'), (dict(router=False), 'router', 'down'),
                (dict(ids=False), 'ids', 'down'), (dict(ids_age=2000), 'ids', 'warn'), (dict(ids_age=None), 'ids', 'warn'),
                (dict(backup_age=31 * 3600), 'backup', 'warn'), (dict(backup_age=60 * 3600), 'backup', 'down'), (dict(backup_age=None), 'backup', 'down'),
                (dict(disk=90), 'proxmox', 'warn'), (dict(pi=False, kuma=False), 'pi', 'down'), (dict(kuma=False), 'pi', 'warn')):
            bad = {k: s for k, (s, _) in lights(**change).items() if s != 'ok'}
            self.assertEqual(bad, {key: state}, change)

    def test_blocking_unavailable_is_a_warning(self):
        self.assertEqual(lights(blocking=False)['router'][0], 'warn')

    def test_pc_off_is_not_an_alarm_but_a_silent_pi_agent_is(self):
        self.assertEqual(lights(agents=dict(UP, WORKSTATION=(False, 1)))['pc'][0], 'off')
        self.assertEqual(lights(agents=dict(UP, pi=(False, 1)))['pi'][0], 'warn')

    def test_old_or_missing_or_broken_report_never_shows_green(self):
        for host in ({**HOST, 'at': NOW - 600}, [], {}, {'at': 'x'}):
            r = lights(host=host)
            self.assertEqual([r[k][0] for k in ('internet', 'ids', 'backup', 'proxmox')], ['none', 'none', 'none', 'warn'], host)
        self.assertEqual(lights(host=[], agents=dict(UP, **{'golden-dome': (False, 1)}))['proxmox'][0], 'down')

    def test_wazuh_down_and_silent(self):
        self.assertEqual(lights(up=False)['monitor'][0], 'down')
        self.assertEqual(lights(age=7200)['monitor'], ('warn', 'NO NEW ALERT DATA FOR 2 HOURS'))
        self.assertEqual(lights(age=None)['monitor'][0], 'warn')

    def test_agent_list(self):
        with tempfile.TemporaryDirectory() as d:
            p = str(pathlib.Path(d) / 'g.db')
            db = sqlite3.connect(p); db.execute('create table agent (name text, connection_status text, last_keepalive integer)')
            db.execute("insert into agent values ('WORKSTATION','disconnected',5),('pi','active',9)"); db.commit(); db.close()
            self.assertEqual(gd.agent_status(p), {'WORKSTATION': (False, 5), 'pi': (True, 9)})
            self.assertIsNone(gd.agent_status(p + '.missing'))
        self.assertEqual(lights(agents=None)['pc'][0], 'none')


if __name__ == '__main__':
    unittest.main()


class NotSetUp(unittest.TestCase):
    """One-box homes without a Pi, Suricata or Proxmox backups: those lights say NOT SET UP, never red."""
    def test_off_parts(self):
        h = {'at': NOW, 'internet': True, 'router': True, 'disk': 20, 'off': ['pi', 'ids', 'backup']}
        lights = {x['id']: (x['state'], x['note']) for x in gd.judge(h, {}, None, 5, True, NOW)}
        for key in ('pi', 'ids', 'backup'):
            self.assertEqual(lights[key], ('off', 'NOT SET UP'), key)
        self.assertEqual(lights['internet'][0], 'ok')

    def test_off_ignored_when_not_a_list(self):
        h = {'at': NOW, 'internet': True, 'router': True, 'disk': 20, 'off': 'backup'}
        lights = {x['id']: x['state'] for x in gd.judge(h, {}, None, 5, True, NOW)}
        self.assertEqual(lights['backup'], 'down')        # no backup found, and "off" was not a real list
