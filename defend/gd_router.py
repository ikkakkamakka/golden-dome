"""Router backends for Golden Dome active defence.

Every backend speaks the same small protocol as router/gd-block, so gd_defend.py does not care which router it is:
    ask('add', ip)   -> (True, 'ok ...') | (False/True, 'refused ...') | (False, 'error ...')
    ask('del', ip)   -> (True, 'ok ...')
    ask('list')      -> (True, text)  where text is gd-block's JSON lines (nftables set listing), or '' for none
    ask('ping')      -> (True, 'ok')
A backend also says whether it can really block (controls). Pick one with GD_ROUTER_TYPE in golden-dome.env.

Adding a router: write a class with controls and ask(), add it to BACKENDS, and add a test. Never let a backend
block an address that gd_defend has not already checked against the never-block list.
"""
import os
import subprocess

CONF = os.environ.get('GD_CONF', '/etc/gd-defend')


class OpenWrt:
    """OpenWrt (fw4/nftables) with router/gd-block installed and a forced-command SSH key for gd-defend."""
    controls = True
    name = 'openwrt'

    def __init__(self, host=None, port=None, conf=CONF, run=subprocess.run):
        self.host = host or os.environ.get('GD_ROUTER', '192.168.1.2')
        self.port = str(port or os.environ.get('GD_ROUTER_PORT', '22'))
        self.conf, self.run = conf, run

    def ask(self, *words):
        cmd = ['ssh', '-F', '/dev/null', '-i', self.conf + '/key', '-p', self.port, '-o', 'BatchMode=yes',
               '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + self.conf + '/known_hosts',
               '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR',
               'root@' + self.host, ' '.join(words)]
        try:
            p = self.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12)
        except (subprocess.TimeoutExpired, OSError):
            return False, 'router did not answer'
        text = p.stdout.strip()
        return p.returncode == 0, text if text else 'router did not answer'


class NoRouter:
    """No router control (ISP box, consumer router, or not set up yet): nothing is blocked.
    gd_defend records each address it would have blocked, so the map and the log still show it."""
    controls = False
    name = 'none'

    def ask(self, *words):
        if words[:1] == ('add',):
            return True, 'dryrun no router control: not blocked'
        if words[:1] == ('list',):
            return True, ''
        return True, 'ok'


BACKENDS = {'openwrt': OpenWrt, 'none': NoRouter}


def backend(kind=None):
    kind = (kind if kind is not None else os.environ.get('GD_ROUTER_TYPE', '')).strip().lower() or 'none'
    if kind not in BACKENDS:
        raise SystemExit('GD_ROUTER_TYPE=%s is not supported; use one of: %s' % (kind, ', '.join(sorted(BACKENDS))))
    return BACKENDS[kind]()
