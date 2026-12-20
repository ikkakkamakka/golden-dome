#!/usr/bin/env python3
"""Demo: the real threat-map page fed with made-up attacks. Listens on 127.0.0.1 only and never contacts
Wazuh, a router or any other machine. Run:  python attackmap/demo.py   then open http://127.0.0.1:8099
Every address it shows is from the ranges reserved for documentation, so none of them is anyone's real address.
"""
import http.server
import json
import os
import pathlib
import random
import socketserver
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
REPEAT, GROWER = '203.0.113.250', '203.0.113.249'
os.environ['GD_STATIC'] = str(HERE / 'static')
os.environ.setdefault('GD_SKY', str(HERE / 'demo-data' / 'sky'))       # optional: GD_SKY=attackmap/demo-data/sky python attackmap/gd_sky.py
os.environ.setdefault('GD_LISTS', str(HERE / 'demo-data' / 'lists'))   # attacker lists (gd_lists.py output)
os.environ.setdefault('GD_HOME_LATLON', '39.739,-104.990')
DEVSUM_FILE = os.path.join(tempfile.gettempdir(), 'gd-preview-devsum.json')
os.environ['GD_DEVSUM'] = DEVSUM_FILE                    # made-up device summary (fake_devices below)
os.environ['GD_DEVICES_DENY'] = '' if '--kiosk' not in sys.argv else '127.0.0.1'
sys.path.insert(0, str(HERE))
import gd_attackmap as gd  # noqa: E402

PORT = int(os.environ.get('GD_DEMO_PORT', '8099'))
PLACES = [(55.75, 37.62, 'Moscow', 'Russia', 'RU'), (39.9, 116.4, 'Beijing', 'China', 'CN'), (-23.5, -46.6, 'São Paulo', 'Brazil', 'BR'),
          (52.5, 13.4, 'Berlin', 'Germany', 'DE'), (35.7, 139.7, 'Tokyo', 'Japan', 'JP'), (1.35, 103.8, 'Singapore', 'Singapore', 'SG'),
          (51.5, -0.1, 'London', 'United Kingdom', 'GB'), (19.4, -99.1, 'Mexico City', 'Mexico', 'MX'), (28.6, 77.2, 'Delhi', 'India', 'IN'),
          (52.37, 4.9, 'Amsterdam', 'Netherlands', 'NL'), (37.6, 127.0, 'Seoul', 'South Korea', 'KR'), (-26.2, 28.0, 'Johannesburg', 'South Africa', 'ZA'),
          (40.7, -74.0, 'New York', 'United States', 'US'), (-33.9, 151.2, 'Sydney', 'Australia', 'AU'), (6.5, 3.4, 'Lagos', 'Nigeria', 'NG')]
DB = tempfile.TemporaryDirectory(prefix='gd-preview-', ignore_cleanup_errors=True)
store = gd.Store(None, gd.History(os.path.join(DB.name, 'attackers.db')))
state = {'noise': '--quiet' not in sys.argv, 'active': [], 'failed': [], 'n': 0}
lock = threading.Lock()
# made-up health reports, judged by the real server code; SYSTEM FAULT steps through them
FAULTS = [{}, {'backup_age': 31 * 3600}, {'ids': False, 'kuma': False}, {'router': False, 'internet': False}, {'pc': False}, {'at': 0}]


def health():
    f = FAULTS[state.get('fault', 0) % len(FAULTS)]
    now = time.time()
    host = {'at': now, 'internet': True, 'router': True, 'pi': True, 'kuma': True, 'ids': True, 'ids_age': 3, 'backup_age': 5 * 3600, 'disk': 17, **f}
    agents = {n: (n != 'WORKSTATION' or f.get('pc', True), now) for n in gd.AGENTS.values()}
    return gd.judge(host, agents, True, 5, True, now)


def ip():                                   # addresses reserved for documentation: nobody's real address
    state['n'] += 1
    return '203.0.113.%d' % (state['n'] % 254 + 1)


where_is = {}


def locate(addr):                            # the made-up addresses have made-up places
    w = where_is.get(addr)
    return {'lat': w[0], 'lon': w[1], 'city': w[2], 'country': w[3], 'iso': w[4]} if w else None


store.locate = locate
real_label = store.history.lists.label       # the made-up addresses are on made-up lists
store.history.lists.label = lambda a: {0: {'cat': 'scanner', 'name': 'SHODAN'}, 1: None, 2: {'cat': 'rented', 'name': 'GOOGLE CLOUD'}, 3: {'cat': 'bad', 'name': 'SPAMHAUS'}, 4: None}[int(a.split('.')[-1]) % 5] if a.startswith('203.0.113.') else real_label(a)


def attack(where=None, kind=None, addr=None, age=0, **extra):
    lat, lon, city, country, iso = where or random.choice(PLACES)
    kind = kind or random.choices(['blocked', 'ids', 'auth', 'edge'], [6, 2, 1, 3])[0]
    addr = addr or ip()
    where_is[addr] = (lat, lon, city, country, iso)
    ev = {'ts': time.time() - age, 'ip': addr, 'lat': lat, 'lon': lon, 'city': city, 'country': country, 'iso': iso,
          'kind': kind, 'dir': 'in', 'layer': 'edge' if kind == 'edge' else 'home', 'level': 5, 'agent': 'PREVIEW',
          'desc': 'Simulated attack', 'sig': '', 'port': random.choice([22, 23, 80, 443, 3389, 445, 8080, 5900])}
    if kind == 'edge':
        ev.update(sig='block · preview.example/wp-login.php', port=None)
    ev.update(extra)
    state['k'] = state.get('k', 0) + 1
    ev['key'] = 'preview:%d' % state['k']
    if age > 86400:                          # history only, like an archived alert
        store.history.add(ev, ev.pop('key'))
    else:
        store.add(ev)
    return ev


def later(s, fn):
    t = threading.Timer(s, fn); t.daemon = True; t.start()


def breach(answer=None):
    ev = attack(kind='critical' if answer else 'breach', level=12, agent='WORKSTATION',
                desc='Simulated IDS alert' if answer else 'Simulated analyst-confirmed compromise', port=443)

    def blocked():
        with lock:
            now = time.time()
            state['active'].append({'ip': ev['ip'], 'expires': now + 3600, 'since': now, 'took': 0.9, 'desc': ev['desc'],
                                    **{k: ev[k] for k in ('lat', 'lon', 'iso', 'country', 'city')}})

    def failed():
        with lock:
            state['failed'].append(ev['ip'])
        later(60, lambda: ev['ip'] in state['failed'] and state['failed'].remove(ev['ip']))
    if answer:
        later(1.0, blocked if answer == 'laser' else failed)


def demo(kind):
    if kind == 'tracer':
        for _ in range(3):
            attack()
    elif kind == 'web':                     # one probe, then a crawler hammering a site from another country
        (w1, a1), (w2, a2) = [(w, ip()) for w in random.sample(PLACES, 2)]
        attack(w1, 'edge', a1, host='preview.example')

        def more():
            for _ in range(9):
                attack(w2, 'edge', a2, sig='block · shop.preview.example/.env', host='shop.preview.example')
        later(4, more)
    elif kind == 'burst':
        where, a = random.choice(PLACES), ip()
        for _ in range(12):
            attack(where, 'blocked', a)
    elif kind == 'storm':
        for _ in range(55):
            attack()
    elif kind == 'jets':                    # two places guessing passwords, one of them still at it a few seconds later
        (w1, a1), (w2, a2) = [(w, ip()) for w in random.sample(PLACES, 2)]
        for _ in range(5):
            attack(w1, 'auth', a1, port=22)
        for i in range(4):
            later(2 + i * 0.8, lambda: attack(w2, 'auth', a2, port=3389))
        for i in range(3):
            later(6 + i, lambda: attack(w1, 'auth', a1, port=22))
    elif kind == 'repeat':                  # an address with a history (seeded at the start), back again
        for p in (22, 2222, 3389):
            attack(PLACES[9], 'blocked', REPEAT, port=p)
    elif kind == 'visit':                   # one more visit from one address: its launch site grows at 2, 3, 5, 8 and 12
        state['visits'] = state.get('visits', 0) + 1
        attack(PLACES[11], 'blocked', GROWER, port=22)
        attack(PLACES[11], 'blocked', GROWER, age=86400 + state['visits'] * 7200, port=22)
    elif kind == 'duel':                    # blocked by the router, by Cloudflare, from a launch site, then one from a launch site that was only noticed
        n = state['duel'] = state.get('duel', -1) + 1
        attack(PLACES[[7, 3, 12, 12][n % 4]], ['blocked', 'edge', 'blocked', 'ids'][n % 4], '203.0.113.244' if n % 4 > 1 else None)
    elif kind == 'critical':
        attack(kind='critical', level=12, agent='WORKSTATION', desc='Repeated failed Windows logins', port=3389)
    elif kind == 'breach':
        breach()
    elif kind in ('laser', 'misfire'):
        breach(kind)
    elif kind == 'clear':
        with lock:
            state['active'].clear(); state['failed'].clear()
    elif kind == 'fault':
        state['fault'] = state.get('fault', 0) + 1
    elif kind == 'noise':
        state['noise'] = not state['noise']
    else:
        return False
    return True


_now = time.time()                          # made-up phone alerts, with names as the phone script writes them
PUSHES = [{'ts': _now - a, 'kind': k, 'desc': d, 'rule': r, 'level': l, 'host': h, 'src': s, 'site': None, 'sig': None, 'iso': ''} for a, k, d, r, l, h, s in (
    (400, 'Security alert', 'updater.exe saved by Example Software program', '92213', 15, 'WORKSTATION', None),
    (5000, 'Security alert', 'Someone signed in to Proxmox', '100314', 12, 'golden-dome', '192.168.1.198'),
    (9000, 'Security alert', 'New Windows service installed: Example Driver', '100305', 12, 'WORKSTATION', None))]

OURS = (('US', 39, -77, 90e6, 4e6), ('DE', 50, 9, 2e6, 21e6), ('NL', 52, 5, 4e6, 5e5), ('IE', 53, -6, 8e5, 3e5), ('GB', 52, 0, 3e5, 6e4), ('SG', 1, 104, 9e4, 2e4), ('JP', 36, 140, 4e4, 1e4))


def noise():
    while True:
        time.sleep(random.uniform(0.6, 3.5))
        if state['noise']:
            attack()


def fake_devices():
    """A made-up 24 hours for five devices, in gd_devsum.py's format, rewritten on every request so it never looks old."""
    rnd = random.Random(7)
    def dev(ip, name, scale, sites, new, dests):
        hours = [int(scale * rnd.uniform(0.02, 1) * (0.2 if 2 <= (h + 15) % 24 <= 7 else 1)) for h in range(24)]
        tot = sum(hours)
        top = [{'what': w, 'ip': '' if '.' in w and not w[0].isdigit() else w, 'port': pt, 'in': int(tot * f), 'out': int(tot * f * up),
                'n': rnd.randint(3, 900), 'new': w in new} for w, pt, f, up in sites]
        return {'ip': ip, 'name': name, 'in': int(tot * .93), 'out': int(tot * .07), 'n': rnd.randint(200, 15000), 'hours': hours,
                'top': top, 'new': sorted(new), 'new_n': len(new), 'dests': [[d, int(tot * w)] for d, w in dests]}
    us, nl, de, jp = '17.253.144.10', '185.199.108.153', '88.198.0.1', '27.0.0.1'
    devices = [
        dev('192.168.1.247', 'pi', 7e9 / 24, [('example-books.net', 443, .6, .002), ('cloudflare.com', 443, .2, .01), ('github.com', 443, .05, .1),
            ('ubuntu.com', 80, .03, .01)], set(), [[us, .7], [nl, .2]]),
        dev('192.168.1.103', 'iPhone', 2.7e9 / 24, [('apple.com', 443, .35, .05), ('icloud-content.com', 443, .1, 2.5), ('gmail.com', 993, .14, .01),
            ('media-amazon.com', 443, .08, .01), ('instagram.com', 443, .06, .04), ('203.0.113.77', 51820, .05, 4), ('new-shop.example.org', 443, .01, .02)],
            {'new-shop.example.org', 'weather-widget.example.com', 'tracker.example.net'}, [[us, .8], [de, .1], [jp, .02]]),
        dev('192.168.1.102', 'monitor-vm', 5e8 / 24, [('wazuh.com', 443, .7, .01), ('ubuntu.com', 80, .2, .01)], set(), [[us, .9], [nl, .05]]),
        dev('192.168.1.198', 'WorkStation', 1.2e7 / 24, [('203.0.113.9', 443, .9, .05)], set(), [[nl, .9]]),
        dev('192.168.1.110', 'iPhone', 3e5 / 24, [('apple.com', 443, .8, .2)], {'apple.com'}, [[us, 1]]),
    ]
    with open(DEVSUM_FILE, 'w') as f:
        json.dump({'at': int(time.time()), 'hours': 24, 'learning': False, 'devices': devices}, f)


class Handler(gd.make_handler(store)):
    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == '/api/devices':
            fake_devices()
            return super().do_GET()
        if path == '/api/traffic':           # made-up amounts, wobbling a little
            lines = [{'iso': i, 'country': i, 'lat': la, 'lon': lo, 'in': int(a * random.uniform(.7, 1.3)), 'out': int(o * random.uniform(.7, 1.3))} for i, la, lo, a, o in OURS]
            return self._send(200, json.dumps({'at': int(time.time()), 'lines': lines}).encode(), 'application/json')
        if path != '/api/events':
            store.history.site_cache = (0, None)         # the real server looks at most every 30 s
            return super().do_GET()
        if path == '/api/events':
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            gd.note_fxstat(self.client_address[0], q)
            since = int(q.get('since', ['0'])[0])
            evs, last = store.since(since, 400 if since else 1500)
            with lock:
                d = {'state': 'on', 'active': [b for b in state['active'] if b['expires'] > time.time()], 'failed': list(state['failed'])}
            return self._send(200, json.dumps({'home': store.home, 'events': evs, 'seq': last, 'stats': store.stats(), 'pushes': PUSHES,
                                               'defense': d, 'health': health(), 'now': time.time()}).encode(), 'application/json')
        return super().do_GET()

    def do_POST(self):
        if self.headers.get('X-Preview') != '1':     # another website can't press these buttons
            return self._send(403, b'no', 'text/plain')
        ok = self.path.startswith('/demo/') and demo(self.path[6:])
        self._send(200 if ok else 404, json.dumps({'noise': state['noise']}).encode(), 'application/json')


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == '__main__':
    for i in range(40):
        attack(age=random.uniform(60, 80000))
    for h, p in ((21, 23), (20.8, 23), (13, 22), (12.6, 22), (12.5, 22), (12.4, 8080), (5, 3389), (4.2, 22), (1.1, 445)):
        attack(PLACES[9], 'blocked', REPEAT, age=h * 3600, port=p)
    for d in range(2, 41):                   # 40 days of older attacks; the repeat attacker came back on some of them
        for _ in range(random.randint(0, 4)):
            attack(age=d * 86400)
        if d in (2, 3, 6, 7, 8, 15, 16, 22, 33):
            for _ in range(random.randint(1, 9)):
                attack(PLACES[9], 'blocked', REPEAT, age=d * 86400, port=random.choice([22, 22, 23, 3389]))
    for where, addr, visits in ((PLACES[0], '203.0.113.241', 5), (PLACES[2], '203.0.113.242', 3), (PLACES[4], '203.0.113.243', 2), (PLACES[12], '203.0.113.244', 8), (PLACES[12], '203.0.113.245', 2)):
        for v in range(visits):
            attack(where, 'blocked', addr, age=90000 + v * 50000)
    threading.Thread(target=noise, daemon=True).start()
    print('demo map on http://127.0.0.1:%d' % PORT, flush=True)
    Server(('127.0.0.1', PORT), Handler).serve_forever()
