#!/usr/bin/python3 -I
"""Golden Dome kiosk: switch the iMac screen on and off.

On while someone is looking (gd_presence.py), for 5 minutes after a breach or phone alert, and after keyboard or
mouse use. Off once 60 seconds pass with none of those. Any fault (no fresh camera result) leaves it on.
Runs as the kiosk user, the only one allowed to control that screen.  --on: just switch it on (used when stopping).
"""
import glob
import json
import os
import re
import select
import signal
import subprocess
import sys
import threading
import time
import urllib.request

STATE = os.environ.get('GD_STATE', '/run/gd-presence/state')
MAP_URL = os.environ.get('GD_MAP_URL', 'http://192.168.1.102:8088')
OUTPUT = os.environ.get('GD_OUTPUT', 'eDP-1')
LINGER_S = float(os.environ.get('GD_LINGER_S', '60'))
ALERT_S = float(os.environ.get('GD_ALERT_S', '300'))
STALE_S = 15
RECENT_S = 600          # an event older than this (e.g. backfill after a restart) is not news


class Decider:
    """When should the screen be on? All times are seconds on one steadily rising clock."""

    def __init__(self, now):
        self.until, self.why = now + LINGER_S, 'started'

    def extend(self, until, why):
        if until > self.until:
            self.until, self.why = until, why

    def want(self, now, state):
        """state: (time of last camera result, looking) or None. Returns (on, reason)."""
        if state is None or not -1 <= now - state[0] <= STALE_S:
            self.extend(now + LINGER_S, 'camera fault')       # and linger, so a camera restart does not flicker
            return True, 'camera fault'
        if state[1]:
            self.extend(now + LINGER_S, 'someone looking')
        return now < self.until, self.why if now < self.until else 'nobody looking'


class Feed:
    """Watches the map's data for news worth waking for. The first answer only sets the baseline."""

    def __init__(self):
        self.seq, self.push = None, None

    def news(self, d):
        events, pushes, now = d.get('events') or [], d.get('pushes') or [], d.get('now') or time.time()
        newest = max((p.get('ts') or 0 for p in pushes if not p.get('backfill')), default=0)
        first, why = self.seq is None, None
        if not first:
            if any(e.get('kind') == 'critical' and e.get('dir') != 'out' and e.get('layer') != 'edge'
                   and now - (e.get('ts') or 0) < RECENT_S for e in events):
                why = 'breach'
            elif newest > self.push and now - newest < RECENT_S:
                why = 'phone alert'
        self.seq = d.get('seq') or 0                          # also follows a map restart back down
        self.push = newest if first else max(self.push, newest)
        return why


def read_state():
    try:
        with open(STATE) as f:
            d = json.load(f)
        return float(d['t']), bool(d['looking'])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def screen_is_on():
    for p in glob.glob(f'/sys/class/drm/card*-{OUTPUT}/enabled'):
        with open(p) as f:
            return f.read().strip() == 'enabled'
    return None


def kiosk_in_front():
    """False while someone uses the text console (Ctrl+Alt+F2); the screen is then not ours to switch."""
    try:
        with open('/sys/class/tty/tty0/active') as f:
            return f.read().strip() == 'tty1'
    except OSError:
        return True


def switch(on):
    r = subprocess.run(['/usr/bin/wlr-randr', '--output', OUTPUT, '--on' if on else '--off'],
                       capture_output=True, text=True, timeout=15)
    if r.returncode:
        print('switching', 'on' if on else 'off', 'failed:', r.stderr.strip()[:200], flush=True)
    return r.returncode == 0


def watch_map(found):
    feed, down = Feed(), False
    while True:
        try:
            since = feed.seq if feed.seq is not None else 0
            with urllib.request.urlopen(f'{MAP_URL}/api/events?since={since}', timeout=5) as r:
                why = feed.news(json.load(r))
            if down:
                print('map reachable again', flush=True)
            down = False
            if why:
                found(why)
        except Exception as e:
            if not down:
                print('map not reachable:', type(e).__name__, flush=True)
            down = True
        time.sleep(2)


def input_devices():
    """Keyboards and mice only (not lid, power or headphone-jack sensors)."""
    try:
        with open('/proc/bus/input/devices') as f:
            blocks = f.read().split('\n\n')
    except OSError:
        return set()
    out = set()
    for b in blocks:
        h = re.search(r'^H: Handlers=(.*)$', b, re.M)
        n = re.search(r'^N: Name="(.*)"$', b, re.M)
        if h and re.search(r'\bmouse\d|\bleds\b', h.group(1)) and not re.search(r'button|video|speaker', n.group(1) if n else '', re.I):
            out.update('/dev/input/' + x for x in re.findall(r'event\d+', h.group(1)))
    return out


def main():
    if '--on' in sys.argv:
        if screen_is_on() is False and kiosk_in_front():
            switch(True)
        return
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))      # ExecStopPost then switches the screen on
    d, lock = Decider(time.monotonic()), threading.Lock()

    def found(why):
        print('waking for', why, flush=True)
        with lock:
            d.extend(time.monotonic() + ALERT_S, why)
    threading.Thread(target=watch_map, args=(found,), daemon=True).start()

    fds, scan_at, retry_at, last = {}, 0.0, 0.0, None
    while True:
        now = time.monotonic()
        if now >= scan_at:
            scan_at = now + 30
            for path in input_devices() - set(fds.values()):
                try:
                    fds[os.open(path, os.O_RDONLY | os.O_NONBLOCK)] = path
                except OSError:
                    pass
        ready = select.select(list(fds), [], [], 0.25)[0]
        for fd in ready:                                       # only "something happened"; never which key
            try:
                while os.read(fd, 4096):
                    pass
            except BlockingIOError:
                pass
            except OSError:                                    # unplugged
                os.close(fd)
                del fds[fd]
        now = time.monotonic()
        with lock:
            if ready:
                d.extend(now + LINGER_S, 'keyboard or mouse')
            on, why = d.want(now, read_state())
        if (on, why) != last and (last is None or on != last[0]):
            print('screen', 'on:' if on else 'off:', why, flush=True)
        last = (on, why)
        if now >= retry_at and kiosk_in_front():
            actual = screen_is_on()                            # re-read: a kiosk restart switches it on again
            if actual is not None and actual != on:
                retry_at = now + (1 if switch(on) else 5)
        if ready:
            time.sleep(0.2)                                    # a moving mouse sends hundreds of events a second


if __name__ == '__main__':
    main()
