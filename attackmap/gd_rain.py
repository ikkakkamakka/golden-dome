#!/usr/bin/env python3
"""Golden Dome: where the clouds on the threat map are raining. Standard library only.

Same rules as gd_sky.py: every source is treated as if it could be compromised. Each picture is decoded here and reduced to
"how hard does it rain here, 0 to 255", and a brand new gray picture is drawn from those numbers. The rain is asked for at
the time of the cloud picture the map is showing, so the two fit together. Runs from gd-rain.timer as gd_sky.py's user.

  fes, iodc  EUMETSAT, rain rate every 15 minutes: Europe, Africa, the Atlantic, and the Indian Ocean and western Asia
  nasa       NASA GIBS, IMERG rain rate every 30 minutes, about 6 hours late: everywhere else
"""
import json
import math
import os
import sys
import time
import urllib.error
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gd_sky import OUT, Bad, fetch, read_png, save, write_png  # noqa: E402

W, H = 2048, 1024
HALF_HOUR = 1800


def ask(base, layer):
    return base + '?' + urllib.parse.urlencode({'SERVICE': 'WMS', 'VERSION': '1.3.0', 'REQUEST': 'GetMap', 'LAYERS': layer, 'STYLES': '',
                                               'CRS': 'EPSG:4326', 'BBOX': '-90,-180,90,180', 'WIDTH': W, 'HEIGHT': H, 'FORMAT': 'image/png', 'TRANSPARENT': 'true'})


EUM, GIBS = 'https://view.eumetsat.int/geoserver/wms', 'https://gibs.earthdata.nasa.gov/wms/epsg4326/best/wms.cgi'
# address, longitude below the satellite (None: the whole world), red in the picture -> strength
PALE = bytes([0] + [min(255, 40 + (255 - v)) for v in range(1, 256)])         # pale yellow is light rain, dark blue is heavy
WARM = bytes([0] + [40 + v * 210 // 255 for v in range(1, 256)])              # green is light rain (no red in it at the lightest), red is heavy
SOURCES = {'fes': (ask(EUM, 'msg_fes:h60b'), 0.0, PALE), 'iodc': (ask(EUM, 'msg_iodc:h63'), 45.5, PALE), 'nasa': (ask(GIBS, 'IMERG_Precipitation_Rate_30min'), None, WARM)}


def strength(gray, table):
    lit = (len(gray) - gray.count(0)) / len(gray)
    if not 0.003 < lit < 0.25:
        raise Bad('not a plausible amount of rain')
    return bytes(gray).translate(table)


def merge(parts, w=W, h=H):
    """Below its satellite each EUMETSAT picture counts; toward the edge of its view NASA's takes over."""
    near, far = math.cos(math.radians(58)), math.cos(math.radians(66))
    eyes = [(parts[k], [math.cos(math.radians((x + 0.5) * 360 / w - 180 - SOURCES[k][1])) for x in range(w)]) for k in ('fes', 'iodc') if k in parts]
    nasa, out = parts.get('nasa'), bytearray(w * h)
    for y in range(h):
        c, at = math.cos(math.radians(90 - (y + 0.5) * 180 / h)), y * w
        if not any(p[at:at + w].strip(b'\0') for p in parts.values()):
            continue
        for x in range(w):
            i, most, seen = at + x, 0.0, 0.0
            for p, cosines in eyes:
                k = min(1.0, max(0.0, (c * cosines[x] - far) / (near - far)))
                seen, most = max(seen, k), max(most, k * p[i])
            out[i] = int(max(most, (1 - seen) * nasa[i] if nasa else 0))
    return out


def get_one(name, slot, have, now, get):
    """(time, picture) at the clouds' time or as close before it as there is, or None when there is nothing better than `have`."""
    url, below, table = SOURCES[name]
    if below is None:
        first = int(min(slot, now - 5 * 3600) // HALF_HOUR) * HALF_HOUR
        times = range(first, first - 7 * HALF_HOUR, -HALF_HOUR)
    else:
        times = (slot, slot - 900)
    for at in times:
        if have >= at:
            return None
        try:
            return at, strength(read_png(get(url + '&TIME=' + time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at)), 6_000_000, 90), W, H), table)
        except (Bad, urllib.error.HTTPError) as e:
            print(name, time.strftime('%H:%MZ', time.gmtime(at)), 'not usable:', str(e)[:80].encode('ascii', 'replace').decode())
    return None


def read_json(name):
    with open(os.path.join(OUT, name), 'rb') as f:
        return json.loads(f.read(5000))


def known(slot):
    """What earlier runs found for this cloud picture; NASA's may be from a little before it."""
    out = {}
    for name in SOURCES:
        try:
            at = int(read_json('rain.json')['from'][name])
            if slot - (1800 if SOURCES[name][1] is not None else 12 * 3600) <= at <= slot:
                with open(os.path.join(OUT, 'rain-' + name + '.png'), 'rb') as f:
                    out[name] = (at, bytes(read_png(f.read(6_000_000), W, H)))
        except (OSError, ValueError, KeyError, TypeError, RecursionError, Bad):
            pass
    return out


def main(get=fetch, now=None):
    now = now or time.time()
    try:
        slot = int(read_json('sky.json')['clouds'])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        slot = 0
    if not now - 86400 < slot < now + 600:
        print('rain: no cloud picture to match'); return 0
    try:
        old = int(read_json('rain.json')['clouds'])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        old = 0
    state, new, failed = known(slot), old != slot, 0
    for name in SOURCES:
        try:
            got = get_one(name, slot, state[name][0] if name in state else 0, now, get)
            if got:
                state[name], new = got, True
                save('rain-' + name + '.png', write_png(got[1], W, H))
        except Exception as e:                       # one source failing never stops the others
            failed += 1
            print(name, 'failed:', type(e).__name__, str(e)[:120].encode('ascii', 'replace').decode())
    if new and state:
        save('rain.png', write_png(merge({k: v[1] for k, v in state.items()}), W, H))
        save('rain.json', json.dumps({'clouds': slot, 'made': int(now), 'from': {k: v[0] for k, v in state.items()}}).encode())
    print('rain for the clouds of', time.strftime('%H:%MZ', time.gmtime(slot)), {k: time.strftime('%H:%MZ', time.gmtime(v[0])) for k, v in state.items()}, 'new' if new and state else 'nothing new')
    return 1 if failed == len(SOURCES) else 0


if __name__ == '__main__':
    sys.exit(main())
