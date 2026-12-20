#!/usr/bin/env python3
"""Golden Dome: where lightning is striking right now, for the threat map. Standard library only.

Same rules as gd_sky.py: every source is treated as if it could be compromised. Each picture is decoded here, only "was
there lightning in this spot" is kept, and the result is a short list of numbers: latitude, longitude, strength. Runs from
gd-lightning.timer as the same locked-down user as gd_sky.py.

  mtg   EUMETSAT, Lightning Imager on Meteosat-12: Europe, Africa, the Atlantic and eastern South America, every 5 minutes
  noaa  NOAA nowCOAST, strike density from ground stations: the Americas, the Pacific and East Asia, 25 S to 80 N, every
        15 minutes
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gd_sky import OUT, Bad, fetch, read_png, save  # noqa: E402

W, H = 2048, 1024
KEEP = 5400                                      # seconds before a report is dropped
MOST = 1000                                      # places kept, strongest first


def ask(base, layer):
    return base + '?' + urllib.parse.urlencode({'service': 'WMS', 'version': '1.3.0', 'request': 'GetMap', 'layers': layer, 'styles': '',
                                               'crs': 'EPSG:4326', 'bbox': '-90,-180,90,180', 'width': W, 'height': H, 'format': 'image/png', 'transparent': 'true'})


# name: address, seconds between pictures, seconds until one is usually out, picture of numbered colors?
SOURCES = {'mtg': (ask('https://view.eumetsat.int/geoserver/wms', 'mtg_fd:li_afa'), 300, 600, False),
           'noaa': (ask('https://nowcoast.noaa.gov/geoserver/observations/lightning_detection/ows', 'ldn_lightning_strike_density'), 900, 900, True)}


def cells(gray, w=W, h=H):
    """Lit pixels -> one entry per square degree: [lat, lon, how many pixels], at the middle of the lit ones."""
    lit = len(gray) - gray.count(0)
    if not lit:
        raise Bad('no lightning anywhere')           # never true of the real planet
    if lit > 0.03 * w * h:
        raise Bad('lightning everywhere')
    found = {}
    for y in range(h):
        row = gray[y * w:(y + 1) * w]
        if row.count(0) == w:
            continue
        lat = 90 - (y + 0.5) * 180 / h
        for x, v in enumerate(row):
            if v:
                lon = (x + 0.5) * 360 / w - 180
                c = found.setdefault((int(lat // 1), int(lon // 1)), [0.0, 0.0, 0])
                c[0] += lat; c[1] += lon; c[2] += 1
    out = [[round(a / n, 2), round(o / n, 2), min(99, n)] for a, o, n in found.values()]
    return sorted(out, key=lambda c: -c[2])[:MOST]


def newest(name, state, now, get):
    base, step, wait, palette = SOURCES[name]
    slot = int((now - wait) // step) * step
    for at in range(slot, slot - 4 * step, -step):
        if state.get(name, {}).get('at', 0) >= at:
            return                                   # nothing newer out yet
        try:
            png = get(base + '&time=' + time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(at)), 4_000_000, 60)
            state[name] = {'at': at, 'cells': cells(read_png(png, W, H, palette))}
            return
        except (Bad, urllib.error.HTTPError) as e:   # the newest one is often not out yet
            print(name, time.strftime('%H:%MZ', time.gmtime(at)), 'not usable:', str(e)[:80].encode('ascii', 'replace').decode())


def merge(state):
    """Where both see a storm, the one with more of it counts."""
    best = {}
    for s in state.values():
        for c in s['cells']:
            k = (c[0] // 1, c[1] // 1)
            if k not in best or best[k][2] < c[2]:
                best[k] = c
    return sorted(best.values(), key=lambda c: -c[2])[:MOST]


def known(now):
    try:
        with open(os.path.join(OUT, 'lightning-from.json'), 'rb') as f:
            d = json.loads(f.read(200_000))['from']
        return {k: {'at': int(d[k]['at']), 'cells': list(d[k]['cells'])} for k in SOURCES if k in d and now - KEEP < d[k]['at'] < now + 600}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return {}


def main(get=fetch, now=None):
    now, failed = now or time.time(), 0
    state = known(now)
    for name in SOURCES:
        try:
            newest(name, state, now, get)
        except Exception as e:                       # one source failing never stops the other
            failed += 1
            print(name, 'failed:', type(e).__name__, str(e)[:120].encode('ascii', 'replace').decode())
    state = {k: s for k, s in state.items() if now - KEEP < s['at']}
    all_ = merge(state)
    save('lightning.json', json.dumps({'at': max([s['at'] for s in state.values()], default=0), 'cells': all_}, separators=(',', ':')).encode())
    save('lightning-from.json', json.dumps({'from': state}, separators=(',', ':')).encode())
    print('lightning:', {k: [time.strftime('%H:%MZ', time.gmtime(s['at'])), len(s['cells'])] for k, s in state.items()}, 'places:', len(all_))
    return 1 if failed == len(SOURCES) else 0


if __name__ == '__main__':
    sys.exit(main())
