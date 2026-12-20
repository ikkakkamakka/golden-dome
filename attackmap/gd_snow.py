#!/usr/bin/env python3
"""Golden Dome: today's snow cover and sea ice, for the threat map. Standard library only.

Same rules as gd_sky.py: every source is treated as if it could be compromised. Each one is decoded here and reduced to
"how white is this spot, 0 to 255", and a brand new gray picture is drawn from those numbers. Runs from gd-snow.timer as
the same locked-down user as gd_sky.py.

  north  US National Ice Center, IMS snow and ice analysis at 4 km, once a day, kept by NSIDC (dataset G02156): a text
         file of digits, 0 outside, 1 water, 2 bare land, 3 ice, 4 snow, on a polar stereographic grid
  south  NASA GIBS, sea ice concentration (GHRSST MUR), once a day. Land in the south keeps the map's own photo.
"""
import json
import math
import os
import sys
import time
import urllib.error
import urllib.parse
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gd_sky import OUT, Bad, fetch, read_png, save, write_png  # noqa: E402

W, H = 2048, 1024
DAY = 86400
N = 6144                                         # the grid is N x N squares of CELL meters
CELL = 4000.0
IMS = 'https://noaadata.apps.nsidc.org/NOAA/G02156/4km/%Y/ims%Y%j_00UTC_4km_v1.3.asc.gz'
ICE = 'https://gibs.earthdata.nasa.gov/wms/epsg4326/best/wms.cgi?' + urllib.parse.urlencode({
    'SERVICE': 'WMS', 'VERSION': '1.3.0', 'REQUEST': 'GetMap', 'LAYERS': 'GHRSST_L4_MUR_Sea_Ice_Concentration', 'STYLES': '',
    'CRS': 'EPSG:4326', 'BBOX': '-90,-180,90,180', 'WIDTH': W, 'HEIGHT': H, 'FORMAT': 'image/png', 'TRANSPARENT': 'true'})
KEEP = 10 * DAY                                  # an older half is cleared


def grid(data, n=N):
    """The digits as n rows of n bytes, north pole in the middle. Anything else in the file than expected is refused."""
    z = zlib.decompressobj(31)
    most = n * (n + 2) + 20000
    try:
        text = z.decompress(data, most + 1)
    except zlib.error:
        raise Bad('bad compression') from None
    if len(text) > most:
        raise Bad('too much data')
    rows = [line for line in (r.strip() for r in text.split(b'\n')) if len(line) == n]
    if len(rows) != n or any(r.translate(None, b'01234') for r in rows):
        raise Bad('not the expected grid')
    count = [sum(r.count(d) for r in rows) / (n * n) for d in (b'1', b'2', b'3', b'4')]
    if not (count[0] > 0.2 and count[1] + count[3] > 0.1 and 0.005 < count[2] + count[3] < 0.5):
        raise Bad('not a plausible planet')
    return rows


def north(rows, w=W, h=H, n=N, cell=CELL):
    """The grid -> the top half of the map picture: share of snow or ice in each spot, from four samples."""
    a, e = 6378137.0, math.sqrt(1 - (6356257.0 / 6378137.0) ** 2)

    def t(lat):
        s = e * math.sin(lat)
        return math.tan(math.pi / 4 - lat / 2) / ((1 - s) / (1 + s)) ** (e / 2)
    true = math.radians(60)                      # the latitude with true distances; 80 W points straight down
    scale = a * math.cos(true) / math.sqrt(1 - (e * math.sin(true)) ** 2) / t(true) / cell
    turn = []
    for x in range(2 * w):
        b = math.radians((x + 0.5) * 180 / w - 180 + 80)
        turn.append((math.sin(b), math.cos(b)))
    white = bytearray(256); white[ord('3')] = white[ord('4')] = 1
    flat, mid, out = b''.join(rows).translate(bytes(white)), n / 2, bytearray()
    for y in range(h // 2):
        line = [0] * (2 * w)
        for sub in (0.25, 0.75):
            r = scale * t(math.radians(90 - (y + sub) * 180 / h))
            for x, (s, c) in enumerate(turn):
                col, row = int(mid + r * s), int(mid - r * c)          # first row of the file is the bottom one
                if 0 <= col < n and 0 <= row < n:
                    line[x] += flat[row * n + col]
        out += bytes([min(255, (line[2 * x] + line[2 * x + 1]) * 64) for x in range(w)])
    return out


def south(gray, w=W, h=H):
    """NASA's colors run from blue (a little ice, no red in it) to red and white (a lot): the red is the amount."""
    half = bytes(gray[w * (h // 2):])
    lit = len(half) - half.count(0)
    if not 0.003 * len(half) < lit < 0.3 * len(half) or any(half[:w * h // 8]):
        raise Bad('not a plausible ocean')       # no sea ice within 22 degrees of the equator
    return half


def get_north(now, have, get):
    for back in range(4):
        at = int(now // DAY - back) * DAY
        if have >= at:
            return None
        try:
            return at, north(grid(get(time.strftime(IMS, time.gmtime(at)), 4_000_000, 120)))
        except (Bad, urllib.error.HTTPError) as e:     # today's comes out in the early afternoon, UTC
            print('north', time.strftime('%b %d', time.gmtime(at)), 'not usable:', str(e)[:80].encode('ascii', 'replace').decode())
    return None


def get_south(now, have, get):
    for back in range(1, 5):
        at = int(now // DAY - back) * DAY
        if have >= at:
            return None
        try:
            return at, south(read_png(get(ICE + '&TIME=' + time.strftime('%Y-%m-%d', time.gmtime(at)), 6_000_000, 120), W, H))
        except (Bad, urllib.error.HTTPError) as e:
            print('south', time.strftime('%b %d', time.gmtime(at)), 'not usable:', str(e)[:80].encode('ascii', 'replace').decode())
    return None


def known(now):
    """What the last run left: the two halves and their dates."""
    size = W * H // 2
    try:
        with open(os.path.join(OUT, 'snow.json'), 'rb') as f:
            d = json.loads(f.read(1000))
        with open(os.path.join(OUT, 'snow.png'), 'rb') as f:
            g = read_png_gray(f.read(6_000_000))
        return {k: (int(d[k]), bytes(g[i * size:(i + 1) * size])) if now - KEEP < int(d[k]) < now + DAY else (0, bytes(size)) for i, k in enumerate(('north', 'south'))}
    except (OSError, ValueError, KeyError, TypeError, RecursionError, Bad):
        return {'north': (0, bytes(size)), 'south': (0, bytes(size))}


def read_png_gray(data):
    return read_png(data, W, H)


def main(get=fetch, now=None):
    now, failed = now or time.time(), 0
    state = known(now)
    for name, job in (('north', get_north), ('south', get_south)):
        try:
            got = job(now, state[name][0], get)
            if got:
                state[name] = got
        except Exception as e:                   # one source failing never stops the other
            failed += 1
            print(name, 'failed:', type(e).__name__, str(e)[:120].encode('ascii', 'replace').decode())
    save('snow.png', write_png(state['north'][1] + state['south'][1], W, H))
    save('snow.json', json.dumps({k: state[k][0] for k in state}).encode())
    print('snow and ice:', {k: time.strftime('%b %d', time.gmtime(v[0])) if v[0] else 'none' for k, v in state.items()})
    return 1 if failed == 2 else 0


if __name__ == '__main__':
    sys.exit(main())
