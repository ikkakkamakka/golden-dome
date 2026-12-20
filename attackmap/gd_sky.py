#!/usr/bin/env python3
"""Golden Dome: fetch the real clouds and space weather for the threat map. Standard library only.

Every source is treated as if it could be compromised. Nothing downloaded is ever passed on: a picture is decoded here
(in Python, not a C image library), reduced to brightness numbers, and a brand new picture is written from those numbers;
the forecasts are reduced to range-checked numbers. Anything unexpected is dropped and the last good data stays, and the
map stops using that once it is too old. Runs from a timer as its own user, which cannot reach the home network.

  clouds   EUMETSAT, infrared picture from the ring of weather satellites, every 3 hours
  aurora   NOAA Space Weather Prediction Center, aurora forecast, and the planetary K index
  station  CelesTrak, the orbit of the International Space Station, asked once a day (their rule: no more than needed, and
           stop on any error, so a refusal also waits for the next day)
"""
import json
import os
import struct
import sys
import time
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timezone

OUT = os.environ.get('GD_SKY', '/var/lib/gd-sky')
W, H = 2048, 1024
EUM = 'https://view.eumetsat.int/geoserver/wms?' + urllib.parse.urlencode({
    'service': 'WMS', 'version': '1.3.0', 'request': 'GetMap', 'layers': 'mumi:worldcloudmap_ir108', 'styles': '',
    'crs': 'EPSG:4326', 'bbox': '-90,-180,90,180', 'width': W, 'height': H, 'format': 'image/png', 'transparent': 'false'})
OVATION = 'https://services.swpc.noaa.gov/json/ovation_aurora_latest.json'
KP = 'https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json'
STATION = 'https://celestrak.org/NORAD/elements/gp.php?CATNR=25544&FORMAT=csv'
SLOT = 3 * 3600
DAY = 86400


class Bad(Exception):
    """The data is not what it should be."""


# ---------------------------------------------------------------- download
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None                                  # a redirect becomes an error: only the addresses above are ever asked


def fetch(url, limit, seconds):
    """At most `limit` bytes within about `seconds`, over checked HTTPS."""
    if not url.startswith('https://'):
        raise Bad('not https')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    end, parts, size = time.monotonic() + seconds, [], 0
    with opener.open(url, timeout=90) as r:
        while True:
            block = r.read1(65536)
            if not block:
                return b''.join(parts)
            size += len(block)
            if size > limit:
                raise Bad('too big')
            if time.monotonic() > end:
                raise Bad('too slow')
            parts.append(block)


# ---------------------------------------------------------------- PNG, just enough and strict
SIG = b'\x89PNG\r\n\x1a\n'
CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}                  # gray, RGB, gray+alpha, RGB+alpha; palettes are refused


def read_png(data, w, h, palette=False):
    """First channel of an 8-bit PNG of exactly w x h, as a bytearray. With palette: a picture of numbered colors, read as
    255 where its color can be seen and 0 where it is see-through."""
    if data[:8] != SIG:
        raise Bad('not a PNG')
    at, head, idat, ended, colors, clear = 8, None, [], False, 0, None
    while at < len(data):
        if at + 12 > len(data):
            raise Bad('cut off')
        n, kind = struct.unpack('>I4s', data[at:at + 8])
        if n > len(data) - at - 12:
            raise Bad('chunk too long')
        body = data[at + 8:at + 8 + n]
        if zlib.crc32(kind + body) != struct.unpack('>I', data[at + 8 + n:at + 12 + n])[0]:
            raise Bad('bad checksum')
        at += 12 + n
        if head is None:
            if kind != b'IHDR' or n != 13:
                raise Bad('no header')
            head = struct.unpack('>IIBBBBB', body)
            if head[0] != w or head[1] != h or head[2] != 8 or head[3] not in ((3,) if palette else CHANNELS) or head[4:] != (0, 0, 0):
                raise Bad('unexpected picture format')
        elif palette and kind == b'PLTE' and not colors and not idat and n and n % 3 == 0 and n <= 768:
            colors = n // 3
        elif palette and kind == b'tRNS' and colors and clear is None and not idat and n <= colors:
            clear = body
        elif kind == b'IDAT':
            idat.append(body)
        elif kind == b'IEND':
            ended = True
            break
        elif not kind[0] & 32:
            raise Bad('unexpected chunk')            # unknown optional chunks are skipped, anything essential is refused
    if not ended:
        raise Bad('cut off')
    if palette and (not colors or clear is None):
        raise Bad('no palette')
    bpp = 1 if palette else CHANNELS[head[3]]
    stride = w * bpp
    want = (stride + 1) * h
    z = zlib.decompressobj()
    try:
        raw = z.decompress(b''.join(idat), want + 1)  # never unpacks more than the picture needs
    except zlib.error:
        raise Bad('bad compression') from None
    if len(raw) != want:
        raise Bad('wrong amount of picture data')
    out, prev, pos = bytearray(w * h), bytearray(stride), 0
    for y in range(h):
        f, line = raw[pos], bytearray(raw[pos + 1:pos + 1 + stride])
        pos += stride + 1
        if f == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 255
        elif f == 2:
            line = bytearray([(a + b) & 255 for a, b in zip(line, prev)])
        elif f == 3:
            for i in range(stride):
                line[i] = (line[i] + (((line[i - bpp] if i >= bpp else 0) + prev[i]) >> 1)) & 255
        elif f == 4:
            for i in range(stride):
                a, b, c = (line[i - bpp], prev[i], prev[i - bpp]) if i >= bpp else (0, prev[i], 0)
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - c - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        elif f:
            raise Bad('bad filter')
        out[y * w:(y + 1) * w] = line[::bpp]
        prev = line
    if palette:
        if max(out) >= colors:
            raise Bad('color not in the palette')
        out = out.translate(bytes(0 if i < len(clear) and clear[i] < 128 else 255 for i in range(256)))
    return out


def write_png(gray, w, h):
    def chunk(kind, body):
        return struct.pack('>I', len(body)) + kind + body + struct.pack('>I', zlib.crc32(kind + body))
    rows = bytearray()
    prev = bytes(w)
    for y in range(h):
        line = gray[y * w:(y + 1) * w]
        rows.append(2)                               # "up" filter: smaller files
        rows += bytes([(a - b) & 255 for a, b in zip(line, prev)])
        prev = line
    return SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 0, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(bytes(rows), 6)) + chunk(b'IEND', b'')


# ---------------------------------------------------------------- infrared brightness -> cloud cover
def percentile(values, p):
    count = [0] * 256
    for v in values:
        count[v] += 1
    total = sum(count[1:])                           # 0 = no data
    if not total:
        return None
    need, seen = total * p, 0
    for v in range(1, 256):
        seen += count[v]
        if seen >= need:
            return v
    return 255


def cloud_cover(ir, w=W, h=H, block=128):
    """In infrared, cold is bright: high cloud is brightest, and bare ground or sea shows its own warmth. Take the usual
    clear-sky brightness around each place away, so only what is colder than the surface is left."""
    if sum(1 for v in ir if v) < 0.6 * w * h:
        raise Bad('mostly empty picture')
    bw, bh = w // block, h // block
    ground = []
    for by in range(bh):
        band = percentile(ir[by * block * w:(by + 1) * block * w], 0.25) or 90
        row = []
        for bx in range(bw):
            cells = bytearray()
            for y in range(by * block, (by + 1) * block, 2):
                cells += ir[y * w + bx * block:y * w + (bx + 1) * block:2]
            row.append(min(band + 22, max(band, percentile(cells, 0.2) or band)))
        ground.append(row)
    level = [max(0, min(255, round(255 * max(0.0, (d - 9) / 88) ** 0.85))) for d in range(256)]
    out = bytearray(w * h)
    cols = []                                        # for each column: the two blocks to blend, and how much of the second
    for x in range(w):
        fx = (x + 0.5) / block - 0.5
        i = int(fx // 1)
        cols.append((i % bw, (i + 1) % bw, fx - i))
    for y in range(h):
        fy = min(bh - 1.0, max(0.0, (y + 0.5) / block - 0.5))
        j = min(bh - 2, int(fy)); t = fy - j
        g = [a * (1 - t) + b * t for a, b in zip(ground[j], ground[j + 1])]
        row = ir[y * w:(y + 1) * w]
        out[y * w:(y + 1) * w] = bytes([level[max(0, int(v - g[a] * (1 - k) - g[b] * k))] for v, (a, b, k) in zip(row, cols)])
    return edges(ir, out, w, h)


def edges(ir, out, w, h):
    """Near the poles the satellites look sideways through the air, which shows as a bright arc along the edge of their view.
    Not cloud: fade out what is too bright there, and the last bit before the edge."""
    fade = h // 36
    for rows in (range(0, h // 5), range(h - 1, h - 1 - h // 5, -1)):
        since = [0] * w                              # how far this column is past the edge of the view and its glare
        for y in rows:
            pole = min(1.0, (h // 5 - min(y, h - 1 - y)) / (h / 20))       # fully from about 63 degrees on, nothing at 54
            for x in range(w):
                v = ir[y * w + x]
                since[x] = since[x] + 1 if 0 < v < 225 else 0
                keep = min(1.0, since[x] / fade) * min(1.0, max(0.0, (192 - v) / 36))
                if keep < 1:
                    out[y * w + x] = int(out[y * w + x] * (1 - pole * (1 - keep)))
    return out


# ---------------------------------------------------------------- forecasts
def stamp(text):
    if not isinstance(text, str) or len(text) > 40:
        raise Bad('bad time')
    try:
        d = datetime.fromisoformat(text.replace('Z', '+00:00'))
    except ValueError:
        raise Bad('bad time') from None
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def number(v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        raise Bad('number out of range')
    return v


def load(data):
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        raise Bad('not JSON') from None


def aurora(data, now):
    """Forecast grid (1 degree, chance of aurora in %) -> 360 x 181 bytes, north on top, 180 W on the left."""
    d = load(data)
    if not isinstance(d, dict):
        raise Bad('unexpected shape')
    at = stamp(d.get('Forecast Time'))
    if not now - 6 * 3600 < at < now + 6 * 3600:
        raise Bad('forecast for another time')
    cells = d.get('coordinates')
    if not isinstance(cells, list) or len(cells) != 360 * 181:
        raise Bad('wrong grid')
    grid, filled = bytearray(360 * 181), 0
    for c in cells:
        if not isinstance(c, list) or len(c) != 3:
            raise Bad('wrong grid')
        lon, lat, v = int(number(c[0], 0, 359)), int(number(c[1], -90, 90)), number(c[2], 0, 100)
        grid[(90 - lat) * 360 + (lon + 180) % 360] = round(v * 2.55)
        filled += 1
    return int(at), grid


def kp_index(data, now):
    d = load(data)
    if not isinstance(d, list) or not d or not isinstance(d[-1], dict):
        raise Bad('unexpected shape')
    at = stamp(d[-1].get('time_tag'))
    if not now - 12 * 3600 < at < now + 3600:
        raise Bad('old reading')
    return int(at), round(float(number(d[-1].get('Kp'), 0, 9)), 2)


ORBIT = (('MEAN_MOTION', 15, 16.3), ('ECCENTRICITY', 0, 0.01), ('INCLINATION', 51, 52.3), ('RA_OF_ASC_NODE', 0, 360),
         ('ARG_OF_PERICENTER', 0, 360), ('MEAN_ANOMALY', 0, 360), ('MEAN_MOTION_DOT', -0.02, 0.02))


def orbit(data, now):
    """CelesTrak's two lines of CSV -> [time, turns a day, then the other numbers of ORBIT], and only if it is the station's orbit."""
    try:
        rows = [r.split(',') for r in data.decode('ascii').strip().splitlines()]
    except UnicodeDecodeError:
        raise Bad('not plain text') from None
    if len(rows) != 2 or len(rows[0]) != len(rows[1]) or len(rows[0]) > 40:
        raise Bad('unexpected shape')
    d = dict(zip(*rows))
    if d.get('NORAD_CAT_ID') != '25544':
        raise Bad('not the space station')
    at = stamp(d.get('EPOCH'))
    if not now - 7 * DAY < at < now + DAY:
        raise Bad('orbit for another time')
    out = [round(at, 3)]
    for name, lo, hi in ORBIT:
        try:
            v = float(d.get(name, ''))
        except ValueError:
            raise Bad('not a number') from None
        out.append(number(v, lo, hi))
    return out


# ---------------------------------------------------------------- one round
def save(name, data):
    tmp = os.path.join(OUT, '.' + name)
    with open(tmp, 'wb') as f:
        f.write(data)
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(OUT, name))


def known():
    try:
        with open(os.path.join(OUT, 'sky.json'), 'rb') as f:
            d = json.loads(f.read(4096))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def get_clouds(state, now, get):
    slot = int(now // SLOT) * SLOT
    for at in range(slot, slot - 4 * SLOT, -SLOT):
        if state.get('clouds', 0) >= at:
            return                                   # nothing newer out yet
        try:
            png = get(EUM + '&time=' + time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(at)), 12_000_000, 300)
            cover = cloud_cover(read_png(png, W, H))
        except Bad as e:                             # the newest one is often not out yet: the answer is then an error text
            print('clouds', time.strftime('%d %H:%MZ', time.gmtime(at)), 'not usable:', e)
            continue
        save('clouds.png', write_png(cover, W, H))
        state['clouds'] = at
        return


def get_aurora(state, now, get):
    at, grid = aurora(get(OVATION, 3_000_000, 60), now)
    save('aurora.png', write_png(grid, 360, 181))
    state['aurora'] = at


def get_kp(state, now, get):
    state['kp_at'], state['kp'] = kp_index(get(KP, 300_000, 60), now)


def get_station(state, now, get):
    if 0 <= now - state.get('station_try', 0) < DAY - 300:
        return
    state['station_try'] = int(now)                  # noted before asking, so an error is not followed by another try today
    state['station'] = orbit(get(STATION, 5000, 30), now)


def main(get=fetch, now=None):
    now, state, failed = now or time.time(), known(), 0
    for name, job in (('aurora', get_aurora), ('kp', get_kp), ('station', get_station), ('clouds', get_clouds)):
        try:
            job(state, now, get)
        except Exception as e:                       # one source failing never stops the others
            failed += 1
            print(name, 'failed:', type(e).__name__, str(e)[:120].encode('ascii', 'replace').decode())
        save('sky.json', json.dumps({k: state[k] for k in ('clouds', 'aurora', 'kp', 'kp_at', 'station', 'station_try') if k in state}).encode())
    print('sky:', json.dumps(state))
    return 1 if failed == 4 else 0


if __name__ == '__main__':
    sys.exit(main())
