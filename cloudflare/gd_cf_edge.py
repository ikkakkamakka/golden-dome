#!/usr/bin/env python3
"""Golden Dome: pull Cloudflare security events (blocks, challenges, bot actions) for the user's zones
and write them as JSON lines for Wazuh. Runs as the unprivileged gdcf user on monitor-vm.

Zones: GD_CF_ZONES is a comma list of domain names, or * for every zone the token can see (looked at again
every hour, so a domain added to the token is picked up by itself). Without it, GD_CF_ZONE (one domain).
Token: read-only API token (Zone:Read + Analytics:Read on the watched zones), stored by the user in
/etc/gd-cloudflare/api-token (root:gdcf 640). It is never logged or printed.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

ZONE_NAME = os.environ.get('GD_CF_ZONE', '')
ZONES = [z.strip().lower() for z in os.environ.get('GD_CF_ZONES', ZONE_NAME).split(',') if z.strip()]
REFRESH = 3600                 # seconds between looks at which zones the token can see
MAX_ZONES = 50
TOKEN_FILE = os.environ.get('GD_CF_TOKEN_FILE', '/etc/gd-cloudflare/api-token')
OUT = os.environ.get('GD_CF_OUT', '/var/log/gd-cloudflare/edge.json')
STATE = os.environ.get('GD_CF_STATE', '/var/lib/gd-cf-edge/state.json')
INTERVAL = int(os.environ.get('GD_CF_INTERVAL', '120'))
API = 'https://api.cloudflare.com/client/v4'
# Not attacks: requests a rule let through, and Cloudflare's AI Labyrinth quietly adding decoy links to a page.
SKIP_ACTIONS = {'allow', 'skip', 'log', 'link_maze_injected'}
# Home's own public address (Uptime Kuma, the Plex apps, the user's browser) is never an attacker.
HOME_IPS = {ip.strip() for ip in os.environ.get('GD_HOME_IP', '').split(',') if ip.strip()}

FIELDS = ('action clientIP clientCountryName clientAsn clientASNDescription clientRequestHTTPHost '
          'clientRequestHTTPMethodName clientRequestPath datetime rayName source ruleId userAgent')
QUERY = ('query($zone:String!,$since:Time!,$until:Time!){viewer{zones(filter:{zoneTag:$zone})'
         '{firewallEventsAdaptive(limit:1000,orderBy:[datetime_ASC],'
         'filter:{datetime_geq:$since,datetime_leq:$until,action_neq:"link_maze_injected"'
         + ''.join(f',clientIP_neq:"{ip}"' for ip in sorted(HOME_IPS)[:1]) + '}){' + FIELDS + '}}}}')


def log(*a):
    print(*a, flush=True)


def token():
    with open(TOKEN_FILE) as f:
        t = f.read().strip().lstrip('﻿').strip()
    if not t:
        raise RuntimeError('token file is empty')
    return t


def call(path, body=None):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body else None,
                                 headers={'Authorization': 'Bearer ' + token(),
                                          'Content-Type': 'application/json',
                                          'User-Agent': 'golden-dome-edge/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        detail = e.read()[:300].decode('utf-8', 'replace')
        raise RuntimeError(f'HTTP {e.code} from Cloudflare: {detail}') from None


def zone_id(name=ZONE_NAME):
    d = call('/zones?name=' + name)
    if not d.get('success') or not d.get('result'):
        raise RuntimeError(f'zone {name} not visible to this token: {d.get("errors")}')
    return d['result'][0]['id']


def zones():
    """{domain: zone id} for the zones to watch. Names and ids are checked, so an odd answer can't inject anything."""
    found = {}
    if ZONES == ['*']:
        for page in range(1, 6):
            d = call(f'/zones?per_page=50&page={page}')
            if not d.get('success'):
                raise RuntimeError(f'zone list refused: {d.get("errors")}')
            for z in d.get('result') or []:
                name, zid = str(z.get('name', '')).lower(), str(z.get('id', ''))
                if re.fullmatch(r'[a-z0-9.-]{1,253}', name) and re.fullmatch(r'[0-9a-f]{32}', zid):
                    found[name] = zid
            if page >= ((d.get('result_info') or {}).get('total_pages') or 1):
                break
    else:
        for name in ZONES:
            found[name] = zone_id(name)
    if not found:
        raise RuntimeError('no zone visible to this token')
    return dict(sorted(found.items())[:MAX_ZONES])


def zone_state(state, zid, old_zone):
    """Each zone keeps its own place. The old single-zone state belongs to the zone that was watched before."""
    per = state.setdefault('zones', {})
    if old_zone and 'since' in state:
        per.setdefault(zid, {'since': state.pop('since'), 'rays': state.pop('rays', [])})
    return per.setdefault(zid, {})


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def save_state(s):
    tmp = STATE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(s, f)
    os.replace(tmp, STATE)


def iso(dt):
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')


def poll(zone, state):
    now = datetime.now(timezone.utc)
    since = state.get('since') or iso(now - timedelta(hours=1))
    # Cloudflare limits how far back a query may reach; never ask for more than 23 h
    if datetime.strptime(since, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc) < now - timedelta(hours=23):
        since = iso(now - timedelta(hours=23))
    d = call('/graphql', {'query': QUERY, 'variables': {'zone': zone, 'since': since, 'until': iso(now)}})
    if d.get('errors'):
        raise RuntimeError('GraphQL: ' + '; '.join(e.get('message', '?') for e in d['errors'])[:400])
    zones = (d.get('data') or {}).get('viewer', {}).get('zones') or []
    rows = zones[0].get('firewallEventsAdaptive', []) if zones else []
    seen = set(state.get('rays', []))
    written, newest, rays_at_newest = 0, since, []
    with open(OUT, 'a') as out:
        for r in rows:
            ray = r.get('rayName') or ''
            ts = r.get('datetime') or iso(now)
            # track the newest second's rays (already-seen ones too) before skipping, or they'd be re-sent next poll
            if ts > newest:
                newest, rays_at_newest = ts, []
            if ts == newest and ray:
                rays_at_newest.append(ray)
            if ray and ray in seen:
                continue
            if (r.get('action') or '').lower() in SKIP_ACTIONS or not r.get('clientIP') \
                    or r['clientIP'] in HOME_IPS:
                continue
            ev = {
                'gd_cf': 'edge',
                'srcip': r['clientIP'],
                'cf_action': r.get('action'),
                'cf_source': r.get('source'),
                'cf_rule': r.get('ruleId'),
                'cf_host': r.get('clientRequestHTTPHost'),
                'cf_method': r.get('clientRequestHTTPMethodName'),
                'cf_path': (r.get('clientRequestPath') or '')[:200],
                'cf_country': r.get('clientCountryName'),
                'cf_asn': r.get('clientAsn'),
                'cf_asn_name': (r.get('clientASNDescription') or '')[:80],
                'cf_ua': (r.get('userAgent') or '')[:160],
                'cf_ray': ray,
                'cf_time': ts,
            }
            out.write(json.dumps(ev, separators=(',', ':')) + '\n')
            written += 1
    # next query starts at the newest event's second; rays already handled at that second are skipped
    state['since'] = newest if rows else iso(now - timedelta(seconds=90))
    state['rays'] = rays_at_newest[-500:] if rows else []
    return len(rows), written


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--check':
        try:
            check()
        except Exception as e:      # status only; never the token
            log('check failed:', str(e)[:300])
        return
    run()


def check():
    v = call('/user/tokens/verify')
    log('token:', (v.get('result') or {}).get('status', 'invalid'))
    now = datetime.now(timezone.utc)
    for name, zone in zones().items():
        d = call('/graphql', {'query': QUERY, 'variables': {'zone': zone, 'since': iso(now - timedelta(hours=23)),
                                                            'until': iso(now)}})
        if d.get('errors'):
            log(name, 'security events: ERROR', '; '.join(e.get('message', '?') for e in d['errors'])[:300])
        else:
            rows = d['data']['viewer']['zones'][0]['firewallEventsAdaptive']
            log(name, 'visible; security events in last 23 h:', len(rows))


def cycle(watch, state):
    """One pass over every zone. A zone that fails is skipped this time; the others still run. -> failures"""
    bad = 0
    for name, zid in watch.items():
        try:
            n, w = poll(zid, zone_state(state, zid, name == ZONE_NAME))
            if w:
                log(f'{name}: {w} new edge events ({n} rows)')
        except Exception as e:      # never print the token
            log(f'{name}: poll error:', str(e)[:300])
            bad += 1
    return bad


def run():
    watch, looked, backoff = None, 0.0, INTERVAL
    while True:
        try:
            if watch is None or time.time() - looked > REFRESH:
                new = zones()
                if new != watch:
                    log('watching', len(new), 'zone(s):', ', '.join(new))
                watch, looked = new, time.time()
            state = load_state()
            bad = cycle(watch, state)
            save_state(state)
            backoff = INTERVAL if bad < len(watch) else min(backoff * 2, 1800)
            if bad == len(watch):
                watch = None
        except FileNotFoundError:
            log('waiting for token file', TOKEN_FILE)
            backoff = 300
        except Exception as e:      # keep running; never print the token
            log('error:', str(e)[:400])
            watch, backoff = None, min(backoff * 2, 1800)
        time.sleep(backoff)


if __name__ == '__main__':
    main()
