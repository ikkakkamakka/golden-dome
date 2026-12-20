#!/usr/bin/env python3
"""Golden Dome: fetch public lists of who owns an address, to label attackers on the map. Standard library only.

Labels are information only: nothing here is ever used to block an address. Every list is treated as if it could be
compromised: only plain address ranges are kept, each one is checked, and the names shown on the map are fixed in
gd_attackmap.py, never taken from a download. A list that looks wrong is dropped and the last good one stays until it is
too old. No address of ours or of an attacker is ever sent out. Runs once a day as its own user (gd-lists.service).

  spamhaus     The Spamhaus Project, DROP: networks run by criminals ((c) The Spamhaus Project, spamhaus.org/drop/terms)
  research     SANS Internet Storm Center / DShield: known research scanners (isc.sans.edu, CC BY-NC-SA)
  the others   ranges the services publish themselves
"""
import ipaddress
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gd_sky import Bad, fetch, load  # noqa: E402

OUT = os.environ.get('GD_LISTS', '/var/lib/gd-lists')
SCANNERS = ('shodan', 'univmichigan', 'qualys', 'scorecard', 'leakix', 'cybergreen', 'censys', 'shadowserver')


def nets(items, least, most):
    """Checked, merged ranges. Wide or non-public ones mean the list is wrong, so the whole list is refused."""
    if not least <= len(items) <= most:
        raise Bad('unexpected number of entries: %d' % len(items))
    out = {4: [], 6: []}
    for text in items:
        if not isinstance(text, str) or len(text) > 49:
            raise Bad('not an address')
        try:
            n = ipaddress.ip_network(text)
        except ValueError:
            raise Bad('not an address') from None
        if n.prefixlen < (8 if n.version == 4 else 16):
            raise Bad('range too wide')
        if n.is_private or n.is_multicast or n.is_reserved or n.is_loopback or n.is_link_local:
            raise Bad('not a public range')
        out[n.version].append(n)
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(out[v])]


def shape(v, kind):
    if not isinstance(v, kind):
        raise Bad('unexpected shape')
    return v


def spamhaus(data):
    out = []
    for line in filter(None, data.splitlines()):
        d = shape(load(line), dict)
        if d.get('type') != 'metadata':
            out.append(d.get('cidr'))
    return out


def cloudflare(data):
    d = shape(shape(load(data), dict).get('result'), dict)
    return shape(d.get('ipv4_cidrs'), list) + shape(d.get('ipv6_cidrs'), list)


def google(data):
    return [shape(p, dict).get('ipv4Prefix') or p.get('ipv6Prefix') for p in shape(shape(load(data), dict).get('prefixes'), list)]


def amazon(data, service):
    d = shape(load(data), dict)
    return [p.get('ip_prefix') or p.get('ipv6_prefix') for k in ('prefixes', 'ipv6_prefixes') for p in shape(d.get(k), list)
            if shape(p, dict).get('service') == service]


def fastly(data):
    d = shape(load(data), dict)
    return shape(d.get('addresses'), list) + shape(d.get('ipv6_addresses'), list)


def research(data):
    """Scanner -> addresses; a name we do not know counts as plain 'research'."""
    out = {}
    for r in shape(load(data), list):
        kind = shape(r, dict).get('type')
        out.setdefault(kind if kind in SCANNERS else 'research', []).append(r.get('ipv4'))
    return out


def jobs(get):
    """Each job returns {list name: ranges}."""
    def two(a, b):
        return get(a, 2_000_000, 60) + b'\n' + get(b, 2_000_000, 60)

    def aws():
        data = get('https://ip-ranges.amazonaws.com/ip-ranges.json', 12_000_000, 120)
        return {'cloudfront': nets(amazon(data, 'CLOUDFRONT'), 20, 5000), 'ec2': nets(amazon(data, 'EC2'), 200, 20000)}

    def scans():
        found = research(get('https://isc.sans.edu/api/threatcategory/research?json', 3_000_000, 60))
        if sum(map(len, found.values())) < 50:
            raise Bad('too few entries')
        return {k: nets(v, 1, 20000) for k, v in found.items()}
    return (
        ('spamhaus', lambda: {'spamhaus': nets(spamhaus(two('https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json')), 300, 20000)}),
        ('research', scans),
        ('cloudflare', lambda: {'cloudflare': nets(cloudflare(get('https://api.cloudflare.com/client/v4/ips', 200_000, 60)), 5, 200)}),
        ('google', lambda: {'google': nets(google(get('https://www.gstatic.com/ipranges/goog.json', 1_000_000, 60)), 20, 2000)}),
        ('gcloud', lambda: {'gcloud': nets(google(get('https://www.gstatic.com/ipranges/cloud.json', 3_000_000, 60)), 200, 20000)}),
        ('amazon', aws),
        ('fastly', lambda: {'fastly': nets(fastly(get('https://api.fastly.com/public-ip-list', 200_000, 60)), 5, 500)}))


def known():
    try:
        with open(os.path.join(OUT, 'lists.json'), 'rb') as f:
            d = json.loads(f.read(8_000_000))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def main(get=fetch, now=None):
    now, state, failed = int(now or time.time()), known(), 0
    todo = jobs(get)
    for name, job in todo:
        try:
            for key, found in job().items():
                state[key] = {'at': now, 'nets': found}
            print(name, 'ok')
        except Exception as e:                       # one source failing never stops the others
            failed += 1
            print(name, 'failed:', type(e).__name__, str(e)[:120].encode('ascii', 'replace').decode())
    tmp = os.path.join(OUT, '.lists.json')
    with open(tmp, 'w', encoding='ascii') as f:
        json.dump(state, f, separators=(',', ':'))
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(OUT, 'lists.json'))
    print('lists:', {k: len(v['nets']) for k, v in state.items() if isinstance(v, dict) and isinstance(v.get('nets'), list)})
    return 1 if failed == len(todo) else 0


if __name__ == '__main__':
    sys.exit(main())
