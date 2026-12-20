#!/usr/bin/python3
"""One-time: rebuild the last ~48 h of Golden Dome pushes into /var/ossec/logs/golden-dome-pushes.json.

Replays Wazuh alerts through the same rules as custom-golden-dome-pushover (level >= 12 or rule 100201, same
dedupe windows), so the map's notification panel has history from before push logging started. Entries are
marked "backfill": true. Does nothing if the push log already has entries.
"""
import glob
import gzip
import json
import os
import time
from datetime import datetime, timezone

LOG = '/var/ossec/logs/golden-dome-pushes.json'
LONG_DEDUPE = {'100314': 28800, '100341': 3600}
PER_RULE_ONLY = {'100341'}
HORIZON = time.time() - 48 * 3600


def dig(d, path):
    for part in path.split('.'):
        if not isinstance(d, dict) or part not in d:
            return None
        d = d[part]
    return d if d not in ('', '-', None) else None


def first(a, *paths):
    for p in paths:
        v = dig(a, p)
        if v:
            return str(v)
    return None


def sources():
    archives = sorted(glob.glob('/var/ossec/logs/alerts/*/*/ossec-alerts-*.json.gz'), key=os.path.getmtime)[-2:]
    for path in archives:
        with gzip.open(path, 'rb') as f:
            yield from f
    with open('/var/ossec/logs/alerts/alerts.json', 'rb') as f:
        yield from f


def main():
    if os.path.exists(LOG) and os.path.getsize(LOG) > 0:
        print('push log already has entries; nothing to do')
        return
    sent, out = {}, []
    for line in sources():
        if b'"level":1' not in line and b'"level":2' not in line and b'"100201"' not in line:
            continue                          # quick filter: levels 10-15 start with "1", 20+ do not exist
        try:
            a = json.loads(line)
        except ValueError:
            continue
        rule = a.get('rule', {})
        rid = str(rule.get('id', ''))
        if int(rule.get('level', 0)) < 12 and rid != '100201':
            continue
        try:
            ts = datetime.strptime(a['timestamp'][:19], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
        except (KeyError, ValueError):
            continue
        if ts < HORIZON:
            continue
        src = first(a, 'data.srcip', 'data.src_ip', 'data.win.eventdata.ipAddress', 'data.win.eventdata.sourceAddress')
        if src and src.startswith('::ffff:'):
            src = src[7:]
        key = rid + ':' + str(a.get('agent', {}).get('id', '000')) + ':' + ('' if rid in PER_RULE_ONLY else (src or ''))
        if ts - sent.get(key, 0) < LONG_DEDUPE.get(rid, 900):
            continue
        sent[key] = ts
        out.append({'ts': round(ts, 1), 'kind': 'Backup failure' if rid == '100201' else 'Security alert',
                    'desc': rule.get('description', 'Wazuh alert')[:160], 'rule': rid, 'level': rule.get('level'),
                    'host': dig(a, 'agent.name') or 'unknown', 'src': src, 'site': first(a, 'data.cf_host'),
                    'sig': (first(a, 'data.alert.signature') or '')[:120] or None, 'backfill': True})
    out.sort(key=lambda e: e['ts'])
    fd = os.open(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    with os.fdopen(fd, 'a') as f:
        for e in out:
            f.write(json.dumps(e, separators=(',', ':')) + '\n')
    print('backfilled', len(out), 'pushes')
    for e in out[-12:]:
        print(time.strftime('%m-%d %H:%M', time.localtime(e['ts'])), e['rule'], e['level'], e['host'], e['desc'][:70])


if __name__ == '__main__':
    main()
