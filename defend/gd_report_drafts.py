#!/usr/bin/env python3
"""Golden Dome: abuse report DRAFTS for real attacks. Nothing is ever sent.

Run on the PC when you want to look:   python defend/gd_report_drafts.py [--days 7]
It reads the Wazuh alerts on monitor-vm (read only, through the Proxmox host), keeps only real attacks
(hunting for password or config files, login guessing, high-severity intrusions), looks up who owns each
address and its abuse contact (RDAP, the public registry lookup), and writes one Markdown draft per owner
into reports/drafts/. You read them and decide; sending is always done by you.

Left out on purpose: homepage visits and bots, your own addresses, private and Tailscale ranges, drills
(custom Suricata rules 9100000+), and anything already drafted (reports/drafted.json).
Registry answers come from outside, so they are checked strictly: only a plain e-mail address, a short name
and a valid network range are used, never anything else from them.
"""
import argparse
import os
import datetime as dt
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / 'reports' / 'drafts'
DONE = ROOT / 'reports' / 'drafted.json'
OWN = set(os.environ.get('GD_HOME_IP', '').replace(',', ' ').split())     # home's public address(es)
PROXMOX = os.environ.get('GD_PROXMOX_HOST', '192.168.1.101')
VMID = str(int(os.environ.get('GD_MONITOR_VMID', '100')))     # the Wazuh VM's Proxmox ID
NOT_OURS = [ipaddress.ip_network(n) for n in ('100.64.0.0/10', 'fd7a:115c:a1e0::/48')]
BRUTE = {'100310': 'SSH password guessing', '100301': 'repeated Windows sign-in failures', '100316': 'repeated Proxmox login failures'}
ATTACK_PATH = re.compile(r'wp-config|\.env\b|\.git/|wp-login|xmlrpc|phpmyadmin|/etc/passwd|\.\./|cgi-bin|\.aws/|id_rsa|'
                         r'\.(bak|old|orig|save|swp|sql|tar|zip|gz)$|shell|eval-stdin|/vendor/phpunit|config\.(json|php|yml)', re.I)
WIN_SSH = pathlib.Path('C:/Windows/System32/OpenSSH/ssh.exe')        # uses the Windows key manager
SSH = str(WIN_SSH) if WIN_SSH.exists() else 'ssh'
EMAIL = re.compile(r'^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$')

# Runs inside monitor-vm (read only): prints one JSON line per candidate event from the last DAYS days.
EXTRACT = r'''
import json,gzip,glob,os,time
DAYS=%d; cut=time.time()-DAYS*86400
files=[f for f in glob.glob('/var/ossec/logs/alerts/*/*/ossec-alerts-*.json*') if os.path.getmtime(f)>=cut]+['/var/ossec/logs/alerts/alerts.json']
for f in sorted(set(files)):
  op=gzip.open if f.endswith('.gz') else open
  try: h=op(f,'rt',errors='replace')
  except OSError: continue
  with h:
    for l in h:
      if not any(k in l for k in ('"100340"','"100310"','"100301"','"100316"','"100320"')): continue
      try: a=json.loads(l)
      except ValueError: continue
      d=a.get('data') or {}; al=d.get('alert') or {}
      print(json.dumps({'ts':a.get('timestamp'),'rule':a['rule']['id'],'ip':d.get('srcip') or d.get('src_ip'),
        'path':d.get('cf_path'),'host':d.get('cf_host'),'method':d.get('cf_method'),'ray':d.get('cf_ray'),'cft':d.get('cf_time'),'cfsrc':d.get('cf_source'),
        'ua':d.get('cf_ua'),'sid':al.get('signature_id'),'sig':al.get('signature'),'dport':d.get('dest_port'),'dst':d.get('dest_ip')}))
'''


def fetch(days):
    script = EXTRACT % days
    remote = ("cat > /tmp/gdr.py && qm guest exec " + VMID + " --pass-stdin 1 --timeout 120 -- python3 - < /tmp/gdr.py"
              " | python3 -c 'import sys,json;print(json.load(sys.stdin).get(\"out-data\",\"\"))'; rm -f /tmp/gdr.py")
    r = subprocess.run([SSH, '-o', 'BatchMode=yes', 'root@' + PROXMOX, remote], input=script, capture_output=True, text=True, timeout=180)
    if r.returncode:
        sys.exit('Could not read the alerts: ' + r.stderr.strip()[:300])
    return [json.loads(l) for l in r.stdout.splitlines() if l.startswith('{')]


def public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return a.is_global and ip not in OWN and not any(a in n for n in NOT_OURS)


def qualify(e):
    """A real attack worth a report -> short description, else None."""
    if not public(e.get('ip')):
        return None
    r = e.get('rule')
    if r == '100340':
        if e.get('cfsrc') == 'test' or not ATTACK_PATH.search(e.get('path') or ''):
            return None
        return 'requested %s on %s (hunting for files that hold passwords or settings)' % (e['path'][:120], (e.get('host') or 'a website')[:80])
    if r in BRUTE:
        return BRUTE[r]
    if r == '100320':
        try:
            if int(e.get('sid') or 0) >= 9100000:      # our own drill rules
                return None
        except ValueError:
            return None
        return 'network intrusion attempt: %s' % (e.get('sig') or 'high-severity signature')[:120]
    return None


def abuse_contact(data):
    """From an RDAP answer: (owner name, abuse e-mail, network range). Anything odd becomes None."""
    def vcard(ent, key):
        for item in (ent.get('vcardArray') or [None, []])[1] or []:
            if isinstance(item, list) and len(item) >= 4 and item[0] == key and isinstance(item[3], str):
                return item[3]
        return None

    def walk(ents):
        for ent in ents or []:
            if not isinstance(ent, dict):
                continue
            yield ent
            yield from walk(ent.get('entities'))
    email = None
    for ent in walk(data.get('entities')):
        if 'abuse' in (ent.get('roles') or []):
            m = (vcard(ent, 'email') or '').strip()
            if EMAIL.match(m):
                email = m.lower()
                break
    name = data.get('name') if isinstance(data.get('name'), str) else None
    for ent in walk(data.get('entities')):
        if 'registrant' in (ent.get('roles') or []) and vcard(ent, 'fn'):
            name = vcard(ent, 'fn')
            break
    name = re.sub(r'[^\w .,&()-]', '', name or '')[:80] or None
    net = None
    try:
        s, e = data.get('startAddress'), data.get('endAddress')
        net = ', '.join(str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(s), ipaddress.ip_address(e)))[:120]
    except (ValueError, TypeError):
        pass
    return name, email, net


def lookup(ip, cache):
    if ip in cache:
        return cache[ip]
    try:
        req = urllib.request.Request('https://rdap.org/ip/' + ip, headers={'Accept': 'application/rdap+json', 'User-Agent': 'abuse-draft-tool'})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read(2_000_000))
        cache[ip] = abuse_contact(data if isinstance(data, dict) else {})
    except Exception:              # no answer: the draft says the contact still has to be found
        cache[ip] = (None, None, None)
    return cache[ip]


def utc(ts):
    try:
        return dt.datetime.fromisoformat(ts.replace('Z', '+00:00')).astimezone(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (AttributeError, ValueError):
        return str(ts)[:30]


def group(events, owner_of):
    """Real attacks grouped by owner (one report per provider), newest last."""
    groups = {}
    for e in events:
        what = qualify(e)
        if not what:
            continue
        name, email, net = owner_of(e['ip'])
        key = email or name or e['ip']
        g = groups.setdefault(key, {'name': name, 'email': email, 'nets': set(), 'rows': []})
        if net:
            g['nets'].add(net)
        g['rows'].append({'ts': e['ts'], 'when': utc(e.get('cft') or e['ts']), 'ip': e['ip'], 'what': what, 'ray': e.get('ray'), 'rule': e.get('rule')})
    for g in groups.values():
        g['rows'].sort(key=lambda r: r['when'])
    return groups


def render(g):
    ips = sorted({r['ip'] for r in g['rows']}, key=ipaddress.ip_address)
    lines = ['# DRAFT abuse report - not sent', '',
             'To: %s' % (g['email'] or '(no abuse contact found: look it up at https://rdap.org/ip/%s)' % ips[0]),
             'Subject: Abuse from %s' % (', '.join(ips) if len(ips) <= 4 else '%s and %d more' % (ips[0], len(ips) - 1)), '',
             'Owner per registry: %s' % (g['name'] or 'unknown') + (' (%s)' % '; '.join(sorted(g['nets'])) if g['nets'] else ''), '', '---', '',
             'Hello,', '',
             'The address%s below, on your network, made the attempts listed here against my websites and home network. They were blocked; '
             'I am reporting them so you can stop the source.' % ('es' if len(ips) > 1 else ''), '',
             '| Time | From | What happened | Cloudflare Ray ID |', '|---|---|---|---|']
    for r in g['rows'][:60]:
        lines.append('| %s | %s | %s | %s |' % (r['when'], r['ip'], r['what'].replace('|', '/'), r['ray'] or ''))
    if len(g['rows']) > 60:
        lines.append('| ... | | %d more events | |' % (len(g['rows']) - 60))
    lines += ['', 'All times are UTC. The Ray IDs let Cloudflare confirm each request.', '', 'Thank you.', '', '---', '',
              'Before sending: check the times and the contact, remove anything you do not want to share. '
              'Optional: report each address at https://www.abuseipdb.com/ (categories: Web App Attack, Hacking).']
    return '\n'.join(lines) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--days', type=int, default=7)
    args = ap.parse_args()
    done = set(json.loads(DONE.read_text())) if DONE.exists() else set()
    events = [e for e in fetch(max(1, min(args.days, 30))) if '%s|%s|%s' % (e.get('ts'), e.get('ip'), e.get('rule')) not in done]
    cache = {}
    groups = group(events, lambda ip: lookup(ip, cache))
    OUT.mkdir(parents=True, exist_ok=True)
    today = dt.date.today().isoformat()
    for key, g in groups.items():
        slug = re.sub(r'[^a-z0-9]+', '-', (g['name'] or key).lower()).strip('-')[:40] or 'unknown'
        path = OUT / ('%s-%s.md' % (today, slug))
        path.write_text(render(g), encoding='utf-8')
        print('draft:', path.relative_to(ROOT), '-', len(g['rows']), 'events from', len({r['ip'] for r in g['rows']}), 'address(es)')
        done.update('%s|%s|%s' % (r['ts'], r['ip'], r['rule']) for r in g['rows'])
    if not groups:
        print('No real attacks to report in the last %d days.' % args.days)
    DONE.write_text(json.dumps(sorted(done)))


if __name__ == '__main__':
    main()
