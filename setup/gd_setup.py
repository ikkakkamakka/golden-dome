#!/usr/bin/env python3
"""Golden Dome setup: detect your network, confirm it with you, write /etc/golden-dome/golden-dome.env, install the
parts you pick, and remember exactly what it created so --uninstall can take it all away again.

    sudo ./setup.sh                      detect, ask, install (re-running is safe)
    sudo ./setup.sh --dry-run            show what it would do, change nothing
    sudo ./setup.sh --yes --parts map,health   no questions (accept what it detects)
    sudo ./setup.sh --uninstall          remove every part it installed (or: --uninstall defend)
    ./setup.sh --detect                  print what it detects, change nothing, no root needed

Runs on the machine that has the Wazuh manager (Debian/Ubuntu with systemd). Python standard library only.
It never fills in the never-block list or the router by itself: you confirm every value first.
"""
import argparse
import base64
import getpass
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
ROOT = Path(os.environ.get('GD_SETUP_ROOT', '/'))           # tests point this at a scratch folder; commands are then only shown
FAKE = str(ROOT) not in ('/', '\\') and ROOT != Path('/')
ENV_FILE = '/etc/golden-dome/golden-dome.env'
MANIFEST = '/var/lib/golden-dome/installed.json'
OSSEC = '/var/ossec'
UNIT_DIR = '/etc/systemd/system'
MAP_PORT = 8088
STUB_DNS = '127.0.0.53'

# ------------------------------------------------------------------ small helpers


def say(*a):
    print(*a, flush=True)


def here(path):
    """A real path, or the same path under the scratch root in tests."""
    path = str(path)
    return Path(path) if not FAKE else ROOT / path.lstrip('/\\')


def sh(cmd, check=True, capture=False, input=None, timeout=120):
    try:
        r = subprocess.run(cmd, check=False, capture_output=capture, text=True, input=input, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        if check:
            raise SystemExit('could not run %s: %s' % (cmd[0], e))
        return None
    if check and r.returncode:
        raise SystemExit('failed: %s\n%s' % (' '.join(map(str, cmd)), (r.stderr or '').strip()[-400:] if capture else ''))
    return r


def out(cmd, timeout=10):
    r = sh(cmd, check=False, capture=True, timeout=timeout)
    return r.stdout.strip() if r and r.returncode == 0 else ''


def valid_ip(v):
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return None


def valid_net(v):
    try:
        return str(ipaddress.ip_network(v.strip(), strict=False))
    except ValueError:
        return None


def ip_list(v):
    items = [x for x in re.split(r'[,\s]+', v.strip()) if x]
    good = [valid_ip(x) for x in items]
    return ','.join(good) if all(good) else None


# ------------------------------------------------------------------ detection


def default_route(route_file='/proc/net/route'):
    """(interface, gateway) of the IPv4 default route, from the kernel's own table."""
    try:
        lines = Path(route_file).read_text().splitlines()[1:]
    except OSError:
        return None, None
    for line in lines:
        f = line.split()
        if len(f) > 3 and f[1] == '00000000' and int(f[3], 16) & 2:
            gw = socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
            return f[0], gw
    return None, None


def interface_net(iface):
    """(own address, network) of an interface, from `ip -j addr`."""
    try:
        data = json.loads(out(['ip', '-j', '-4', 'addr', 'show', 'dev', iface]) or '[]')
        a = data[0]['addr_info'][0]
        net = ipaddress.ip_interface('%s/%s' % (a['local'], a['prefixlen']))
        return str(net.ip), str(net.network)
    except (ValueError, IndexError, KeyError, TypeError):
        return None, None


def nameservers(resolv='/etc/resolv.conf'):
    try:
        return [l.split()[1] for l in Path(resolv).read_text().splitlines() if l.startswith('nameserver') and len(l.split()) > 1]
    except OSError:
        return []


def time_zone():
    tz = out(['timedatectl', 'show', '-p', 'Timezone', '--value'])
    if not tz:
        try:
            tz = Path('/etc/timezone').read_text().strip()
        except OSError:
            tz = ''
    return tz or 'UTC'


def guess_router(gw, fetch=None):
    """'openwrt', or (None, what it looks like). Reads the router's own start page once; logs in to nothing."""
    if not gw:
        return None, 'no router found'
    fetch = fetch or (lambda url: urllib.request.urlopen(url, timeout=4).read(60000).decode('utf-8', 'replace'))
    try:
        page = fetch('http://%s/' % gw).lower()
    except Exception:                       # noqa: BLE001 - any failure just means "not known"
        page = ''
    if 'luci' in page or 'openwrt' in page:
        return 'openwrt', 'OpenWrt (LuCI login page)'
    for word, name in (('opnsense', 'OPNsense'), ('pfsense', 'pfSense'), ('mikrotik', 'MikroTik'), ('routeros', 'MikroTik'),
                       ('unifi', 'UniFi')):
        if word in page:
            return None, name + ' (not supported for blocking yet: watch-only)'
    return None, 'unknown router (watch-only)'


def public_ip(fetch=None):
    fetch = fetch or (lambda url: urllib.request.urlopen(url, timeout=5).read(2000).decode())
    try:
        for line in fetch('https://1.1.1.1/cdn-cgi/trace').splitlines():
            if line.startswith('ip='):
                return valid_ip(line[3:]) or ''
    except Exception:                       # noqa: BLE001
        pass
    return ''


def wazuh_agents():
    text = out([OSSEC + '/bin/agent_control', '-l'], timeout=20)
    return [m.group(1) for m in re.finditer(r'Name:\s*([^,]+),', text) if m.group(1) != 'golden-dome-manager']


def detect(lookup_public=True):
    iface, gw = default_route()
    me, net = interface_net(iface) if iface else (None, None)
    kind, looks = guess_router(gw)
    agents = wazuh_agents() if Path(OSSEC).is_dir() else []
    return {
        'GD_LAN': net or '192.168.1.0/24',
        'GD_ROUTER': gw or '',
        'GD_ROUTER_TYPE': kind or 'none',
        'GD_MONITOR_HOST': me or '',
        'GD_MAP_URL': 'http://%s:%d' % (me, MAP_PORT) if me else '',
        'GD_HOME_IP': public_ip() if lookup_public else '',
        'GD_TZ': time_zone(),
        'GD_PC_AGENT': next((a for a in agents if a.upper() not in ('PI', 'PROXMOX')), 'WORKSTATION'),
        'GD_LAYOUT': 'onebox',
        'GD_HOST_LABEL': 'HOST',
        '_router_looks': looks,
        '_router_seen': gw or '',
        '_iface': iface or '',
        '_dns': ','.join(nameservers()),
        '_agents': ','.join(agents),
    }


# ------------------------------------------------------------------ settings file

FIELDS = [   # key, question, checker (None = free text)
    ('GD_LAN', 'Home network', valid_net),
    ('GD_ROUTER', 'Router address', valid_ip),
    ('GD_ROUTER_TYPE', 'Router type (openwrt / none)', lambda v: v.strip().lower() if v.strip().lower() in ('openwrt', 'none') else None),
    ('GD_MONITOR_HOST', 'This machine (Wazuh + map)', valid_ip),
    ('GD_HOME_IP', 'Your public IP (never blocked)', lambda v: ip_list(v) if v.strip() else ''),
    ('GD_ADMIN_PC', 'Your admin PC address (optional)', lambda v: valid_ip(v) if v.strip() else ''),
    ('GD_TZ', 'Time zone', lambda v: v.strip() or None),
    ('GD_PC_AGENT', 'Wazuh agent name of your PC', lambda v: v.strip() or None),
    ('GD_HOME_LATLON', 'Map location lat,lon (optional)', lambda v: v.strip() if not v.strip() or re.fullmatch(r'-?\d+(\.\d+)?,-?\d+(\.\d+)?', v.strip()) else None),
]


def read_env(path):
    vals = {}
    try:
        for line in Path(path).read_text(encoding='utf-8').splitlines():
            m = re.match(r'^(GD_[A-Z0-9_]+)=(.*)$', line)
            if m:
                vals[m.group(1)] = m.group(2).strip().strip('"')
    except OSError:
        pass
    return vals


def render_env(values, template=None):
    """The example file with your values filled in (comments kept, unknown keys appended)."""
    text = (template or (KIT / 'golden-dome.example.env').read_text(encoding='utf-8'))
    seen = set()

    def fill(m):
        key = m.group(1)
        seen.add(key)
        if key not in values:
            return m.group(0)
        v = str(values[key])
        return '%s=%s' % (key, '"%s"' % v if re.search(r'\s', v) else v)
    text = re.sub(r'^(GD_[A-Z0-9_]+)=.*$', fill, text, flags=re.M)
    extra = [k for k in values if k.startswith('GD_') and k not in seen]
    if extra:
        text = text.rstrip('\n') + '\n\n# ---- Added by setup.sh ----\n' + ''.join('%s=%s\n' % (k, values[k]) for k in extra)
    return text


def confirm(values, ask=input, yes=False):
    """Show every value and let the user change any of them. Returns the confirmed values."""
    values = dict(values)
    while True:
        say('\nGolden Dome will use these settings:')
        for i, (key, label, _) in enumerate(FIELDS, 1):
            say('  %d. %-36s %s' % (i, label, values.get(key) or '(none)'))
        if values.get('_router_looks') and values.get('_router_seen') == values.get('GD_ROUTER'):   # only about the router shown
            say('     router looks like: %s' % values['_router_looks'])
        if yes:
            return values
        a = ask('\nPress Enter if this is right, or type a number to change it: ').strip()
        if not a:
            return values
        if not a.isdigit() or not 1 <= int(a) <= len(FIELDS):
            say('Type a number from the list, or just press Enter.')
            continue
        key, label, check = FIELDS[int(a) - 1]
        v = ask('%s [%s]: ' % (label, values.get(key, ''))).strip()
        good = check(v) if check else v
        if good is None:
            say('That does not look right; nothing changed.')
        else:
            values[key] = good


# ------------------------------------------------------------------ the installer: every change goes through here


class Installer:
    """Makes the changes, or only shows them (dry run). Records what it created, per part, for --uninstall."""

    def __init__(self, dry=False):
        self.dry = dry
        self.part = None
        try:
            self.manifest = json.loads(here(MANIFEST).read_text())
        except (OSError, ValueError):
            self.manifest = {}

    # -- bookkeeping
    def start(self, part):
        self.part = part
        self.manifest.setdefault(part, {'files': [], 'dirs': [], 'users': [], 'units': [], 'undo': [], 'at': None})
        say('\n== %s' % part)

    def note(self, kind, item):
        rec = self.manifest[self.part][kind]
        if item not in rec:
            rec.append(item)

    def save(self):
        if self.dry:
            return
        self.manifest[self.part]['at'] = int(time.time())
        p = here(MANIFEST)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.manifest, indent=1))

    # -- actions
    def run(self, cmd, check=True, input=None, show=None):
        say('  $ ' + (show or ' '.join(shlex.quote(str(c)) for c in cmd)))
        if self.dry or FAKE:
            return None
        return sh([str(c) for c in cmd], check=check, capture=True, input=input)

    def user(self, name, groups=()):
        exists = FAKE or self.dry or sh(['id', name], check=False, capture=True).returncode == 0
        if not exists:
            self.run(['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', name])
            self.note('users', name)
        elif self.dry and not FAKE:
            say('  user %s (created if missing)' % name)
        for g in groups:
            self.run(['usermod', '-aG', g, name], check=False)

    def dir(self, path, mode=0o755, owner='root', group='root'):
        p = here(path)
        say('  dir  %s (%o %s:%s)' % (path, mode, owner, group))
        if self.dry:
            return
        if not p.exists():
            self.note('dirs', path)
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, mode)
        self._own(p, owner, group)

    def file(self, path, data, mode=0o644, owner='root', group='root'):
        """Write a file from text/bytes, or copy one from the kit (a Path)."""
        if isinstance(data, Path):
            data = data.read_bytes()
        elif isinstance(data, str):
            data = data.encode()
        p = here(path)
        say('  file %s (%o %s:%s, %d bytes)' % (path, mode, owner, group, len(data)))
        if self.dry:
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + '.gd-new')
        tmp.write_bytes(data)
        os.chmod(tmp, mode)
        self._own(tmp, owner, group)
        os.replace(tmp, p)
        self.note('files', path)

    def tree(self, src, dst, owner='root', group='root'):
        for f in sorted(Path(src).rglob('*')):
            if f.is_file() and '__pycache__' not in f.parts:
                self.file(dst + '/' + f.relative_to(src).as_posix(), f, 0o644, owner, group)

    def unit(self, name, text):
        self.file(UNIT_DIR + '/' + name, text)
        self.note('units', name)
        # folders systemd makes for the service when it first runs: remove them on uninstall too
        for kind, base in (('State', '/var/lib/'), ('Logs', '/var/log/'), ('Cache', '/var/cache/')):
            for m in re.finditer(r'^%sDirectory=(.+)$' % kind, text, re.M):
                for d in m.group(1).split():
                    if not self.dry:
                        self.note('dirs', base + d)

    def undo(self, cmd):
        """A command --uninstall runs for this part (for changes that are not plain files)."""
        self.note('undo', cmd)

    def systemd(self, *args, check=True):
        return self.run(['systemctl', *args], check=check)

    def _own(self, p, owner, group):
        if FAKE or os.name == 'nt':
            return
        shutil.chown(p, owner, group)


# ------------------------------------------------------------------ Wazuh config edits (kept small, backed up, validated)


def add_block(conf_text, marker, block):
    """Insert block before the last </ossec_config> once (marker = text that proves it is already there)."""
    if marker in conf_text:
        return conf_text
    i = conf_text.rfind('</ossec_config>')
    if i < 0:
        raise SystemExit('ossec.conf has no </ossec_config>: not touching it')
    return conf_text[:i] + block.rstrip() + '\n' + conf_text[i:]


def localfile(path):
    return '  <localfile>\n    <log_format>json</log_format>\n    <location>%s</location>\n  </localfile>\n' % path


def edit_ossec(inst, change, why):
    """Back up ossec.conf, apply change(text) -> text, validate with Wazuh, restore on failure."""
    conf = here(OSSEC + '/etc/ossec.conf')
    old = conf.read_text() if conf.exists() else None
    if old is None:
        say('  (no ossec.conf here: skipped %s)' % why)
        return False
    new = change(old)
    if new == old:
        say('  ossec.conf already has %s' % why)
        return False
    say('  edit /var/ossec/etc/ossec.conf: %s' % why)
    if inst.dry:
        return True
    backup = str(conf) + '.gd-backup-%d' % int(time.time())
    shutil.copy2(conf, backup)
    conf.write_text(new)
    inst.undo('restore-ossec|' + backup)
    return True


def wazuh_check_and_restart(inst):
    if inst.dry or FAKE:
        say('  $ /var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager')
        return
    r = sh([OSSEC + '/bin/wazuh-analysisd', '-t'], check=False, capture=True)
    if r.returncode:
        raise SystemExit('Wazuh does not accept the new rules; nothing restarted. Run --uninstall rules to undo.\n' + r.stderr[-600:])
    inst.systemd('restart', 'wazuh-manager')


# ------------------------------------------------------------------ the parts

HARDEN = '''NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
'''
ENVLINE = 'EnvironmentFile=-%s\n' % ENV_FILE
INDEXER_GEO = '/usr/share/wazuh-indexer/modules/ingest-geoip/GeoLite2-City.mmdb'


def part_map(inst, s):
    """The threat map on port 8088, plus its weather, sky and attacker-list feeds."""
    inst.user('gdmap', groups=['wazuh'])
    inst.dir('/opt/gd-attackmap')
    inst.file('/opt/gd-attackmap/gd_attackmap.py', KIT / 'attackmap/gd_attackmap.py')
    inst.tree(KIT / 'attackmap/static', '/opt/gd-attackmap/static')
    inst.dir('/var/lib/gd-attackmap', 0o750, 'gdmap', 'gdmap')
    inst.unit('gd-attackmap.service', '''[Unit]
Description=Golden Dome threat map
After=network-online.target wazuh-manager.service
Wants=network-online.target

[Service]
''' + ENVLINE + '''User=gdmap
Group=gdmap
SupplementaryGroups=wazuh
# a copy of the GeoIP database Wazuh's indexer ships, if it is there (DB-IP City Lite below is preferred)
ExecStartPre=-+/usr/bin/install -o gdmap -g gdmap -m 640 ''' + INDEXER_GEO + ''' /var/lib/gd-attackmap/
ExecStart=/usr/bin/python3 -I /opt/gd-attackmap/gd_attackmap.py
Restart=always
RestartSec=5
''' + HARDEN + '''ReadOnlyPaths=/
ReadWritePaths=/var/lib/gd-attackmap
MemoryMax=600M

[Install]
WantedBy=multi-user.target
''')
    inst.file('/usr/local/sbin/gd-geoip-update', KIT / 'attackmap/gd-geoip-update.sh', 0o755)
    inst.unit('gd-geoip-update.service', '[Unit]\nDescription=Golden Dome: refresh DB-IP City Lite for the threat map\n'
              'After=network-online.target\nWants=network-online.target\n[Service]\n' + ENVLINE +
              'Type=oneshot\nExecStart=/usr/local/sbin/gd-geoip-update\n')
    inst.unit('gd-geoip-update.timer', '[Unit]\nDescription=Monthly DB-IP City Lite refresh\n[Timer]\nOnCalendar=*-*-04 05:30\n'
              'RandomizedDelaySec=2h\nPersistent=true\n[Install]\nWantedBy=timers.target\n')
    # feeds: each runs as its own user that can reach only DNS and the internet
    inst.user('gdsky')
    inst.user('gdlists')
    inst.dir('/opt/gd-sky')
    for f in ('gd_sky.py', 'gd_lightning.py', 'gd_rain.py', 'gd_snow.py', 'gd_lists.py'):
        inst.file('/opt/gd-sky/' + f, KIT / 'attackmap' / f)
    feeds = ('gd-sky', 'gd-lightning', 'gd-rain', 'gd-snow', 'gd-lists')
    dns = [d for d in s.get('_dns', '').split(',') if d and d != STUB_DNS and valid_ip(d)]
    for name in feeds:
        inst.unit(name + '.service', (KIT / 'attackmap' / (name + '.service')).read_text())
        inst.unit(name + '.timer', (KIT / 'attackmap' / (name + '.timer')).read_text())
        if dns:   # the feeds may only reach 127.0.0.53 for name lookups; let them reach this machine's real DNS servers too
            inst.file(UNIT_DIR + '/%s.service.d/dns.conf' % name, '[Service]\nIPAddressAllow=%s\n' % ' '.join(dns))
            inst.note('dirs', UNIT_DIR + '/%s.service.d' % name)
    inst.systemd('daemon-reload')
    inst.systemd('enable', '--now', 'gd-geoip-update.timer', *[n + '.timer' for n in feeds])
    inst.run(['/usr/local/sbin/gd-geoip-update'], check=False)
    inst.systemd('enable', 'gd-attackmap')
    inst.systemd('restart', 'gd-attackmap')
    if out(['ufw', 'status']).startswith('Status: active') or (inst.dry and not FAKE):
        rule = ['ufw', 'allow', 'from', s['GD_LAN'], 'to', 'any', 'port', str(MAP_PORT), 'proto', 'tcp', 'comment', 'Golden Dome threat map']
        inst.run(rule, check=False)
        inst.undo('ufw delete allow from %s to any port %d proto tcp' % (s['GD_LAN'], MAP_PORT))


def rule_text(path, s):
    text = path.read_text(encoding='utf-8')
    home = (s.get('GD_HOME_IP') or '').split(',')[0] or '0.0.0.0'
    admin = s.get('GD_ADMIN_PC') or '0.0.0.0'
    return text.replace('<srcip>GD_HOME_IP</srcip>', '<srcip>%s</srcip>' % home).replace('GD_ADMIN_IP_RE', re.escape(admin))


def part_rules(inst, s):
    """Golden Dome's Wazuh rules and decoders, Sysmon collection for Windows agents, and the logs the other parts write."""
    for f in sorted((KIT / 'wazuh').glob('golden_dome_*.xml')):
        where = 'decoders' if 'decoder' in f.name else 'rules'
        inst.file('%s/etc/%s/%s' % (OSSEC, where, f.name), rule_text(f, s), 0o660, 'wazuh', 'wazuh')

    def logs(text):
        for path in ('/var/log/gd-defend/actions.json', '/var/log/gd-diskguard/events.json', '/var/log/golden-dome/netcheck.json'):
            text = add_block(text, '<location>%s</location>' % path, localfile(path))
        return text
    edit_ossec(inst, logs, 'Golden Dome log files')
    agent_conf = here(OSSEC + '/etc/shared/default/agent.conf')
    if agent_conf.exists() and 'Microsoft-Windows-Sysmon/Operational' not in agent_conf.read_text():
        block = ('\n<agent_config os="Windows">\n  <localfile>\n    <location>Microsoft-Windows-Sysmon/Operational</location>\n'
                 '    <log_format>eventchannel</log_format>\n  </localfile>\n</agent_config>\n')
        say('  edit %s/etc/shared/default/agent.conf: collect Sysmon on Windows agents' % OSSEC)
        if not inst.dry:
            backup = str(agent_conf) + '.gd-backup-%d' % int(time.time())
            shutil.copy2(agent_conf, backup)
            agent_conf.write_text(agent_conf.read_text().rstrip('\n') + '\n' + block)
            inst.undo('restore-file|%s|%s' % (backup, OSSEC + '/etc/shared/default/agent.conf'))
    for d in ('/var/log/gd-defend', '/var/log/gd-diskguard'):
        inst.dir(d, 0o2750, 'root', 'wazuh')
    wazuh_check_and_restart(inst)
    inst.undo('restart-wazuh')


def router_script(name, s):
    text = (KIT / 'router' / name).read_text(encoding='utf-8')
    net = ipaddress.ip_network(s['GD_LAN'], strict=False)
    octets = str(net.network_address).split('.')[:max(1, net.prefixlen // 8)]   # e.g. 192.168.1.0/24 -> ^192\.168\.1\.
    return text.replace('GD_LAN_RE', re.escape('.'.join(octets) + '.'))


def router_hostkey(inst, s, ask, yes):
    """Read the router's SSH host key once and let the user confirm its fingerprint (trust on first use)."""
    keys = out(['ssh-keyscan', '-T', '5', '-t', 'ed25519', '-p', s.get('GD_ROUTER_PORT', '22'), s['GD_ROUTER']], timeout=15)
    line = next((l for l in keys.splitlines() if ' ssh-ed25519 ' in l), '')
    if not line:
        raise SystemExit('Could not read the router\'s SSH key at %s. Is SSH on? (OpenWrt: System > Administration)' % s['GD_ROUTER'])
    fp = sh(['ssh-keygen', '-lf', '-'], capture=True, input=line).stdout.strip()
    say('  router %s SSH fingerprint: %s' % (s['GD_ROUTER'], fp))
    if not yes and ask('  Does this match the router (OpenWrt: System > Administration > SSH keys)? [y/N] ').strip().lower() != 'y':
        raise SystemExit('Stopped: router key not confirmed.')
    return line.split(' ', 1)[1]          # "ssh-ed25519 AAAA..."


def push_to_router(inst, s, files, keys, ask, yes):
    """One SSH login as root to the router (it may ask for the router's password): install scripts and restricted keys."""
    script = ['set -e']
    for path, text in files.items():
        script.append("echo %s | base64 -d > %s && chmod 755 %s" % (base64.b64encode(text.encode()).decode(), path, path))
    for line, comment in keys:
        script.append("grep -v ' %s$' /etc/dropbear/authorized_keys > /tmp/gd-ak 2>/dev/null || true" % comment)
        script.append("echo %s | base64 -d >> /tmp/gd-ak" % base64.b64encode((line + '\n').encode()).decode())
        script.append('cat /tmp/gd-ak > /etc/dropbear/authorized_keys && rm -f /tmp/gd-ak && chmod 600 /etc/dropbear/authorized_keys')
    script.append('echo gd-ok')
    show = 'ssh root@%s  (installs %s and %d restricted key(s); may ask for the router password)' % (
        s['GD_ROUTER'], ', '.join(files), len(keys))
    if inst.dry or FAKE:
        say('  $ ' + show)
        return
    say('  $ ' + show)
    r = subprocess.run(['ssh', '-p', s.get('GD_ROUTER_PORT', '22'), '-o', 'StrictHostKeyChecking=accept-new', 'root@' + s['GD_ROUTER'], 'sh -s'],
                       input='\n'.join(script) + '\n', text=True, capture_output=True, timeout=120)
    if 'gd-ok' not in r.stdout:
        raise SystemExit('Router setup failed: ' + (r.stderr or r.stdout).strip()[-400:])


def make_key(inst, folder, user, comment, dir_mode=0o700):
    """An SSH key for one service, readable only by that service (or by systemd, which hands it over). Returns the public key."""
    inst.dir(folder, dir_mode, user, user)
    key = here(folder + '/key')
    if inst.dry or FAKE:
        say('  $ ssh-keygen -t ed25519 -f %s/key   (if missing)' % folder)
        if FAKE and not key.exists():
            key.parent.mkdir(parents=True, exist_ok=True)
            key.write_text('fake')
            Path(str(key) + '.pub').write_text('ssh-ed25519 AAAAFAKE ' + comment)
            inst.note('files', folder + '/key')
            inst.note('files', folder + '/key.pub')
        return Path(str(key) + '.pub').read_text().strip() if key.exists() else 'ssh-ed25519 AAAA(new) ' + comment
    if not key.exists():
        sh(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', comment, '-f', str(key)])
        inst.note('files', folder + '/key')
        inst.note('files', folder + '/key.pub')
    shutil.chown(key, user, user)
    os.chmod(key, 0o600)
    return Path(str(key) + '.pub').read_text().strip()


RESTRICT = 'no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty'


def part_defend(inst, s, ask=input, yes=False):
    """Active defence: block attackers at the router for 1 hour (OpenWrt), or watch-only (no router control)."""
    inst.user('gddef', groups=['wazuh'])
    inst.dir('/opt/gd-defend')
    for f in ('gd_defend.py', 'gd_router.py'):
        inst.file('/opt/gd-defend/' + f, KIT / 'defend' / f)
    inst.dir('/var/log/gd-defend', 0o2750, 'gddef', 'wazuh')
    if s['GD_ROUTER_TYPE'] == 'openwrt':
        hostkey = router_hostkey(inst, s, ask, yes) if not (inst.dry or FAKE) else 'ssh-ed25519 AAAA(router key)'
        pub = make_key(inst, '/etc/gd-defend', 'gddef', 'gd-defend')
        inst.file('/etc/gd-defend/known_hosts', '%s %s\n' % (s['GD_ROUTER'], hostkey), 0o640, 'root', 'gddef')
        push_to_router(inst, s, {'/usr/sbin/gd-block': router_script('gd-block', s)},
                       [('command="/usr/sbin/gd-block",%s %s' % (RESTRICT, pub), 'gd-defend')], ask, yes)
        inst.undo('router:nft delete table inet gd_block 2>/dev/null; rm -f /usr/sbin/gd-block; '
                  "grep -v ' gd-defend$' /etc/dropbear/authorized_keys > /tmp/gd-ak; cat /tmp/gd-ak > /etc/dropbear/authorized_keys; rm -f /tmp/gd-ak")
    else:
        inst.dir('/etc/gd-defend', 0o700, 'gddef', 'gddef')
        say('  no router control: gd-defend records what it would block and blocks nothing')
    inst.unit('gd-defend.service', '''[Unit]
Description=Golden Dome active defence
After=network-online.target wazuh-manager.service
Wants=network-online.target

[Service]
''' + ENVLINE + '''User=gddef
Group=gddef
SupplementaryGroups=wazuh
UMask=0027
RuntimeDirectory=gd-defend
RuntimeDirectoryMode=0755
ExecStart=/usr/bin/python3 -I /opt/gd-defend/gd_defend.py
Restart=always
RestartSec=5
''' + HARDEN + '''ReadWritePaths=/var/log/gd-defend
MemoryMax=200M

[Install]
WantedBy=multi-user.target
''')
    inst.systemd('daemon-reload')
    inst.systemd('enable', 'gd-defend')
    inst.systemd('restart', 'gd-defend')              # re-running setup must pick up new files


def part_devices(inst, s, ask=input, yes=False):
    """Device watch: which home device is behind each connection, and each device's last 24 hours (OpenWrt only)."""
    if s['GD_ROUTER_TYPE'] != 'openwrt':
        say('  skipped: device watch reads the router, and needs GD_ROUTER_TYPE=openwrt')
        return
    inst.user('gddevices')
    inst.dir('/opt/gd-devices')
    inst.file('/opt/gd-devices/gd_devices.py', KIT / 'devices/gd_devices.py')
    inst.file('/usr/local/sbin/gd-who', KIT / 'devices/gd-who', 0o755)       # gd_devsum.py loads it from here
    hostkey = router_hostkey(inst, s, ask, yes) if not (inst.dry or FAKE) else 'ssh-ed25519 AAAA(router key)'
    pub = make_key(inst, '/etc/gd-devices', 'gddevices', 'gd-devices')   # owned by the service itself: works in containers too
    inst.file('/etc/gd-devices/known_hosts', '%s %s\n' % (s['GD_ROUTER'], hostkey), 0o640, 'root', 'gddevices')
    push_to_router(inst, s, {'/usr/sbin/gd-conns': router_script('gd-conns', s)},
                   [('command="/usr/sbin/gd-conns",%s %s' % (RESTRICT, pub), 'gd-devices')], ask, yes)
    inst.undo("router:rm -f /usr/sbin/gd-conns; grep -v ' gd-devices$' /etc/dropbear/authorized_keys > /tmp/gd-ak; "
              'cat /tmp/gd-ak > /etc/dropbear/authorized_keys; rm -f /tmp/gd-ak')
    unit = (KIT / 'devices/gd-devices.service').read_text().replace('IPAddressAllow=192.168.1.2', 'IPAddressAllow=' + s['GD_ROUTER'])
    unit = unit.replace('LoadCredential=key:/etc/gd-devices/key\n', '')   # systemd credentials fail for service users in containers
    inst.unit('gd-devices.service', unit)
    inst.dir('/opt/gd-devsum')
    inst.file('/opt/gd-devsum/gd_devsum.py', KIT / 'devices/gd_devsum.py')
    inst.unit('gd-devsum.service', (KIT / 'devices/gd-devsum.service').read_text())
    inst.unit('gd-devsum.timer', (KIT / 'devices/gd-devsum.timer').read_text())
    # one box: no hand-over to another VM; let the map's user read the summary
    inst.file(UNIT_DIR + '/gd-devsum.service.d/onebox.conf', '[Unit]\nOnSuccess=\n[Service]\nRuntimeDirectoryMode=0750\n'
              "ExecStartPost=-/bin/sh -c 'chgrp gdmap /run/gd-devsum /run/gd-devsum/summary.json && chmod 640 /run/gd-devsum/summary.json'\n")
    inst.note('dirs', UNIT_DIR + '/gd-devsum.service.d')
    inst.systemd('daemon-reload')
    inst.systemd('enable', '--now', 'gd-devsum.timer')
    inst.systemd('enable', 'gd-devices')
    inst.systemd('restart', 'gd-devices')


NETCHECK_UNIT = '''[Unit]
Description=Golden Dome: does the network still match the saved settings?
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
''' + ENVLINE + '''ExecStart=/usr/bin/python3 -I /usr/local/sbin/gd-netcheck
StateDirectory=gd-netcheck
LogsDirectory=golden-dome
''' + HARDEN + '''MemoryMax=100M
'''


def part_health(inst, s):
    """Health lights (internet, router, sensors, backups, disk) and an alert if your network changes."""
    inst.file('/usr/local/sbin/gd-health-lights', KIT / 'health/gd-health-lights.py', 0o755)
    inst.unit('gd-health-lights.service', (KIT / 'health/gd-health-lights.service').read_text())
    inst.unit('gd-health-lights.timer', (KIT / 'health/gd-health-lights.timer').read_text())
    inst.file('/usr/local/sbin/gd-netcheck', KIT / 'setup/gd_netcheck.py', 0o755)
    inst.unit('gd-netcheck.service', NETCHECK_UNIT)
    inst.unit('gd-netcheck.timer', '[Unit]\nDescription=Golden Dome network check every 15 minutes\n[Timer]\nOnBootSec=5min\n'
              'OnUnitActiveSec=15min\nRandomizedDelaySec=60\n[Install]\nWantedBy=timers.target\n')
    inst.systemd('daemon-reload')
    inst.systemd('enable', '--now', 'gd-health-lights.timer', 'gd-netcheck.timer')
    inst.undo('rm -rf /run/gd-health /run/gd-health-lights.json')


def part_storage(inst, s):
    """Disk guard: stops Wazuh's event archive from filling the disk."""
    inst.dir('/opt/gd-diskguard')
    inst.file('/opt/gd-diskguard/gd_diskguard.py', KIT / 'storage/gd_diskguard.py')
    inst.unit('gd-diskguard.service', (KIT / 'storage/gd-diskguard.service').read_text())
    inst.unit('gd-diskguard.timer', (KIT / 'storage/gd-diskguard.timer').read_text())
    inst.systemd('daemon-reload')
    inst.systemd('enable', '--now', 'gd-diskguard.timer')


def part_phone(inst, s, ask=input, yes=False, secret=getpass.getpass):
    """Phone alerts through Pushover for serious alerts (level 12 and up)."""
    creds = here(OSSEC + '/etc/golden-dome-pushover.json')
    if creds.exists():
        say('  Pushover keys already stored; keeping them')
    elif yes or inst.dry:
        say('  Pushover keys needed: run setup again without --yes (or --dry-run) to type them')
        return
    else:
        say('  Your Pushover user key and an application API token (pushover.net). Typed hidden, stored root:wazuh 640.')
        user, token = secret('  Pushover user key: ').strip(), secret('  Pushover API token: ').strip()
        if not (re.fullmatch(r'[A-Za-z0-9]{30}', user) and re.fullmatch(r'[A-Za-z0-9]{30}', token)):
            raise SystemExit('Those do not look like Pushover keys (30 letters and digits each).')
        inst.file(OSSEC + '/etc/golden-dome-pushover.json', json.dumps({'user': user, 'token': token}), 0o640, 'root', 'wazuh')
    inst.file(OSSEC + '/integrations/custom-golden-dome-pushover', KIT / 'wazuh/custom-golden-dome-pushover', 0o750, 'root', 'wazuh')
    inst.dir(OSSEC + '/queue/golden-dome-pushover', 0o770, 'wazuh', 'wazuh')
    block = ('  <integration>\n    <name>custom-golden-dome-pushover</name>\n    <level>12</level>\n'
             '    <alert_format>json</alert_format>\n  </integration>\n')
    edit_ossec(inst, lambda t: add_block(t, '<name>custom-golden-dome-pushover</name>', block), 'Pushover integration')
    wazuh_check_and_restart(inst)
    inst.undo('restart-wazuh')
    inst.run([OSSEC + '/integrations/custom-golden-dome-pushover', '--test'], check=False)


PARTS = {   # name: (function, on by default?, needs Wazuh?, takes ask/yes?)
    'map': (part_map, True, True, False),
    'rules': (part_rules, True, True, False),
    'health': (part_health, True, False, False),
    'storage': (part_storage, True, True, False),
    'defend': (part_defend, False, True, True),
    'devices': (part_devices, False, False, True),
    'phone': (part_phone, False, True, True),
}
ORDER = ['rules', 'map', 'health', 'storage', 'defend', 'devices', 'phone']


def choose_parts(s, ask=input, yes=False, given=None):
    if given:
        parts = [p.strip() for p in given.split(',') if p.strip()]
        bad = [p for p in parts if p not in PARTS]
        if bad:
            raise SystemExit('unknown part(s): %s (choose from %s)' % (', '.join(bad), ', '.join(ORDER)))
        return [p for p in ORDER if p in parts]
    on = {p for p, (_, default, _, _) in PARTS.items() if default}
    if s.get('GD_ROUTER_TYPE') == 'openwrt':
        on |= {'defend', 'devices'}
    if yes:
        return [p for p in ORDER if p in on]
    say('\nParts to install (y = yes, n = no, Enter = the suggestion in capitals):')
    picked = []
    for p in ORDER:
        fn = PARTS[p][0]
        hint = 'Y/n' if p in on else 'y/N'
        a = ask('  %-8s %s [%s] ' % (p, fn.__doc__.split('\n')[0], hint)).strip().lower()
        if a == 'y' or (not a and p in on):
            picked.append(p)
    return picked


# ------------------------------------------------------------------ uninstall


def uninstall(inst, parts, s):
    names = [p for p in reversed(ORDER) if p in inst.manifest and (not parts or p in parts)]
    if not parts and '_settings' in inst.manifest:
        names.append('_settings')                         # everything: the settings file goes last
    if not names:
        say('Nothing installed by setup.sh' + (' for: ' + ', '.join(parts) if parts else '') + '.')
        return
    for p in names:
        rec = inst.manifest[p]
        say('\n== removing %s' % p)
        if rec['units']:
            inst.systemd('disable', '--now', *rec['units'], check=False)
        restart = False
        for cmd in reversed(rec['undo']):                    # newest first, so the oldest backup is restored last
            if cmd == 'restart-wazuh':
                restart = True
            elif cmd.startswith('restore-ossec|'):
                backup = cmd.split('|', 1)[1]
                say('  restore ossec.conf from %s' % backup)
                if not inst.dry and Path(backup).exists():
                    shutil.copy2(backup, here(OSSEC + '/etc/ossec.conf'))
                    Path(backup).unlink()
            elif cmd.startswith('restore-file|'):
                _, backup, target = cmd.split('|', 2)
                say('  restore %s' % target)
                if not inst.dry and Path(backup).exists():
                    shutil.copy2(backup, here(target))
                    Path(backup).unlink()
            elif cmd.startswith('router:'):
                say('  on the router (may ask for its password):')
                inst.run(['ssh', 'root@' + s.get('GD_ROUTER', ''), cmd.split(':', 1)[1]], check=False,
                         show='ssh root@%s <remove Golden Dome scripts and keys>' % s.get('GD_ROUTER', ''))
            else:
                inst.run(shlex.split(cmd), check=False)
        for f in reversed(rec['files']):
            say('  remove %s' % f)
            if not inst.dry:
                here(f).unlink(missing_ok=True)
        for d in sorted(rec['dirs'], key=len, reverse=True):
            say('  remove dir %s' % d)
            if not inst.dry:
                shutil.rmtree(here(d), ignore_errors=True)
        for u in rec['users']:
            inst.run(['userdel', u], check=False)
        if restart:
            wazuh_check_and_restart(inst)
        if not inst.dry:
            del inst.manifest[p]
            here(MANIFEST).write_text(json.dumps(inst.manifest, indent=1))
    inst.systemd('daemon-reload', check=False)
    if not inst.dry and not inst.manifest:
        shutil.rmtree(here(MANIFEST).parent, ignore_errors=True)     # nothing of ours is left: forget the record too


# ------------------------------------------------------------------ main


def preflight(need_wazuh):
    problems = []
    if not FAKE and hasattr(os, 'geteuid') and os.geteuid() != 0:
        problems.append('run it as root: sudo ./setup.sh')
    if not FAKE and not Path('/run/systemd/system').is_dir():
        problems.append('this machine does not run systemd')
    if sys.version_info < (3, 9):
        problems.append('Python 3.9 or newer is needed')
    if need_wazuh and not here(OSSEC + '/etc/ossec.conf').exists():
        problems.append('no Wazuh manager here. Install it first (all-in-one, about 15 minutes):\n'
                        '      curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh && sudo bash ./wazuh-install.sh -a\n'
                        '    then run ./setup.sh again. (Only the "health" and "devices" parts work without Wazuh.)')
    return problems


def main(argv=None, ask=input):
    ap = argparse.ArgumentParser(description='Golden Dome setup')
    ap.add_argument('--dry-run', action='store_true', help='show what would happen, change nothing')
    ap.add_argument('--yes', action='store_true', help='accept detected settings and suggested parts without asking')
    ap.add_argument('--parts', help='comma list: ' + ','.join(ORDER))
    ap.add_argument('--uninstall', nargs='*', metavar='PART', help='remove what setup installed (all, or the parts named)')
    ap.add_argument('--detect', action='store_true', help='print what it detects and stop')
    ap.add_argument('--no-public-ip', action='store_true', help='do not look up your public IP online')
    a = ap.parse_args(argv)

    if a.detect:
        print(json.dumps(detect(not a.no_public_ip), indent=1))
        return 0
    inst = Installer(dry=a.dry_run)
    saved = read_env(here(ENV_FILE))
    if a.uninstall is not None:
        for p in preflight(False):
            if not a.dry_run:
                raise SystemExit(p)
        uninstall(inst, a.uninstall, saved)
        return 0

    s = detect(not a.no_public_ip) if not saved else dict(detect(False), **{k: v for k, v in saved.items() if v != ''})
    if saved:
        say('Using your saved settings in %s (re-run detection by removing that file).' % ENV_FILE)
    s = confirm(s, ask, a.yes)
    parts = choose_parts(s, ask, a.yes, a.parts)
    problems = preflight(any(PARTS[p][2] for p in parts))
    if problems:
        say('\nCannot continue yet:')
        for p in problems:
            say('  - ' + p)
        if not a.dry_run:
            return 1
    say('\n== settings')
    inst.part = '_settings'
    inst.manifest.setdefault('_settings', {'files': [], 'dirs': [], 'users': [], 'units': [], 'undo': [], 'at': None})
    inst.dir('/etc/golden-dome', 0o755)
    inst.file(ENV_FILE, render_env({k: v for k, v in s.items() if k.startswith('GD_')}), 0o640)
    inst.save()
    for p in parts:
        fn, _, _, interactive = PARTS[p]
        inst.start(p)
        fn(inst, s, ask=ask, yes=a.yes) if interactive else fn(inst, s)
        inst.save()
    if a.dry_run:
        say('\nDry run: nothing was changed.')
    else:
        say('\nDone. Threat map: %s   Undo any time: sudo ./setup.sh --uninstall' % (s.get('GD_MAP_URL') or 'http://<this machine>:%d' % MAP_PORT))
    return 0


if __name__ == '__main__':
    sys.exit(main())
