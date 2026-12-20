#!/usr/bin/python3 -I
"""Health checks for the threat map's lights, once a minute (gd-health-lights.timer). It opens no port, uses no
password and changes nothing.   --print: show the result and send nothing.
GD_LAYOUT=onebox (the default): Wazuh, the map and this script share one machine; the report is written straight to
  /run/gd-health/host.json. Checks for things you have not set up (Pi, Uptime Kuma, Suricata, Proxmox backups) are
  reported as "off", so their lights say NOT SET UP instead of turning red.
GD_LAYOUT=proxmox: runs on the Proxmox host and hands the report to the monitoring VM (GD_MONITOR_VMID) through its
  guest agent."""
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

LAYOUT = os.environ.get('GD_LAYOUT', 'onebox').strip().lower() or 'onebox'
VM, TARGET = str(int(os.environ.get('GD_MONITOR_VMID', '100'))), '/run/gd-health/host.json'
IFACE = os.environ.get('GD_IDS_IFACE', 'vmbr0')          # interface Suricata listens on, for the SENSORS light
SEEN = Path('/run/gd-health-lights.json')         # Suricata's packet count last time, and when it last went up


def port(ip, p, timeout=4):
    try:
        socket.create_connection((ip, p), timeout=timeout).close()
        return True
    except OSError:
        return False


def ping(ip):
    try:
        return subprocess.run(['ping', '-c', '2', '-i', '0.3', '-W', '2', ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except OSError:                  # no ping installed (minimal systems): does it answer on a usual port instead?
        return any(port(ip, p, timeout=2) for p in (80, 443, 22, 53))


def internet():                      # two independent companies: one of them having a bad day is not an outage
    return port('1.1.1.1', 443) or port('9.9.9.9', 443)


def kuma():
    try:
        with urllib.request.urlopen(os.environ.get('GD_KUMA_URL', ''), timeout=6) as r:
            return r.status == 200
    except (OSError, ValueError):
        return False


def suricata():
    return subprocess.run(['systemctl', 'is-active', '--quiet', 'suricata']).returncode == 0


def sensor_quiet():
    """Seconds since Suricata's packet count last changed. (Its log is no guide: it is only written to when something looks wrong.)"""
    try:
        r = subprocess.run(['suricatasc', '-c', 'iface-stat ' + IFACE], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8)
        pkts = int(json.loads(r.stdout)['message']['pkts'])
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        pkts = None
    try:
        old = json.loads(SEEN.read_text())
        old = {'pkts': old['pkts'], 'at': float(old['at'])}
    except (OSError, ValueError, KeyError, TypeError):
        old = None
    now = time.time()
    if old is None or (pkts is not None and pkts != old['pkts']):
        old = {'pkts': pkts, 'at': now}
        if '--print' not in sys.argv:
            SEEN.write_text(json.dumps(old))
    return round(now - old['at'])


def age(paths):
    times = []
    for p in paths:
        try:
            times.append(p.stat().st_mtime)
        except OSError:
            pass
    return round(time.time() - max(times)) if times else None


def installed(unit):
    r = subprocess.run(['systemctl', 'list-unit-files', unit + '.service'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return unit + '.service' in r.stdout


def collect():
    pi_host, kuma_url = os.environ.get('GD_PI_HOST', '').strip(), os.environ.get('GD_KUMA_URL', '').strip()
    dumps = Path(os.environ.get('GD_BACKUP_DIR', '/var/lib/vz/dump'))
    checks = {'internet': (internet,), 'router': (ping, os.environ.get('GD_ROUTER', '192.168.1.2'))}
    off = []
    if pi_host:
        checks['pi'] = (ping, pi_host)
    if kuma_url:
        checks['kuma'] = (kuma,)
    if not pi_host and not kuma_url:
        off.append('pi')
    has_ids = installed('suricata')
    if has_ids:
        checks['ids'] = (suricata,)
    else:
        off.append('ids')
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        jobs = {k: ex.submit(fn, *a) for k, (fn, *a) in checks.items()}
        d = {k: f.result() for k, f in jobs.items()}
    if has_ids:
        d['ids_age'] = sensor_quiet()
    if dumps.is_dir():
        d['backup_age'] = age(dumps.glob('vzdump-qemu-%s-*.vma.zst' % VM))
    else:
        off.append('backup')
    disk = shutil.disk_usage(dumps.parent if dumps.parent.is_dir() else '/')
    d['disk'] = round(disk.used / disk.total * 100)
    d['off'] = off
    d['at'] = round(time.time())
    return d


def write_local(data):
    folder = os.path.dirname(TARGET)
    os.makedirs(folder, mode=0o755, exist_ok=True)
    with open(TARGET + '.new', 'w') as f:
        f.write(data)
    os.chmod(TARGET + '.new', 0o644)
    os.replace(TARGET + '.new', TARGET)


if __name__ == '__main__':
    data = json.dumps(collect())
    if '--print' in sys.argv:
        print(data)
        sys.exit(0)
    if LAYOUT != 'proxmox':
        write_local(data)
        sys.exit(0)
    folder = os.path.dirname(TARGET)
    r = subprocess.run(['qm', 'guest', 'exec', VM, '--pass-stdin', '1', '--timeout', '20', '--', 'sh', '-c',
                        f'mkdir -p {folder} && cat > {TARGET}.new && chmod 644 {TARGET}.new && mv {TARGET}.new {TARGET}'],
                       input=data.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
    ok = r.returncode == 0 and json.loads(r.stdout or b'{}').get('exitcode') == 0
    if not ok:
        sys.exit('could not hand the report to the monitoring VM')
