#!/usr/bin/python3
"""Disk guard for monitor-vm (runs every 5 minutes, gd-diskguard.timer).

A flood of attacks lands first in Wazuh's full event archive, which stays uncompressed until midnight. This keeps the disk
from filling:
  below LOW_GB free   : delete the oldest archive days (keeping the newest KEEP_DAYS) and report 'low'
  below CRIT_GB free  : pause the full event archive (logall_json no) and restart the manager; alerts and pushes keep working
  above RESUME_GB free: switch the archive back on
Each change is one JSON line in /var/log/gd-diskguard/events.json, which Wazuh reads (rules 100385-100387, phone at 12).
State: /var/lib/gd-diskguard/state.json (readable by the threat map for its light).
Off switch: systemctl disable --now gd-diskguard.timer (and run with --resume to switch the archive back on)."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

LOW_GB, CRIT_GB, RESUME_GB, KEEP_DAYS = 20, 10, 30, 3
WATCH = '/var/ossec'
ARCHIVES = Path('/var/ossec/logs/archives')
CONF = Path('/var/ossec/etc/ossec.conf')
STATE = Path('/var/lib/gd-diskguard/state.json')
EVENTS = Path('/var/log/gd-diskguard/events.json')
DAY = re.compile(r'ossec-archive-(\d\d)\.')
MONTHS = {m: i for i, m in enumerate('Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(), 1)}


def free_gb(path=WATCH):
    return shutil.disk_usage(path).free / 1e9


def archive_days(root=ARCHIVES):
    """{(year, month, day): [files]} for the dated archive files (never the live archives.json)."""
    days = {}
    for f in root.glob('[0-9][0-9][0-9][0-9]/*/ossec-archive-*'):
        m = DAY.match(f.name)
        if m and f.parent.name in MONTHS:
            days.setdefault((int(f.parent.parent.name), MONTHS[f.parent.name], int(m[1])), []).append(f)
    return days


def trim(need_gb, root=ARCHIVES, keep=KEEP_DAYS, free=free_gb):
    """Delete whole archive days, oldest first, until need_gb is free; the newest `keep` days stay."""
    days = archive_days(root)
    gone = []
    for d in sorted(days)[:max(0, len(days) - keep)]:
        if free() >= need_gb:
            break
        for f in days[d]:
            f.unlink(missing_ok=True)
        gone.append('%04d-%02d-%02d' % d)
    return gone


def set_archive(on, conf=CONF):
    """Switch logall_json; returns True if the file changed."""
    text = conf.read_text()
    new = re.sub(r'<logall_json>(yes|no)</logall_json>', '<logall_json>%s</logall_json>' % ('yes' if on else 'no'), text, count=1)
    if new == text:
        return False
    tmp = conf.with_name(conf.name + '.gd-diskguard')
    tmp.write_text(new)
    st = conf.stat()
    if hasattr(os, 'chown'):                # always on the monitor; missing only where the tests run on Windows
        os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, conf)
    return True


def restart_manager():
    subprocess.run(['systemctl', 'restart', 'wazuh-manager'], check=False, timeout=300)


def event(kind, free, **more):
    EVENTS.parent.mkdir(parents=True, exist_ok=True)
    with EVENTS.open('a') as f:
        f.write(json.dumps(dict(gd_disk=kind, free_gb=int(free), **more)) + '\n')    # whole GB: Wazuh prints decimals as 15.200000


def run(state, free=free_gb, trim_=trim, archive=set_archive, restart=restart_manager, emit=event):
    """One check. Returns the new state; side effects go through the arguments, so it can be tested."""
    state = dict({'low': False, 'paused': False}, **state)
    now = free()
    if now < LOW_GB:
        gone = trim_(LOW_GB)
        after = free()
        if not state['low']:
            emit('low', after, deleted=gone)
            state['low'] = True
        now = after
    elif state['low'] and now > LOW_GB + 5:
        state['low'] = False
    if now < CRIT_GB and not state['paused']:
        if archive(False):
            restart()
        state['paused'] = True
        emit('paused', now)
    elif state['paused'] and now > RESUME_GB:
        if archive(True):
            restart()
        state['paused'] = False
        emit('resumed', now)
    state.update(free_gb=round(now, 1), at=round(time.time()))
    return state


def main():
    try:
        state = json.loads(STATE.read_text())
    except (OSError, ValueError):
        state = {}
    if '--resume' in sys.argv:
        if set_archive(True):
            restart_manager()
        state['paused'] = False
    else:
        state = run(state)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix('.new')
    tmp.write_text(json.dumps(state))
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE)


if __name__ == '__main__':
    main()
