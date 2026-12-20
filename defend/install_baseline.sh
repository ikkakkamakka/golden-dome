#!/bin/bash
# Golden Dome first-seen watcher: install on monitor-vm, LOG ONLY (run as root, from a folder holding gd_baseline.py).
#   install_baseline.sh            install and start the watcher, reading alerts.json
#   install_baseline.sh full       also let Wazuh keep every event for 14 days (archives.json) and read that instead.
#                                  Restarts the Wazuh manager once. Event files contain command lines: only root, wazuh and
#                                  this watcher may enter the folder (the map and gd-defend are in group wazuh, so it gets another group).
# Uninstall:
#   systemctl disable --now gd-baseline
#   rm -r /opt/gd-baseline /var/lib/gd-baseline /var/log/gd-baseline /etc/systemd/system/gd-baseline.service /etc/logrotate.d/gd-baseline
#   systemctl daemon-reload; userdel gdbase
#   Only after "full": set <logall_json> back to no in /var/ossec/etc/ossec.conf, systemctl restart wazuh-manager,
#   rm /etc/cron.daily/gd-archives; rm -r /var/ossec/logs/archives/2*/; chgrp wazuh /var/ossec/logs/archives
set -euo pipefail
[ -r /etc/golden-dome/golden-dome.env ] && . /etc/golden-dome/golden-dome.env   # your settings (golden-dome.example.env)
MODE=${1:-alerts}
SRC=/var/ossec/logs/alerts/alerts.json
CONF=/var/ossec/etc/ossec.conf

id gdbase >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gdbase
LOCK=
if [ "$MODE" = full ]; then
  SRC=/var/ossec/logs/archives/archives.json
  ARCH=/var/ossec/logs/archives
  chgrp gdbase $ARCH; chmod 750 $ARCH
  LOCK="ExecStartPre=-+/usr/bin/chgrp gdbase $ARCH"      # again at each start, in case a Wazuh upgrade resets it
  # A day's file is last written at the following midnight, so 13 days after that its oldest event is 14 days old.
  printf '%s\n' '#!/bin/sh' "find $ARCH -mindepth 2 -type f -mtime +12 -delete" > /etc/cron.daily/gd-archives
  chmod 755 /etc/cron.daily/gd-archives
  if grep -q '<logall_json>no</logall_json>' "$CONF"; then
    bak=/root/ossec.conf.bak-baseline-$(date +%Y%m%d%H%M%S)
    cp -a "$CONF" "$bak"; echo "backup: $bak"
    sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' "$CONF"
    if ! /var/ossec/bin/wazuh-analysisd -t || ! systemctl restart wazuh-manager; then
      cat "$bak" > "$CONF"; systemctl restart wazuh-manager
      echo 'Wazuh did not accept the change; old settings restored'; exit 1
    fi
  fi
fi

install -d -o root -g root -m 755 /opt/gd-baseline
install -o root -g root -m 644 gd_baseline.py /opt/gd-baseline/gd_baseline.py
install -d -o gdbase -g gdbase -m 700 /var/lib/gd-baseline
install -d -o gdbase -g gdbase -m 750 /var/log/gd-baseline
printf '%s\n' '/var/log/gd-baseline/firstseen.json {' '  su gdbase gdbase' '  weekly' '  rotate 26' '  compress' '  missingok' '  notifempty' '}' > /etc/logrotate.d/gd-baseline

cat > /etc/systemd/system/gd-baseline.service <<UNIT
[Unit]
Description=Golden Dome first-seen watcher: learns normal behaviour, log only
After=wazuh-manager.service

[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
User=gdbase
Group=gdbase
SupplementaryGroups=wazuh
UMask=0027
Environment=GD_SOURCE=$SRC GD_MMDB=/opt/gd-baseline/geo.mmdb
ExecStartPre=-+/usr/bin/install -o root -g gdbase -m 640 /var/lib/gd-attackmap/dbip-city-lite.mmdb /opt/gd-baseline/geo.mmdb
$LOCK
ExecStart=/usr/bin/python3 -I /opt/gd-baseline/gd_baseline.py
Restart=always
RestartSec=10
Nice=10
NoNewPrivileges=yes
PrivateNetwork=yes
RestrictAddressFamilies=none
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectProc=invisible
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
CapabilityBoundingSet=
InaccessiblePaths=/var/ossec/etc /var/ossec/queue /var/ossec/api
ReadWritePaths=/var/lib/gd-baseline /var/log/gd-baseline
MemoryMax=400M

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable gd-baseline
systemctl restart gd-baseline
sleep 3
systemctl is-active gd-baseline
journalctl -u gd-baseline -n 3 --no-pager -o cat
