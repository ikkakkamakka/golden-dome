#!/bin/bash
# Runs ON monitor-vm. Expects /root/gd-attackmap.tgz (gd_attackmap.py + static/).
# Installs the Golden Dome threat map as a hardened systemd service on port 8088 (LAN only).
# Rollback: systemctl disable --now gd-attackmap; rm -rf /opt/gd-attackmap /var/lib/gd-attackmap
#           /etc/systemd/system/gd-attackmap.service; userdel gdmap; ufw delete allow 8088/tcp
set -euo pipefail
[ -r /etc/golden-dome/golden-dome.env ] && . /etc/golden-dome/golden-dome.env   # your settings (golden-dome.example.env)
HOME_IP="${1:-${GD_HOME_IP:-}}"
id gdmap >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gdmap
usermod -aG wazuh gdmap                      # read-only access to alerts.json (group wazuh)
rm -rf /opt/gd-attackmap.new; mkdir -p /opt/gd-attackmap.new
tar -xzf /root/gd-attackmap.tgz -C /opt/gd-attackmap.new
rm -rf /opt/gd-attackmap; mv /opt/gd-attackmap.new /opt/gd-attackmap
chown -R root:root /opt/gd-attackmap; chmod -R a+rX,go-w /opt/gd-attackmap
install -d -o gdmap -g gdmap -m 750 /var/lib/gd-attackmap
install -o gdmap -g gdmap -m 640 /usr/share/wazuh-indexer/modules/ingest-geoip/GeoLite2-City.mmdb /var/lib/gd-attackmap/

cat > /etc/systemd/system/gd-attackmap.service <<EOF
[Unit]
Description=Golden Dome threat map
After=network-online.target wazuh-manager.service
Wants=network-online.target

[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
User=gdmap
Group=gdmap
SupplementaryGroups=wazuh
Environment=GD_HOME_IP=${HOME_IP}
# refresh the GeoIP copy from the indexer's database at each start
ExecStartPre=+/usr/bin/install -o gdmap -g gdmap -m 640 /usr/share/wazuh-indexer/modules/ingest-geoip/GeoLite2-City.mmdb /var/lib/gd-attackmap/
ExecStart=/usr/bin/python3 -I /opt/gd-attackmap/gd_attackmap.py
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
ReadOnlyPaths=/
ReadWritePaths=/var/lib/gd-attackmap
MemoryMax=600M

[Install]
WantedBy=multi-user.target
EOF
install -m 755 /opt/gd-attackmap/gd-geoip-update.sh /usr/local/sbin/gd-geoip-update
cat > /etc/systemd/system/gd-geoip-update.service <<'EOF'
[Unit]
Description=Golden Dome: refresh DB-IP City Lite for the threat map
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
Type=oneshot
ExecStart=/usr/local/sbin/gd-geoip-update
EOF
cat > /etc/systemd/system/gd-geoip-update.timer <<'EOF'
[Unit]
Description=Monthly DB-IP City Lite refresh
[Timer]
OnCalendar=*-*-04 05:30
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now gd-geoip-update.timer >/dev/null 2>&1
[ -s /var/lib/gd-attackmap/dbip-city-lite.mmdb ] || /usr/local/sbin/gd-geoip-update || echo "DB-IP download failed; using bundled GeoLite2"
systemctl enable gd-attackmap >/dev/null 2>&1
systemctl restart gd-attackmap
ufw allow from "${GD_LAN:-192.168.1.0/24}" to any port 8088 proto tcp comment 'Golden Dome threat map' >/dev/null
sleep 6
systemctl is-active gd-attackmap
journalctl -u gd-attackmap -n 5 --no-pager -o cat
curl -s -o /dev/null -w 'page HTTP %{http_code}\n' http://127.0.0.1:8088/
curl -s http://127.0.0.1:8088/api/events | python3 -c 'import json,sys; d=json.load(sys.stdin); s=d["stats"]; print("home", d["home"], "| events", len(d["events"]), "| lines read", s["lines_seen"], "| 24h", s["events_24h"], s["top_countries"][:3])'
