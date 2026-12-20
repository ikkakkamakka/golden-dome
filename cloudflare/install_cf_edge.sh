#!/bin/bash
# Golden Dome: install the Cloudflare edge-event poller on monitor-vm and feed it to Wazuh.
# Expects /tmp/gd_cf_edge.py. The API token is stored separately by the user (set_cloudflare_token.ps1).
set -euo pipefail
[ -r /etc/golden-dome/golden-dome.env ] && . /etc/golden-dome/golden-dome.env   # your settings (golden-dome.example.env)

id gdcf >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gdcf
install -d -o root -g gdcf -m 750 /etc/gd-cloudflare
install -d -o root -g root -m 755 /opt/gd-cf-edge
install -o root -g root -m 755 /tmp/gd_cf_edge.py /opt/gd-cf-edge/gd_cf_edge.py
install -d -o gdcf -g gdcf -m 750 /var/lib/gd-cf-edge
install -d -o gdcf -g wazuh -m 750 /var/log/gd-cloudflare
touch /var/log/gd-cloudflare/edge.json
chown gdcf:wazuh /var/log/gd-cloudflare/edge.json; chmod 640 /var/log/gd-cloudflare/edge.json

cat > /etc/systemd/system/gd-cf-edge.service <<'EOF'
[Unit]
Description=Golden Dome: Cloudflare edge security events -> Wazuh
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
User=gdcf
Group=gdcf
ExecStart=/usr/bin/python3 -I /opt/gd-cf-edge/gd_cf_edge.py
Restart=always
RestartSec=30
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
ReadWritePaths=/var/lib/gd-cf-edge /var/log/gd-cloudflare
MemoryMax=150M

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/logrotate.d/gd-cloudflare <<'EOF'
/var/log/gd-cloudflare/edge.json {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    create 640 gdcf wazuh
}
EOF

# Wazuh: read the JSON lines
CONF=/var/ossec/etc/ossec.conf
if ! grep -q '/var/log/gd-cloudflare/edge.json' "$CONF"; then
  cp "$CONF" /root/ossec.conf.bak-cfedge-$(date +%Y%m%d%H%M%S)
  sed -i '0,/<\/ossec_config>/s##  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/gd-cloudflare/edge.json</location>\n  </localfile>\n</ossec_config>#' "$CONF"
fi

systemctl daemon-reload
systemctl enable --now gd-cf-edge.service
echo "installed; service: $(systemctl is-active gd-cf-edge)"
