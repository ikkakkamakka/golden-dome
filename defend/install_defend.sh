#!/bin/bash
# Golden Dome active defense: install on monitor-vm (run as root, from a folder holding gd_defend.py).
# $1 = the router's ed25519 host key line ("ssh-ed25519 AAAA..."), read through an already trusted login.
# Does not start the service. Prints the public key for the router's /etc/dropbear/authorized_keys.
# Uninstall: systemctl disable --now gd-defend; rm -r /opt/gd-defend /etc/gd-defend /etc/systemd/system/gd-defend.service; userdel gddef
set -euo pipefail
[ -r /etc/golden-dome/golden-dome.env ] && . /etc/golden-dome/golden-dome.env   # your settings (golden-dome.example.env)
HOSTKEY=${1:?router host key line needed}
id gddef >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gddef
install -d -o root -g root -m 755 /opt/gd-defend
install -o root -g root -m 644 gd_defend.py /opt/gd-defend/gd_defend.py
install -d -o gddef -g gddef -m 700 /etc/gd-defend
[ -f /etc/gd-defend/key ] || ssh-keygen -q -t ed25519 -N '' -C gd-defend -f /etc/gd-defend/key
chown gddef:gddef /etc/gd-defend/key /etc/gd-defend/key.pub; chmod 600 /etc/gd-defend/key
echo "${GD_ROUTER:-192.168.1.2} $HOSTKEY" > /etc/gd-defend/known_hosts
chown root:gddef /etc/gd-defend/known_hosts; chmod 640 /etc/gd-defend/known_hosts
install -d -o gddef -g wazuh -m 2750 /var/log/gd-defend
[ -f /var/log/gd-defend/actions.json ] || install -o gddef -g wazuh -m 640 /dev/null /var/log/gd-defend/actions.json

cat > /etc/systemd/system/gd-defend.service <<'EOF'
[Unit]
Description=Golden Dome active defense: block attackers at the router for 1 hour
After=network-online.target wazuh-manager.service
Wants=network-online.target

[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
User=gddef
Group=gddef
SupplementaryGroups=wazuh
UMask=0027
RuntimeDirectory=gd-defend
RuntimeDirectoryMode=0755
ExecStart=/usr/bin/python3 -I /opt/gd-defend/gd_defend.py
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
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
ReadWritePaths=/var/log/gd-defend
MemoryMax=200M

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
cat /etc/gd-defend/key.pub
