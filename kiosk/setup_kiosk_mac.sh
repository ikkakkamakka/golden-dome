#!/bin/bash
# Runs ON the Proxmox host (Golden Dome iMac). Shows the threat map full screen on the built-in display.
# cage (single-app Wayland kiosk) + Chromium, as an unprivileged "kiosk" user with no password and no sudo.
# Chromium is locked by policy to the threat map URL only.
# The console login moves to tty2 (Ctrl+Alt+F2); the kiosk is on tty1.
# Rollback: systemctl disable --now gd-kiosk; rm /etc/systemd/system/gd-kiosk.service /etc/pam.d/gd-kiosk
#           /etc/chromium/policies/managed/golden-dome.json; userdel -r kiosk; apt purge cage chromium; systemctl enable getty@tty1
set -euo pipefail
[ -r /etc/golden-dome/golden-dome.env ] && . /etc/golden-dome/golden-dome.env   # your settings (golden-dome.example.env)
MAP="${GD_MAP_URL:-http://192.168.1.102:8088}"
URL=$MAP/?replay=loop
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends cage chromium fonts-dejavu-core libgl1-mesa-dri mesa-vulkan-drivers >/dev/null
id kiosk >/dev/null 2>&1 || useradd --create-home --shell /usr/sbin/nologin kiosk
passwd -l kiosk >/dev/null
usermod -aG video,render,input kiosk

mkdir -p /etc/chromium/policies/managed
cat > /etc/chromium/policies/managed/golden-dome.json <<EOF
{
  "URLBlocklist": ["*"],
  "URLAllowlist": ["$MAP"],
  "DeveloperToolsAvailability": 2,
  "DownloadRestrictions": 3,
  "PasswordManagerEnabled": false,
  "AutofillAddressEnabled": false,
  "AutofillCreditCardEnabled": false,
  "BrowserSignin": 0,
  "SyncDisabled": true,
  "MetricsReportingEnabled": false,
  "SafeBrowsingProtectionLevel": 0,
  "TranslateEnabled": false,
  "PrintingEnabled": false,
  "VideoCaptureAllowed": false,
  "AudioCaptureAllowed": false,
  "ExtensionInstallBlocklist": ["*"]
}
EOF

cat > /etc/pam.d/gd-kiosk <<'EOF'
auth     required pam_permit.so
account  required pam_unix.so
session  required pam_unix.so
session  required pam_systemd.so
EOF

cat > /etc/systemd/system/gd-kiosk.service <<EOF
[Unit]
Description=Golden Dome threat map kiosk (iMac display)
After=systemd-user-sessions.service network-online.target
Wants=network-online.target
Conflicts=getty@tty1.service

[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
User=kiosk
PAMName=gd-kiosk
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
TTYVTDisallocate=yes
StandardInput=tty-fail
StandardOutput=journal
StandardError=journal
UtmpIdentifier=tty1
UtmpMode=user
Environment=XDG_SESSION_TYPE=wayland
ExecStart=/usr/bin/cage -d -s -- /usr/bin/chromium --kiosk --ozone-platform=wayland --noerrdialogs --disable-infobars \
  --no-first-run --disable-session-crashed-bubble --disable-features=Translate,MediaRouter --check-for-update-interval=31536000 \
  --password-store=basic --incognito --enable-gpu-rasterization --ignore-gpu-blocklist ${URL}
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable getty@tty2 >/dev/null 2>&1 || true
systemctl enable gd-kiosk >/dev/null 2>&1
systemctl restart gd-kiosk
sleep 12
systemctl is-active gd-kiosk
journalctl -u gd-kiosk -n 8 --no-pager -o cat | cut -c1-200
pgrep -u kiosk -c chromium || true
