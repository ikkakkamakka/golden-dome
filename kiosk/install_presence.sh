#!/bin/bash
# Runs ON the Proxmox host (Golden Dome iMac), from a folder holding gd_presence.py and gd_screen.py.
# Installs the "screen on only when someone is looking" feature.   Undo: install_presence.sh --uninstall
# Just pause it (screen always on): systemctl disable --now gd-screen gd-presence
set -euo pipefail
D=/opt/gd-presence
POLICY=/etc/chromium/policies/managed/golden-dome.json
TS=$(date +%Y%m%d-%H%M%S)

if [ "${1:-}" = --uninstall ]; then
  systemctl disable --now gd-screen gd-presence || true
  rm -f /etc/systemd/system/gd-screen.service /etc/systemd/system/gd-presence.service
  systemctl daemon-reload
  rm -rf "$D"
  userdel gdcam 2>/dev/null || true
  echo "removed (wlr-randr and the browser's camera block were left in place)"
  exit 0
fi

SRC=$(cd "$(dirname "$0")" && pwd)
command -v wlr-randr >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends wlr-randr
id gdcam >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin gdcam
install -d -m 755 "$D"

# Pinned downloads, checked against the checksums PyPI and OpenCV publish
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
get() {  # name url sha256
  curl -fsSL --proto '=https' --proto-redir '=https' -o "$T/$1" "$2"
  echo "$3  $T/$1" | sha256sum -c --quiet - || { echo "CHECKSUM MISMATCH: $1"; exit 1; }
  echo "verified $1"
}
if [ ! -d "$D/lib/cv2" ]; then
  get numpy.whl https://files.pythonhosted.org/packages/40/d6/68dd5a83914bbcaf32b3165993f7955979916708cb0156d1e28231e18803/numpy-2.5.5-cp313-cp313-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl \
    824025655df929268bfe6b47ed91a00d14209a6f760847cf150be446829e1ce4
  get opencv.whl https://files.pythonhosted.org/packages/c2/be/cdf44e32b580af6c0e8f237665c538e6a5a37872f865e92e08fb854d5fd9/opencv_python_headless-5.1.0.95-cp37-abi3-manylinux_2_28_x86_64.whl \
    7d387d4a64abe0c737440d38b5a90822f9bbcc10c8ce06a35904d6ecf7a2fb30
  mkdir "$T/lib"
  for w in numpy opencv; do python3 -I -m zipfile -e "$T/$w.whl" "$T/lib"; done
  rm -rf "$D/lib"; cp -r "$T/lib" "$D/lib"
fi
M=face_detection_yunet_2026may.onnx
if [ ! -f "$D/$M" ]; then
  get "$M" "https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/$M" \
    ebafce4e3c118d6554634be5c27ab333b4c047a9a8c3faf1d7cf93101c22f0f0
  install -m 644 "$T/$M" "$D/$M"
fi
for f in gd_presence.py gd_screen.py; do
  [ -f "$D/$f" ] && cp -p "$D/$f" "$D/$f.bak-$TS"
  install -m 755 "$SRC/$f" "$D/$f"
done
chown -R root:root "$D"; chmod -R a+rX,go-w "$D"
[ -f "$D/settings.env" ] || printf '# Tuning; then: systemctl restart gd-presence gd-screen\n#GD_MIN_FACE=28\n#GD_MAX_TURN=0.35\n#GD_MIN_SCORE=0.75\n#GD_LINGER_S=60\n#GD_ALERT_S=300\n' > "$D/settings.env"

# The kiosk browser never needs the camera or microphone
if ! grep -q VideoCaptureAllowed "$POLICY"; then
  cp -p "$POLICY" "/root/golden-dome-policy.json.bak-$TS"      # not in the policy folder: Chromium reads every file there
  python3 -I - "$POLICY" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d.update(VideoCaptureAllowed=False, AudioCaptureAllowed=False)
json.dump(d, open(p, 'w'), indent=2)
PY
fi

cat > /etc/systemd/system/gd-presence.service <<'UNIT'
[Unit]
Description=Golden Dome kiosk: is someone looking at the screen (no images kept, no network)
StartLimitIntervalSec=0

[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
User=gdcam
Group=gdcam
SupplementaryGroups=video
EnvironmentFile=-/opt/gd-presence/settings.env
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 -I /opt/gd-presence/gd_presence.py
Restart=always
RestartSec=10
RuntimeDirectory=gd-presence
RuntimeDirectoryMode=0755
UMask=0022
Nice=10
CPUQuota=40%
MemoryMax=500M
LimitCORE=0
MemorySwapMax=0
DevicePolicy=closed
DeviceAllow=char-video4linux rw
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/gd-screen.service <<'UNIT'
[Unit]
Description=Golden Dome kiosk: screen on when someone is looking, or on a breach
After=gd-kiosk.service gd-presence.service
StartLimitIntervalSec=0

[Service]
EnvironmentFile=-/etc/golden-dome/golden-dome.env
User=kiosk
Group=kiosk
SupplementaryGroups=input
EnvironmentFile=-/opt/gd-presence/settings.env
Environment=XDG_RUNTIME_DIR=/run/user/1000
Environment=WAYLAND_DISPLAY=wayland-0
ExecStart=/usr/bin/python3 -I /opt/gd-presence/gd_screen.py
ExecStopPost=/usr/bin/python3 -I /opt/gd-presence/gd_screen.py --on
Restart=always
RestartSec=5
TimeoutStopSec=20
MemoryMax=150M
DevicePolicy=closed
DeviceAllow=char-input r
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
echo installed
