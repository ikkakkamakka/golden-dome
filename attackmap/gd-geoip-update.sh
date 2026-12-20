#!/bin/bash
# monitor-vm: fetch DB-IP "IP to City Lite" (CC BY 4.0, no account) for the threat map, monthly.
# Keeps the current file if the download or validation fails.
set -euo pipefail
DIR=/var/lib/gd-attackmap
DEST=$DIR/dbip-city-lite.mmdb
work=$(mktemp -d /var/tmp/gd-geoip.XXXXXX)
trap 'rm -rf "$work"' EXIT
ok=""
for m in "$(date -u +%Y-%m)" "$(date -u -d '-1 month' +%Y-%m)"; do
  if curl -fsSL --proto '=https' --max-time 600 -o "$work/db.mmdb.gz" "https://download.db-ip.com/free/dbip-city-lite-$m.mmdb.gz"; then
    ok=$m; break
  fi
done
[ -n "$ok" ] || { echo "download failed"; exit 1; }
gunzip -t "$work/db.mmdb.gz"
gunzip "$work/db.mmdb.gz"
# sanity: MaxMind DB marker present, plausible size
grep -qa 'MaxMind.com' "$work/db.mmdb"
[ "$(stat -c %s "$work/db.mmdb")" -gt 50000000 ]
install -o gdmap -g gdmap -m 640 "$work/db.mmdb" "$DEST.new"
mv -f "$DEST.new" "$DEST"
echo "installed DB-IP City Lite $ok ($(stat -c %s "$DEST") bytes)"
systemctl try-restart gd-attackmap
