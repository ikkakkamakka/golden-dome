#!/bin/sh
# Golden Dome setup. Run on the machine with the Wazuh manager:  sudo ./setup.sh   (or --help)
cd "$(dirname "$0")" || exit 1
command -v python3 >/dev/null 2>&1 || { echo "python3 is needed: sudo apt install python3"; exit 1; }
exec python3 -I setup/gd_setup.py "$@"
