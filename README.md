# Golden Dome

[![MIT licence](https://img.shields.io/badge/licence-MIT-f0a84a)](LICENSE) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab?logo=python&logoColor=white) ![Wazuh 4.x](https://img.shields.io/badge/wazuh-4.x-3595f6) ![Debian | Ubuntu](https://img.shields.io/badge/runs%20on-Debian%20%7C%20Ubuntu-a81d33?logo=debian&logoColor=white) ![OpenWrt optional](https://img.shields.io/badge/OpenWrt-optional-00b5e2?logo=openwrt&logoColor=white) [![tests](https://github.com/ikkakkamakka/golden-dome/actions/workflows/tests.yml/badge.svg)](https://github.com/ikkakkamakka/golden-dome/actions/workflows/tests.yml)

![Golden Dome demo](docs/demo.gif)

*The demo runs on made-up traffic. Every address in it comes from the ranges reserved for documentation.* [MP4 version](docs/demo.mp4)

A home-network security kit built on Wazuh, Suricata and Zeek, with a live 3D threat map.
Attacks on your network show up as missiles on a globe. Your router blocks the worst offenders for an hour. Your phone gets a push only when something really matters.

## Try the map in 10 seconds

You need Python 3.10 or newer. Nothing else to install, and the demo never contacts any other machine.

```sh
python attackmap/demo.py
```

Then open <http://127.0.0.1:8099>.

## What you see on the map

Every attack flies in from where it came from. The colour says what kind of threat it is (the MAP KEY on the page), and the weapon says what happened:

| Weapon | What fires it |
|---|---|
| Tracer burst | Any routine attack: a probe, an IDS hit, a login try. A ×N tag means more than 5 from one place in a minute. |
| Launch-site missile | An address that came back on 2 or more separate visits in 30 days gets a launch site and fires from it. The base grows with each return. |
| Interceptor | The launcher beside the dome shoots a missile down when the router or Cloudflare confirmed the block. |
| Fighter jet | 3 or more failed logins from one place within a minute. Up to 3 jets at once. |
| Hypersonic strike | A breach: a Wazuh alert of severity 12+ aimed at home. It gets through the dome and raises the intrusion alert and the phone alert. |
| Ballistic missile | A severity 12+ alert that isn't aimed at home: outbound, or stopped at the Cloudflare edge. |
| Orbital laser | The satellite fires only when the router confirms a block. A misfire (the block failed) leaves the attacker marked red. |
| Silver shield | The outer shell. Attacks Cloudflare stopped burst here and never reach the dome. |

The same key is on the page under WEAPONS KEY in the left column, and in the HEALTH tab on a phone.

## What's in the kit

| Folder | What it does | Runs on |
|---|---|---|
| `attackmap/` | The threat map: a server that reads Wazuh alerts, plus the 3D page. Weather, clouds, aurora and attacker-list feeds keep it current. | Wazuh VM |
| `defend/` | Active defence: an alert about an outside address makes the router block it for 1 hour (rate-limited, with a never-block list). Also a first-seen watcher and abuse-report drafts. | Wazuh VM |
| `router/` | `gd-block` and `gd-conns` for OpenWrt: a separate nftables table you can undo, and a "which device made this connection" helper. | OpenWrt router |
| `devices/` | Per-device traffic summary for the last 24 hours, read from the router. | Proxmox host |
| `mirror/` | A second Suricata and the traffic counters on a mirrored WAN port (log only). | Proxmox host |
| `zeek/` | Zeek on the mirror port, with log cleanup. | Proxmox host |
| `wazuh/` | Custom rules (Windows/Sysmon, SSH, Proxmox, router, Cloudflare), router decoders, Pushover integration and a rule self-test. | Wazuh VM |
| `suricata/` | Local Suricata rules, including harmless drill signatures. | Wazuh VM |
| `health/` | Health lights: internet, router, sensors, backups, disk. | Proxmox host |
| `storage/` | Disk guard and log retention for the Wazuh VM. | Wazuh VM |
| `cloudflare/` | Optional: pulls Cloudflare firewall events so attacks stopped at the edge show on the map. | Wazuh VM |
| `kiosk/` | Optional: a wall screen that shows the map and wakes when someone is in the room. | Any Linux box |

## Set it up for your network

On the machine that runs your Wazuh manager (Debian or Ubuntu):

```sh
git clone https://github.com/ikkakkamakka/golden-dome.git
cd golden-dome
sudo ./setup.sh
```

Setup finds your network, router, time zone and Wazuh agents, and shows them to you. You fix anything that's wrong, then pick the parts you want. It saves your answers in `/etc/golden-dome/golden-dome.env` (one file, every setting explained) and installs only what you picked.

- **No Wazuh yet?** Setup stops and prints the one-line official Wazuh installer. Run it, then run setup again.
- **Any router works.** With an OpenWrt router, Golden Dome can block attackers there for an hour, and it can show which device made each connection. With any other router it runs **watch-only**: everything is detected and shown on the map, and nothing is blocked.
- `sudo ./setup.sh --dry-run` shows every change without making any.
- `sudo ./setup.sh --uninstall` removes everything setup installed. That includes your Wazuh config (restored from its backup) and the router scripts and keys. `--uninstall defend` removes a single part.
- Running it again is safe: it keeps your saved settings and only updates what changed.
- If your network changes later (a new router, or a new public IP from your provider), Wazuh raises an alert that tells you what changed and asks you to run setup again. Nothing is changed for you.
- `./setup.sh --detect` prints what it finds and changes nothing.

On the router, `gd-block` has a built-in never-block list (private ranges, public DNS, Cloudflare). Your own public IP is never blocked either. To protect more addresses, put one per line in `/etc/gd-block.never` on the router.

<details><summary>Manual install, or the original two-machine Proxmox layout</summary>

Copy `golden-dome.example.env` to `/etc/golden-dome/golden-dome.env`, fill it in, and set `GD_LAYOUT=proxmox`. Put the same file on the Wazuh VM and the Proxmox host. Then run the `install_*.sh` script in each folder you want. The top of each script says which machine it runs on. Every systemd service reads the settings file.
</details>

### What you need

Start small and add parts as you go. Each level works on its own.

| Level | You get | You need | Effort |
|---|---|---|---|
| **0. Demo** | The map on fake traffic | Python 3.10+ | 10 seconds |
| **1. Live map** | Real attacks on the globe, health lights, phone-alert feed | A Wazuh 4.x manager (Ubuntu/Debian VM or box) with agents on your PCs | An afternoon, if Wazuh is new to you |
| **2. Better detection** | Windows/Sysmon, SSH, Proxmox and router rules; Suricata drills | Level 1, plus Sysmon on Windows and Suricata on the Wazuh box | An hour |
| **3. Active defence** | The router blocks attackers for 1 hour, with a never-block list and rate limits | An OpenWrt router (fw4/nftables, OpenWrt 22.03 or newer). Setup installs the script and a key that can only run it. Other routers: watch-only | A few minutes |
| **4. Device watch** | Each device's last 24 hours: sites, countries, anything new | OpenWrt with conntrack | A few minutes |
| **5. Extras** | Port-mirror IDS and Zeek, phone push, Cloudflare edge attacks, wall screen | A switch that can mirror ports plus a spare network adapter; a Pushover account; a Cloudflare read-only API token; a spare screen | Pick what you want |

**Not covered by setup yet** (manual, see each folder): the port-mirror IDS and Zeek (`mirror/`, `zeek/`), Cloudflare edge events (`cloudflare/`), the wall screen (`kiosk/`) and the first-seen baseline (`defend/gd_baseline.py`). `router/gd-block` hooks the interfaces `eth0` and `phy0-ap0` (stock OpenWrt names, with a fallback to `eth0` alone). Rename them if your router uses different names.

This is a hobby project tested on one home network, not a product. Read `setup/gd_setup.py` before you run it, or start with `--dry-run`. The router's blocking lives in its own table, so `nft delete table inet gd_block` on the router removes it completely.

## Tests

```sh
python -m unittest discover -s tests -t .
```

The tests use sample settings from `tests/__init__.py`, so they need no network and no Wazuh. Run `tests/wazuh_*_test.py` on a real Wazuh manager.

## Licence

MIT (see [LICENSE](LICENSE)): use, change and share it freely, as long as the copyright notice stays with it. The bundled models and photos keep their own licences, listed below.

## Credits and licences

The 3D models, Earth photos and libraries all belong to their authors. They are used under their own licences; see [`attackmap/static/models/credits.html`](attackmap/static/models/credits.html).

- Jet, missile and launcher models: Jeyhun1985 (CC BY 4.0). Breach missile and truck: Chenzoss (CC BY 4.0). All are simplified for the map.
- ICESat satellite and the space station: NASA 3D Resources. Earth photos: NASA Earth Observatory. NASA does not endorse this project.
- three.js and globe.gl: MIT licence.
- GeoIP: DB-IP "IP to City Lite" (CC BY 4.0), downloaded by `attackmap/gd-geoip-update.sh`.
- Live data from EUMETSAT, NOAA SWPC, NASA, NSIDC and CelesTrak. Attacker lists from Spamhaus, SANS ISC and others.
