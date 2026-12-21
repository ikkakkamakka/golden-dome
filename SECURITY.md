# Security policy

Golden Dome runs on home networks and can change a router's firewall, so security reports are very welcome.

## Reporting a problem

**Please report it privately, not in a public issue.**

Use GitHub's private reporting: open the repo's **Security** tab and click **Report a vulnerability**, or go straight to <https://github.com/ikkakkamakka/golden-dome/security/advisories/new>. Only the maintainer can see the report.

Please include:

- What the problem is and which part it affects (for example `defend/`, `router/gd-block`, `setup/`, the map)
- How to reproduce it, step by step
- What an attacker could do with it, as far as you know

## What to expect

This is a one-person hobby project, so replies come on a best-effort basis:

- A first reply within about a week
- A fix or a plan agreed with you before anything is made public
- Credit in the fix and release notes, unless you'd rather stay anonymous

## What counts

Examples of things worth reporting:

- A way for an outsider to make Golden Dome block an address it shouldn't, such as your own, your DNS server or a whole network
- A way to make the router keys run anything other than their one allowed command
- Data from an outside feed (weather, attacker lists, GeoIP, Cloudflare) that can crash a service, run code or inject content into the map page
- Private details (addresses, device names, credentials) ending up somewhere they shouldn't, such as logs readable by other users or the map's public data
- `setup.sh` leaving files, keys or permissions more open than documented

Not in scope: problems in Wazuh, Suricata, Zeek, OpenWrt or other upstream projects themselves. Please report those to those projects.

## Supported versions

Only the latest version on the `main` branch gets fixes.
