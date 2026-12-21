## What this changes

<!-- One or two sentences, in plain words. Link the issue if there is one: "Fixes #12". -->

## Why

<!-- What problem does it solve, or what does it make possible? -->

## Which part

<!-- Tick what it touches. -->

- [ ] Setup (`setup.sh`, `setup/`)
- [ ] Threat map (`attackmap/`)
- [ ] Wazuh rules or decoders (`wazuh/`)
- [ ] Active defense / router blocking (`defend/`, `router/`)
- [ ] Health lights, disk guard, network check
- [ ] Docs only

## How I tested it

<!-- What did you run, and on what? For example: "unit tests on Python 3.12", "sudo ./setup.sh --dry-run on Debian 12",
     "wazuh-logtest with the sample in tests/", "python attackmap/demo.py and watched the map". -->

## Checklist

- [ ] The tests pass: `python -m unittest discover -s tests -t . -v`
- [ ] I added or updated a test for the change, or said above why there isn't one
- [ ] Standard library only: no new packages to install
- [ ] Nothing new leaves the network unless the user turns it on
- [ ] It can never block the user's own addresses, and the never-block list still applies
- [ ] `sudo ./setup.sh --uninstall` still removes everything it adds
- [ ] No real addresses, names, keys or logs from my own network (use 192.0.2.x / 198.51.100.x / 203.0.113.x)

<!-- Found a security hole? Please don't open a pull request for it: report it privately (see SECURITY.md). -->
