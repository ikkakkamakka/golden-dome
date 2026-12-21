# Contributing to Golden Dome

Thanks for helping. Golden Dome is a hobby project that runs on people's own networks and can change their router's firewall, so it favours safe and simple over clever. This page explains how to report problems and send changes.

**Found a security problem?** Please don't open a public issue. See [SECURITY.md](SECURITY.md).

## Reporting a bug

Open an issue and include:

- What you ran (for example `sudo ./setup.sh --parts map`) and what you expected
- What happened instead, with the error or log lines (`journalctl -u gd-attackmap -n 50`)
- Your system: Debian or Ubuntu version, Wazuh version, and router type (OpenWrt version or "none")
- The output of `./setup.sh --detect --no-public-ip`, with your addresses swapped out (see below)

**Before you post logs, take out your own details.** Replace your public IP, home network, device names and domain with example values such as `203.0.113.7`, `192.168.1.x` and `example.org`. Issues are public.

## Suggesting a feature

Open an issue first and describe the problem it solves. That way we can agree on the approach before you spend time on code.

## Sending a change

1. Fork the repo and make a branch.
2. Make your change, and add or update a test in `tests/` for anything that behaves differently.
3. Run the tests. They need no network and no Wazuh:
   ```sh
   python -m unittest discover -s tests -t .
   ```
4. Open a pull request saying what changed and why. The same tests run automatically on GitHub.

Small, focused pull requests are much easier to review than big ones.

## House rules

These keep Golden Dome safe to run at home. Changes that break them will be asked to change.

- **Python standard library only.** No new pip packages, so setup stays one command and there's less to trust.
- **Never block your own side.** Blocking must always respect the never-block list, the rate limits and the 1-hour expiry. Nothing may add to the never-block list, or block, based on outside lists or automatic discovery alone.
- **Watching is passive.** Traffic capture stays log-only and metadata-only (no packet contents). Active scanning stays opt-in.
- **Outside data is untrusted.** Every feed (weather, attacker lists, GeoIP, Cloudflare) can be wrong or hostile. Check its size, type and values, and never run anything from it.
- **Nothing leaves the network unless the user turns it on.** No telemetry and no new outside services without a setting that is off by default.
- **Least privilege.** Each service runs as its own user with systemd hardening, and router access uses keys limited to one command.
- **Undo must keep working.** Anything `setup.sh` installs must be removed by `setup.sh --uninstall`.
- **Settings live in `golden-dome.env`.** No hard-coded addresses or names, and examples use documentation ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
- **Plain English** in messages, logs and docs. Users are home owners, not only security engineers.

## Licence

By contributing, you agree that your work is released under the project's [MIT licence](LICENSE).
