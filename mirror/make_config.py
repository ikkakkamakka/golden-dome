"""Golden Dome: write /etc/gd-mirror/suricata.yaml from the main Suricata's settings. Log only; Wazuh does not read this log."""
import os
import yaml
c = yaml.safe_load(open('/etc/suricata/suricata.yaml'))
# Your networks from golden-dome.env, plus Tailscale. If your router sits behind an ISP modem, add the modem's network to GD_LAN's list here.
nets = [n for n in (os.environ.get('GD_LAN', '192.168.1.0/24'), os.environ.get('GD_GUEST_LAN', ''), '100.64.0.0/10') if n]
c['vars']['address-groups']['HOME_NET'] = '[' + ','.join(nets) + ']'
c['default-log-dir'] = '/var/log/gd-mirror/'
c['outputs'] = [
    {'eve-log': {'enabled': True, 'filetype': 'regular', 'filename': 'alerts.json', 'community-id': False,
                 'types': [{'alert': {'tagged-packets': False, 'payload': False, 'packet': False, 'http': False}}]}},
    {'stats': {'enabled': True, 'filename': 'stats.log', 'append': False, 'totals': True, 'threads': False}}]
c['stats'] = {'enabled': True, 'interval': 600}
c['af-packet'] = [{'interface': 'gdmirror0', 'threads': 2, 'cluster-id': 98, 'cluster-type': 'cluster_flow', 'defrag': True,
                   'tpacket-v3': True, 'block-size': 1048576, 'ring-size': 20000, 'disable-promisc': True}]
c['unix-command'] = {'enabled': False}
c['coredump'] = {'max-dump': 0}
c['logging']['outputs'] = [{'console': {'enabled': False}}, {'file': {'enabled': True, 'level': 'info', 'filename': 'suricata.log'}}]
open('/etc/gd-mirror/suricata.yaml', 'w').write('%YAML 1.1\n---\n' + yaml.safe_dump(c, default_flow_style=False, sort_keys=False))
