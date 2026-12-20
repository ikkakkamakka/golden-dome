"""Sample settings for the tests, as if golden-dome.env said them. Real settings come from /etc/golden-dome/golden-dome.env.
Run all tests from the repo root:  python -m unittest discover -s tests -t ."""
import os

for key, value in {
    'GD_HOME_IP': '203.0.113.75',
    'GD_ISP_DNS': '198.51.100.2,198.51.100.22',
    'GD_DEVICE_NAMES': '192.168.1.101=iMac golden-dome,192.168.1.102=monitor-vm',
    'GD_KIOSK_IP': '192.168.1.101',
    'GD_CF_ZONE': 'example-lab.org',
}.items():
    os.environ.setdefault(key, value)
