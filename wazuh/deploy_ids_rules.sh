#!/bin/bash
# Runs on monitor-vm (via qm guest exec). Installs Golden Dome IDS rules, Sysmon collection for Windows agents,
# and friendlier Pushover text for Golden Dome rules. Backs up first; validates before restarting.
set -euo pipefail
[ -r /etc/golden-dome/golden-dome.env ] && . /etc/golden-dome/golden-dome.env   # your settings (golden-dome.example.env)
stamp=$(date +%Y%m%d-%H%M%S)
bk=/root/gd-ids-backup-$stamp
mkdir -p "$bk"
cp -a /var/ossec/etc/rules/ "$bk/rules"
cp -a /var/ossec/etc/shared/default/agent.conf "$bk/agent.conf"
cp -a /var/ossec/integrations/custom-golden-dome-pushover "$bk/custom-golden-dome-pushover"
echo "Backup: $bk"

# 1. rules (content passed in via env var RULES_B64)
echo "$RULES_B64" | base64 -d > /var/ossec/etc/rules/golden_dome_ids_rules.xml
# your public address (first of GD_HOME_IP); 0.0.0.0 never matches when it is not set
home_ip=$(printf %s "${GD_HOME_IP:-}" | tr ', ' '\n\n' | grep -m1 . || true)
sed -i "s|<srcip>GD_HOME_IP</srcip>|<srcip>${home_ip:-0.0.0.0}</srcip>|" /var/ossec/etc/rules/golden_dome_ids_rules.xml
# admin PC whose Proxmox tab renewals stay quiet; 0.0.0.0 never matches
admin_re=$(printf %s "${GD_ADMIN_PC:-0.0.0.0}" | sed 's/\./\\\\./g')
sed -i "s|GD_ADMIN_IP_RE|${admin_re}|" /var/ossec/etc/rules/golden_dome_ids_rules.xml
chown wazuh:wazuh /var/ossec/etc/rules/golden_dome_ids_rules.xml
chmod 660 /var/ossec/etc/rules/golden_dome_ids_rules.xml

# 2. centralized agent config: collect Sysmon on Windows agents
cat > /var/ossec/etc/shared/default/agent.conf <<'EOF'
<agent_config>
  <!-- Shared agent configuration here -->
</agent_config>

<agent_config os="Windows">
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</agent_config>
EOF
chown wazuh:wazuh /var/ossec/etc/shared/default/agent.conf
/var/ossec/bin/verify-agent-conf

# 3. Pushover: include the description for Golden Dome (1003xx) rules only - our own fixed text, no raw log data
python3 - <<'PY'
from pathlib import Path
p = Path('/var/ossec/integrations/custom-golden-dome-pushover')
s = p.read_text()
old = "'Attention required. Rule ' + rule_id + ', severity ' + str(rule.get('level')) + '. Open Wazuh to review the details.')"
new = "(rule.get('description', '') + '. ' if rule_id.startswith('1003') else '') + 'Rule ' + rule_id + ', severity ' + str(rule.get('level')) + '. Open Wazuh to review the details.')"
if old in s:
    p.write_text(s.replace(old, new)); print('Pushover message updated')
elif new in s:
    print('Pushover message already updated')
else:
    print('Pushover message line not found - left unchanged')
PY

# 4. validate, then restart
if /var/ossec/bin/wazuh-analysisd -t 2>&1 | tee /tmp/gd-analysisd-test.txt | grep -qiE 'error|critical'; then
  echo "VALIDATION FAILED - restoring backup"; cat /tmp/gd-analysisd-test.txt
  rm -f /var/ossec/etc/rules/golden_dome_ids_rules.xml
  cp -a "$bk/agent.conf" /var/ossec/etc/shared/default/agent.conf
  cp -a "$bk/custom-golden-dome-pushover" /var/ossec/integrations/custom-golden-dome-pushover
  exit 1
fi
echo "Validation OK"
systemctl restart wazuh-manager
sleep 20
systemctl is-active wazuh-manager
/var/ossec/bin/wazuh-logtest -V 2>/dev/null | head -1 || true
grep -c 'rule id="1003' /var/ossec/etc/rules/golden_dome_ids_rules.xml
