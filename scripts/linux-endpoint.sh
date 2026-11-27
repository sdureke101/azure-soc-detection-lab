#!/bin/bash
# Ubuntu endpoint bootstrap: Wazuh agent + auditd + Suricata. Runs once via cloud-init.
# Rendered by Terraform templatefile(): manager_ip and agent_version are substituted.
# Log: /var/log/soc-lab-bootstrap.log
set -euo pipefail
exec > /var/log/soc-lab-bootstrap.log 2>&1

MANAGER_IP="${manager_ip}"
AGENT_VERSION="${agent_version}"
export DEBIAN_FRONTEND=noninteractive

echo "[*] $(date -Is) starting endpoint bootstrap"
apt-get update -y
apt-get install -y curl gnupg apt-transport-https software-properties-common \
  auditd audispd-plugins python3-venv netcat-openbsd jq strace

# ------------------------------------------------------------ auditd
cat > /etc/audit/rules.d/soc-lab.rules <<'EOF'
## Keys match Wazuh's default audit-keys CDB list (audit-wazuh-w = write, audit-wazuh-c = command)
-w /etc/passwd     -p wa -k audit-wazuh-w
-w /etc/shadow     -p wa -k audit-wazuh-w
-w /etc/group      -p wa -k audit-wazuh-w
-w /etc/sudoers    -p wa -k audit-wazuh-w
-w /etc/sudoers.d/ -p wa -k audit-wazuh-w
-w /etc/crontab    -p wa -k audit-wazuh-w
-w /etc/cron.d/    -p wa -k audit-wazuh-w
-w /var/spool/cron/ -p wa -k audit-wazuh-w
-w /root/.ssh/     -p wa -k audit-wazuh-w
## Every command run from a real login session (including via sudo), not background daemons
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
-a always,exit -F arch=b32 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
EOF
augenrules --load
systemctl enable --now auditd

# ------------------------------------------------------------ Suricata
add-apt-repository -y ppa:oisf/suricata-stable
apt-get update -y
apt-get install -y suricata
sed -i 's|HOME_NET: "\[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\]"|HOME_NET: "[10.10.0.0/16]"|' /etc/suricata/suricata.yaml
sed -i 's/community-id: false/community-id: true/' /etc/suricata/suricata.yaml
suricata-update
# Local rule: many SYNs from one source in a short window = port scan (catches plain connect scans
# that the ET Open signatures ignore).
cat > /var/lib/suricata/rules/local.rules <<'EOF'
alert tcp any any -> $HOME_NET any (msg:"SOC-LAB port scan - many SYNs from one source"; flags:S,12; threshold: type threshold, track by_src, count 30, seconds 10; classtype:attempted-recon; sid:9000001; rev:1;)
EOF
grep -q 'local.rules' /etc/suricata/suricata.yaml || \
  sed -i 's/^  - suricata.rules$/  - suricata.rules\n  - local.rules/' /etc/suricata/suricata.yaml
suricata -T -c /etc/suricata/suricata.yaml
systemctl enable suricata
systemctl restart suricata

# ------------------------------------------------------------ Wazuh agent
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update -y
WAZUH_MANAGER="$MANAGER_IP" WAZUH_AGENT_NAME="linux-endpoint" \
  apt-get install -y "wazuh-agent=$AGENT_VERSION"
apt-mark hold wazuh-agent   # never let apt upgrade the agent past the manager

# Extra log sources (Wazuh merges multiple <ossec_config> blocks)
cat >> /var/ossec/etc/ossec.conf <<'EOF'

<!-- soc-lab: extra log sources -->
<ossec_config>
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/ml-detector/alerts.json</location>
  </localfile>
</ossec_config>
EOF
mkdir -p /var/log/ml-detector && touch /var/log/ml-detector/alerts.json

systemctl daemon-reload
systemctl enable --now wazuh-agent

echo "[+] $(date -Is) endpoint bootstrap complete"
