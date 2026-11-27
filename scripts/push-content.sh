#!/bin/bash
# Pushes detections and integrations onto the running lab. Safe to re-run after every rule change.
# Run from Git Bash on your PC, in the repo folder, after `terraform apply` has finished:
#     export ANTHROPIC_API_KEY=...      # only needed the first time (or to change the key)
#     bash scripts/push-content.sh
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="${SSH_KEY:-$HOME/.ssh/soclab}"
SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
ADMIN=$(terraform -chdir=infra output -raw admin_username)
WAZUH=$(terraform -chdir=infra output -raw wazuh_public_ip)
LINUX=$(terraform -chdir=infra output -raw linux_public_ip)

echo "[*] Wazuh server $WAZUH"
scp "${SSH_OPTS[@]}" wazuh/rules/local_rules.xml integrations/claude-summary/custom-claude-summary.py \
  "$ADMIN@$WAZUH:/tmp/"

if [ -n "${ANTHROPIC_API_KEY:-}" ]; then
  # The key travels over SSH stdin, so it never appears in a command line or shell history on the server.
  printf 'ANTHROPIC_API_KEY=%s\n' "$ANTHROPIC_API_KEY" | ssh "${SSH_OPTS[@]}" "$ADMIN@$WAZUH" \
    'sudo tee /var/ossec/etc/claude.env >/dev/null && sudo chown root:wazuh /var/ossec/etc/claude.env && sudo chmod 640 /var/ossec/etc/claude.env'
  echo "[+] Claude API key installed"
fi

ssh "${SSH_OPTS[@]}" "$ADMIN@$WAZUH" 'sudo bash -s' <<'REMOTE'
set -euo pipefail
O=/var/ossec

install -m 660 -o wazuh -g wazuh /tmp/local_rules.xml $O/etc/rules/local_rules.xml

# Wazuh runs integrations through a shell wrapper named after the integration; reuse the stock one.
install -m 750 -o root -g wazuh /tmp/custom-claude-summary.py $O/integrations/custom-claude-summary.py
install -m 750 -o root -g wazuh $O/integrations/slack $O/integrations/custom-claude-summary
$O/framework/python/bin/pip3 install --quiet --upgrade anthropic

for f in claude-summaries.json claude-summary-state.json; do
  touch $O/logs/$f && chown wazuh:wazuh $O/logs/$f && chmod 660 $O/logs/$f
done

if ! grep -q 'soc-lab: claude integration' $O/etc/ossec.conf; then
  cat >> $O/etc/ossec.conf <<'EOF'

<!-- soc-lab: claude integration -->
<ossec_config>
  <integration>
    <name>custom-claude-summary</name>
    <level>10</level>
    <alert_format>json</alert_format>
  </integration>
  <localfile>
    <log_format>json</log_format>
    <location>/var/ossec/logs/claude-summaries.json</location>
  </localfile>
</ossec_config>
EOF
fi

$O/bin/wazuh-analysisd -t
systemctl restart wazuh-manager
echo "[+] Wazuh manager restarted with lab rules"
REMOTE

if [ -n "$LINUX" ]; then
  echo "[*] Ubuntu endpoint $LINUX"
  # Detector code + thesis traces; the model is trained on the VM, never copied in as a pickle.
  tar -czf - --exclude='__pycache__' --exclude='*.joblib' -C integrations ml-detector     | ssh "${SSH_OPTS[@]}" "$ADMIN@$LINUX" 'rm -rf /tmp/ml-detector && tar -xzf - -C /tmp'
  scp "${SSH_OPTS[@]}" atomics/run-linux-atomics.sh "$ADMIN@$LINUX:/tmp/"

  ssh "${SSH_OPTS[@]}" "$ADMIN@$LINUX" 'sudo bash -s' <<'REMOTE'
set -euo pipefail
D=/opt/ml-detector
command -v strace >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y strace
mkdir -p $D /var/log/ml-detector
cp -r /tmp/ml-detector/. $D/
[ -d $D/venv ] || python3 -m venv $D/venv
$D/venv/bin/pip install --quiet -r $D/requirements.txt
# Train the thesis model from the vendored traces (fixed, count-aware parser) and record its metrics
(cd $D && $D/venv/bin/python train.py --mode fixed --out $D/model.joblib)
install -m 644 $D/ml-detector.service /etc/systemd/system/ml-detector.service
systemctl daemon-reload
systemctl enable --now ml-detector
systemctl restart ml-detector
install -m 755 /tmp/run-linux-atomics.sh /home/$SUDO_USER/run-linux-atomics.sh 2>/dev/null   || install -m 755 /tmp/run-linux-atomics.sh /root/run-linux-atomics.sh
echo "[+] ml-detector running: journalctl -u ml-detector -f"
REMOTE
fi

echo
echo "[+] Done. Dashboard: https://$WAZUH  (user: admin, password: ssh in and run: sudo cat /root/wazuh-passwords.txt)"
echo "    Copy atomics/run-windows-atomics.ps1 to C:\\soc-lab\\ on the Windows VM over RDP to run the Windows tests."
