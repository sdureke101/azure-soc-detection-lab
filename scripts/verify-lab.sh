#!/bin/bash
# End-to-end proof that the deployed lab works. Run from Git Bash on your PC, in the repo folder:
#
#     bash scripts/verify-lab.sh --attack     # run both attack scripts, wait, then check every rule
#     bash scripts/verify-lab.sh              # only check (attacks you ran yourself in the last 2 hours)
#     bash scripts/verify-lab.sh --since 2026-11-26T10:00:00Z
#
# 1. Health: both agents active, telemetry arriving from Sysmon, auditd and Suricata
# 2. Engine: the offline rule tests, run on the real server (same as CI)
# 3. Attacks (with --attack): Linux over SSH, Windows through `az vm run-command`
# 4. Detections: queries the Wazuh indexer for each rule ID since the start time, prints PASS/FAIL
# Results are also written to reports/verification-<UTC timestamp>.md
set -uo pipefail
cd "$(dirname "$0")/.."

ATTACK=0
SINCE=$(date -u -d '2 hours ago' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-2H +%Y-%m-%dT%H:%M:%SZ)
while [ $# -gt 0 ]; do
  case "$1" in
    --attack) ATTACK=1 ;;
    --since)  SINCE="$2"; shift ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
  shift
done

KEY="${SSH_KEY:-$HOME/.ssh/soclab}"
SSH=(ssh -i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
TF() { terraform -chdir=infra output -raw "$1"; }
ADMIN=$(TF admin_username); WAZUH=$(TF wazuh_public_ip); LINUX=$(TF linux_public_ip)
RG=$(TF resource_group_name); WINVM=$(TF windows_vm_name)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
REPORT="reports/verification-$STAMP.md"
on_wazuh() { "${SSH[@]}" "$ADMIN@$WAZUH" "$@"; }

# ------------------------------------------------------------------ 1. health
echo "== 1. Health"
on_wazuh 'sudo /var/ossec/bin/agent_control -l' | tee /tmp/soclab-agents.txt
HEALTH=""
for agent in win-endpoint linux-endpoint; do
  if grep -q "Name: $agent.*Active" /tmp/soclab-agents.txt; then HEALTH+="| Agent $agent | ✅ active |\n"
  else HEALTH+="| Agent $agent | ❌ not active |\n"; fi
done

# ------------------------------------------------------------------ 2. engine tests
echo; echo "== 2. Rule engine tests on the server"
scp -q -i "$KEY" -r tests/logtest "$ADMIN@$WAZUH:/tmp/"
on_wazuh 'sudo /var/ossec/framework/python/bin/python3 /tmp/logtest/run_logtest.py --markdown /tmp/logtest/results.md'
ENGINE_RC=$?
ENGINE_MD=$(on_wazuh 'cat /tmp/logtest/results.md')

# ------------------------------------------------------------------ 3. attacks
if [ "$ATTACK" = 1 ]; then
  SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  echo; echo "== 3. Attacks (window starts $SINCE)"
  if [ -n "$LINUX" ]; then
    echo "-- Linux"
    scp -q -i "$KEY" atomics/run-linux-atomics.sh "$ADMIN@$LINUX:/tmp/"
    "${SSH[@]}" "$ADMIN@$LINUX" 'bash /tmp/run-linux-atomics.sh'
  fi
  echo "-- Windows (az vm run-command; takes a few minutes)"
  az vm run-command invoke -g "$RG" -n "$WINVM" --command-id RunPowerShellScript \
    --scripts @atomics/run-windows-atomics.ps1 --query 'value[0].message' -o tsv | tail -25
  echo "-- Waiting 90 s for alerts to be indexed"
  sleep 90
fi

# ------------------------------------------------------------------ 4. detections
echo; echo "== 4. Detections since $SINCE"
COUNTS=$(on_wazuh "sudo bash -s" <<REMOTE
PW=\$(awk -F"'" '/indexer_username: .admin./{getline; print \$2; exit}' /root/wazuh-passwords.txt)
curl -sk -u "admin:\$PW" -H 'Content-Type: application/json' \
  "https://localhost:9200/wazuh-alerts-*/_search" -d '{
    "size": 0,
    "query": {"bool": {"filter": [
      {"range": {"timestamp": {"gte": "$SINCE"}}},
      {"prefix": {"rule.id": "1001"}}]}},
    "aggs": {"rules": {"terms": {"field": "rule.id", "size": 50}}}}'
REMOTE
)
# "$1" may name several rule IDs joined by "+" (one detection that can surface under either ID)
count_for() { echo "$COUNTS" | python -c "import json,sys; ids='$1'.split('+'); d=json.load(sys.stdin); print(sum(b['doc_count'] for b in d['aggregations']['rules']['buckets'] if b['key'] in ids))" 2>/dev/null || echo "?"; }

EXPECTED="100101:T1003.001 LSASS access
100102:T1003.001 comsvcs MiniDump
100103:T1059.001 Encoded PowerShell
100104:T1053.005 Scheduled task
100105+100111:T1547.001 Run key
100107:T1087.001 Discovery burst
100108:T1490 Shadow copy deletion
100109:T1105 certutil download
100110:T1136.001 net user /add
100120:T1136.001 Account file write
100121:T1548.003 Sudoers modified
100122:T1053.003 Cron persistence
100123:T1098.004 authorized_keys
100124:T1059.004 Netcat
100125:T1059.004 /dev/tcp reverse shell
100130:T1046 Port scan
100140:T1204.002 Thesis ML syscall detector
100150:Claude summary"

DET="| Rule | Detection | Alerts | Result |\n|---|---|---|---|\n"
PASS=0; TOTAL=0
while IFS=: read -r id label; do
  n=$(count_for "$id"); TOTAL=$((TOTAL+1))
  if [ "$n" != "?" ] && [ "$n" -gt 0 ]; then r="✅ PASS"; PASS=$((PASS+1)); else r="❌ FAIL"; fi
  printf "%-7s %-32s %5s  %s\n" "$id" "$label" "$n" "$r"
  DET+="| $id | $label | $n | $r |\n"
done <<< "$EXPECTED"
echo; echo "$PASS/$TOTAL detections fired"

# ------------------------------------------------------------------ report
{
  echo "# Lab verification $STAMP"
  echo
  echo "Attack window starts: \`$SINCE\`"
  echo
  echo "## Health"; echo; echo "| Check | Result |"; echo "|---|---|"; printf "%b" "$HEALTH"
  echo; echo "## Rule engine tests (sample events through the live Wazuh engine)"; echo; echo "$ENGINE_MD"
  echo; echo "## Detections from simulated attacks"; echo; printf "%b" "$DET"
  echo; echo "**$PASS/$TOTAL detections fired.** A FAIL is a finding: see detections/DETECTIONS.md for tuning notes."
  echo; echo "_100150 (Claude) needs the API key. 100140 (thesis model) shows whether the model generalises to the emulated bot; a FAIL there is a research finding, not a broken lab._"
} > "$REPORT"
echo "Report written to $REPORT"
[ "$ENGINE_RC" = 0 ] && [ "$PASS" = "$TOTAL" ]
