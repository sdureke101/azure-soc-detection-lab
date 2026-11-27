# SOC detection lab (Azure + Wazuh)

[![soc-lab tests](https://github.com/sdureke101/azure-soc-detection-lab/actions/workflows/soc-lab-tests.yml/badge.svg)](https://github.com/sdureke101/azure-soc-detection-lab/actions/workflows/soc-lab-tests.yml)

A cloud SOC lab that I build, attack and defend: a Wazuh SIEM collecting Sysmon, auditd and Suricata telemetry, 16
custom detections mapped to MITRE ATT&CK, attacks simulated with Atomic Red Team, a machine-learning flow detector
(from my thesis) feeding alerts into the SIEM, and Claude writing a triage summary for every high-severity alert.

```
                         your PC (SSH / RDP / HTTPS, your IP only)
                                        │
 ┌──────────────────────── Azure VNet 10.10.0.0/16 ─────────────────────────┐
 │                                                                          │
 │  win-endpoint 10.10.1.30         wazuh 10.10.1.10        linux-endpoint 10.10.1.20
 │  Windows Server 2022             manager + indexer       Ubuntu 22.04
 │  Sysmon, PS logging   ──1514──▶  + dashboard  ◀──1514──  auditd, Suricata
 │  Atomic Red Team                 custom rules            ML detector (thesis model)
 │        │                         Claude summariser ──▶ Claude API
 │        └──── port scan (T1046) ─────────────────────────────▶ Suricata
 └──────────────────────────────────────────────────────────────────────────┘
```

| Folder | What's in it |
|---|---|
| `infra/` | Terraform for the whole lab: network, NSG locked to your IP, three VMs, nightly auto-shutdown |
| `scripts/` | First-boot setup for each VM, plus `push-content.sh` to deploy rules and integrations |
| `wazuh/rules/` | The custom detections |
| `detections/` | Detection catalogue: ATT&CK mapping, test, result |
| `atomics/` | Attack simulation scripts that log a timeline for the report |
| `integrations/claude-summary/` | Wazuh → Claude alert summariser |
| `integrations/ml-detector/` | Live detector: Suricata flows → thesis model → Wazuh |
| `reports/` | Incident-response report and verification results |
| `tests/` | Rule tests (sample events through the real Wazuh engine) and integration unit tests |

## How it's tested

| Layer | What it proves | How | When |
|---|---|---|---|
| Detection logic | Each rule fires on its attack, and stays quiet on the look-alike benign event | 28 cases (20 should fire, 8 shouldn't). Linux and network events go through `wazuh-logtest`; Windows events are injected into the manager's agent event queue, because logtest skips the Windows XML conversion | Every push, in GitHub Actions (a real Wazuh manager container) |
| Integrations | ML features and verdicts are correct; Claude summaries are written back, deduplicated and never loop | `pytest tests` with a stubbed API client: no key, no network | Every push, in GitHub Actions |
| Live lab | Agents are healthy, the real attacks produce the real alerts | `scripts/verify-lab.sh --attack` runs both attack scripts, then queries the Wazuh indexer for every rule ID | After you deploy |

`verify-lab.sh` writes a dated report to `reports/verification-<timestamp>.md` with a PASS/FAIL row for each detection.
That report, plus the CI run, is the evidence that the lab works.

## Cost

Rough pay-as-you-go prices (check the [Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/)
for your region). The B2ms Wazuh server is about $0.08/h, the B2s Windows VM about $0.08/h with licence, and the
B1ms Ubuntu VM about $0.02/h, plus disks and three public IPs. That's roughly **$0.20 per hour while running**. The
VMs shut down at 23:00 every night, but **stopped VMs still bill for disks and IPs**, so run `terraform destroy`
when you're done for the week. You can rebuild in about 20 minutes.

## Setup

### 1. Prerequisites (one-time, on your PC)

1. Sign up for **Azure for Students** (free credit, no card) or another Azure subscription.
2. Install the tools:
   ```powershell
   winget install Hashicorp.Terraform Microsoft.AzureCLI
   ```
3. Log in, and note your subscription ID:
   ```powershell
   az login
   az account show --query id -o tsv
   ```
4. Create an SSH key for the lab:
   ```powershell
   ssh-keygen -t ed25519 -f $HOME\.ssh\soclab -N '""'
   ```

### 2. Deploy

```powershell
cd infra
copy terraform.tfvars.example terraform.tfvars   # then edit it: subscription, your IP, Windows password
terraform init
terraform apply
```

The Wazuh install runs for about 10–15 minutes after `apply` finishes. To follow it:
`ssh -i ~/.ssh/soclab labadmin@<wazuh_ip> tail -f /var/log/soc-lab-bootstrap.log`

> **vCPU quota:** the lab uses 5 vCPUs. If `apply` fails with a quota error, either request a quota increase for
> "Total Regional vCPUs" in the portal, or set `deploy_linux_endpoint = false` (you lose the Linux and Suricata
> detections).

### 3. Push detections and integrations

From **Git Bash**, in the repo folder:

```bash
export ANTHROPIC_API_KEY=sk-ant-...           # from console.anthropic.com
export MODEL_FILE=/c/path/to/thesis.joblib    # optional, see "Thesis model" below
bash scripts/push-content.sh
```

Open the dashboard at `https://<wazuh_ip>`. Your browser will warn about the self-signed certificate, which is
expected. Log in as `admin` with the password from `sudo cat /root/wazuh-passwords.txt` on the Wazuh server.
Check **Agents**: both endpoints should show as active.

### 4. Attack and verify

The one-command way, from Git Bash in the repo folder (needs `az login`):

```bash
bash scripts/verify-lab.sh --attack
```

This checks agent health, runs the rule tests on the server, runs the Linux attacks over SSH and the Windows attacks
through `az vm run-command`, waits for indexing, then prints a PASS/FAIL row for each detection and saves the report.

Or run the attacks by hand and check afterwards with `bash scripts/verify-lab.sh`:

- **Windows:** RDP to the Windows VM, copy `atomics/run-windows-atomics.ps1` to `C:\soc-lab\`, open an elevated
  PowerShell and run `powershell -ExecutionPolicy Bypass -File C:\soc-lab\run-windows-atomics.ps1`
- **Linux:** `ssh -i ~/.ssh/soclab labadmin@<linux_ip>`, then `bash run-linux-atomics.sh`

Then in the dashboard, filter **Threat Hunting** on `rule.groups: soc_lab`, fill in the **Fired?** column in
[`detections/DETECTIONS.md`](detections/DETECTIONS.md), and tune whatever didn't fire. Undo the tests with
`-Cleanup` / `--cleanup`.

### 5. Write up

Copy [`reports/IR-REPORT-TEMPLATE.md`](reports/IR-REPORT-TEMPLATE.md) to `reports/IR-2026-001.md` and fill it in from
the timeline CSVs, the alerts and the Claude summaries (`rule.id: 100150`).

### 6. Tear down

```powershell
terraform -chdir=infra destroy
```

## Thesis model

`integrations/ml-detector/model_adapter.py` is the only file to change:

1. Make `featurize()` build the same feature vector, in the same order, that the model was trained on. Suricata flow
   records give you ports, protocol, duration, and packet and byte counts in each direction.
2. Save the trained model (ideally a scikit-learn `Pipeline` that includes its scaler) with `joblib.dump`.
3. Pass it with `MODEL_FILE=... bash scripts/push-content.sh`.

With no model file, a demo IsolationForest learns "normal" from the first 300 flows and flags outliers, so the whole
pipeline can be shown working before the real model is wired in.

## Claude summariser

Every alert at level 10 or above goes to `custom-claude-summary.py`. It sends the alert to the Claude API (default
`claude-opus-5-5` at low effort, set by `CLAUDE_MODEL` / `CLAUDE_EFFORT` in `/var/ossec/etc/claude.env`) and gets back a
structured summary: headline, what happened, likely malicious or not, severity, and next steps. The summary is written
back into Wazuh as rule 100150.

Guardrails:
- The system prompt treats alert content as untrusted data, because command lines can contain attacker text.
- Each rule and agent pair is summarised at most once every 10 minutes, to keep API costs down.
- Summaries are level 3, so they never trigger another summary.
- The API key lives in a root-only file on the server and is never put in `ossec.conf`.

## Safety

Only run the attack scripts inside this lab. The NSG allows only your IP. Defender stays on, with an exclusion for
`C:\AtomicRedTeam` only. Never commit `terraform.tfvars`, which is git-ignored.
