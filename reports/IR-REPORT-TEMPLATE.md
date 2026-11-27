# Incident report: IR-2026-001 &lt;short title&gt;

| | |
|---|---|
| **Status** | Closed / Contained / Open |
| **Severity** | Low / Medium / High / Critical |
| **Detected** | YYYY-MM-DD HH:MM UTC by rule &lt;id&gt; |
| **Contained** | YYYY-MM-DD HH:MM UTC |
| **Analyst** | &lt;your name&gt; |
| **Affected assets** | win-endpoint (10.10.1.30), linux-endpoint (10.10.1.20) |

> Lab exercise: the activity below was simulated with Atomic Red Team in an isolated Azure lab.

## 1. Executive summary
Three or four sentences a manager can read: what happened, how it was found, what the impact was, and whether it is
resolved.

## 2. Detection
How the first alert came in (rule, level, what the Claude summary said), and how long it took from the first malicious
action to the first alert (time to detect).

## 3. Timeline (UTC)
Build this from `C:\soc-lab\attack-timeline.csv`, `/var/log/soc-lab-attack-timeline.csv` and the Wazuh alerts.

| Time | Host | Event | Source | ATT&CK |
|---|---|---|---|---|
| HH:MM:SS | win-endpoint | Discovery burst: whoami, net user, systeminfo | Wazuh 100107 | T1087.001 |
| HH:MM:SS | win-endpoint | Run key persistence added | Wazuh 100105 | T1547.001 |
| HH:MM:SS | win-endpoint | LSASS memory dump attempted (Defender blocked? y/n) | Wazuh 100102 | T1003.001 |
| ... | | | | |

## 4. Indicators of compromise

| Type | Value | Context |
|---|---|---|
| File | `C:\AtomicRedTeam\lsass.dmp` | LSASS dump output |
| Registry | `HKCU\...\CurrentVersion\Run\SocLab` | Persistence |
| Account | `soclab-atk` | Created on both endpoints |
| Scheduled task | `SocLabTask` | Persistence |
| File | `/etc/sudoers.d/soclab` | Privilege escalation |
| Network | 10.10.1.30 → 10.10.1.20, 100+ ports | Internal scan |

## 5. Analysis
Walk through the attack chain in ATT&CK order (Discovery → Persistence → Credential Access → Impact). For each step,
give the evidence (paste the key fields of the alert or a dashboard screenshot) and what it means.

## 6. Containment, eradication, recovery
- **Containment:** e.g. isolate win-endpoint (NSG deny-all, or Wazuh active response), disable `soclab-atk`.
- **Eradication:** remove the Run key, task, sudoers drop-in and cron line; reset credentials that were in LSASS.
- **Recovery:** confirm with `run-*-atomics --cleanup`, re-scan, and watch for the same rules firing again for 24 h.

## 7. Detection gaps and lessons learned
What didn't fire, or fired late, and the rule change you made (link the commit). This section is the one interviewers
ask about most.

## 8. Appendix
The exact Atomic tests run, rule IDs, and the raw alert JSON for the three most important alerts.
