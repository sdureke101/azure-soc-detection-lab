# Detection catalogue

Rules live in [`wazuh/rules/local_rules.xml`](../wazuh/rules/local_rules.xml). Fill in the **Fired?** column after each
test run. A detection that does not fire is a finding too: write down why (missing telemetry, a rule that was too
narrow, Defender blocking the test) and what you changed.

| Rule | Lvl | ATT&CK | Detection | Telemetry | Test that triggers it | Fired? |
|---|---|---|---|---|---|---|
| 100101 | 12 | T1003.001 | Non-system process opens a handle to LSASS | Sysmon 10 | ART T1003.001 comsvcs MiniDump | |
| 100102 | 14 | T1003.001 | `comsvcs.dll MiniDump` on the command line | Sysmon 1 | ART T1003.001 comsvcs MiniDump | |
| 100103 | 10 | T1059.001 | PowerShell with `-EncodedCommand` (any abbreviation) | Sysmon 1 | Encoded PowerShell emulation | |
| 100104 | 10 | T1053.005 | `schtasks /create` | Sysmon 1 | ART T1053.005 | |
| 100105 / 100111 | 10 | T1547.001 | Value set under `...\CurrentVersion\Run*` (100111 when built-in rule 92302 claims the event) | Sysmon 13 | ART T1547.001 Reg Key Run | |
| 100107 | 10 | T1033, T1087.001, T1082 | 5+ discovery commands on one host in 2 min (correlates 100106) | Sysmon 1 | Discovery burst emulation | |
| 100108 | 13 | T1490 | Shadow copy / backup catalog deletion | Sysmon 1 | ART T1490 vssadmin | |
| 100109 | 10 | T1105 | `certutil` used as a downloader | Sysmon 1 | ART T1105 certutil urlcache | |
| 100110 | 10 | T1136.001 | `net user ... /add` | Sysmon 1 | ART T1136.001 | |
| 100120 | 10 | T1136.001 | Write to `/etc/passwd`, `/etc/shadow`, `/etc/group` | auditd watch | `useradd` | |
| 100121 | 12 | T1548.003 | Write to `/etc/sudoers` or `/etc/sudoers.d/*` | auditd watch | sudoers drop-in | |
| 100122 | 10 | T1053.003 | Write to crontab / cron.d / spool | auditd watch | `/etc/crontab` append | |
| 100123 | 12 | T1098.004 | Write under `/root/.ssh/` | auditd watch | Comment line appended to root `authorized_keys` | |
| 100124 | 10 | T1059.004 | `nc`/`ncat`/`socat` executed | auditd execve | netcat listener | |
| 100125 | 13 | T1059.004 | `/dev/tcp/` reverse shell in arguments | auditd execve | bash reverse shell | |
| 100130 | 10 | T1046 | Suricata scan signature, or the lab's SYN-threshold rule | Suricata | Port scan from Windows VM | |
| 100140 | 12 | T1204.002 | Thesis ML model classifies a process from a writable dir as malware by its syscalls | strace + thesis RandomForest | Dropped binary scanning from `/tmp` (IoT bot emulation) | |

Every rule also has sample-event tests in [`tests/logtest/cases.py`](../tests/logtest/cases.py), and most have a
benign look-alike that must not fire. They run on every push (see the README's "How it's tested").

## Known gaps and tuning notes

- **Backslashes:** Wazuh stores Windows field values with every backslash doubled (`HKU\\S-1-5-...\\SOFTWARE\\...`).
  The Run-key rules matched path parts separated by a single backslash, so they could never fire, in CI or in the
  live lab. Path separators now match one or more backslashes. Rules that only check `\name.exe` at the end of a
  path still matched, which is why only the Run-key rule failed.

- **100105** never fired in CI: Wazuh's built-in Run-key rule 92302 claims those Sysmon events first, and a
  sibling rule never sees an event another rule already took. **100111** hangs off 92302 instead, so the lab's
  detection still fires. Checking whether a built-in rule overlaps yours is a standard step when writing Wazuh rules.

- **100125** originally matched only the plain text `/dev/tcp/`. auditd hex-encodes any argument containing
  spaces, so a real reverse shell would never have matched. Writing the test case exposed this, and the rule now
  also matches the hex form.

- **100101** will also fire for some legitimate security or backup tools. Add each one you see to the `sourceImage`
  exclusion with a comment saying why. Don't widen the exclusion with wildcards.
- **100103** misses obfuscation such as `-e^nc` or the `/` parameter prefix. That's a good "next iteration" to write up.
- **100124** is noisy wherever admins really use netcat. In production you'd scope it to web-server or service accounts.
- The Linux rules depend on Wazuh's built-in auditd groups (`audit_watch_write`, `audit_command`). If one doesn't
  fire, test the raw event with `sudo /var/ossec/bin/wazuh-logtest` on the server and check which rule and group it
  matched.
