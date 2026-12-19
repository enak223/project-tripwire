# 🪤 Project Tripwire

### SIEM Detection Rule Library — Wazuh · Sigma · MITRE ATT&CK · Atomic Red Team

> *"Every rule is a trap. Every trap is a story. Tripwire makes sure attackers tell it."*

[![Status](https://img.shields.io/badge/Status-Active%20Development-brightgreen?style=flat-square)](https://github.com/enak223)
[![Stack](https://img.shields.io/badge/Stack-Wazuh%20%7C%20Sigma%20%7C%20Atomic%20Red%20Team%20%7C%20MITRE%20ATT%26CK-blue?style=flat-square)](https://github.com/enak223)
[![Rules](https://img.shields.io/badge/Rules-10%20Validated-orange?style=flat-square)](https://github.com/enak223/project-tripwire/tree/main/rules)
[![License](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)](https://github.com/enak223/project-tripwire/blob/main/LICENSE)
[![Validate rules](https://github.com/enak223/project-tripwire/actions/workflows/validate-rules.yml/badge.svg)](https://github.com/enak223/project-tripwire/actions/workflows/validate-rules.yml)

---

## 📌 Overview

**Project Tripwire** is a curated detection rule library built for Wazuh SIEM, with every rule written in both native Wazuh XML format and portable Sigma format. Each rule is mapped to a specific MITRE ATT&CK technique, tested against real attack simulations using Atomic Red Team, and documented with the analyst context needed to act on an alert — not just receive one.

It answers three questions for every detection:

- **What are we detecting?** — A specific adversary behavior mapped to a MITRE ATT&CK technique, with the Wazuh rule and Sigma rule that catches it.
- **Does it actually work?** — Every rule has a documented Atomic Red Team test case executed in the homelab against live endpoints, with the resulting Wazuh alert as proof.
- **What do you do when it fires?** — Each rule ships with an analyst runbook: what the alert means, false positive context, triage steps, and escalation guidance.

Not a rule dump. A detection engineering portfolio.

📚 **Guides:** [how a rule is written](docs/RULE_WRITING.md) · [how levels are chosen](docs/WAZUH_RULE_LEVELS.md) · [how it is validated](docs/ART_TESTING.md) · [how the Sigma rule is compiled](docs/SIGMA_CONVERSION.md)

---

## ✅ Detection Coverage (v0.5 in progress — 19 techniques, updated 2026-12-18)

| Technique | Name | Tactic | Rule ID | Level | Time-to-Detect | Confidence | Status |
|-----------|------|--------|---------|-------|----------------|------------|--------|
| T1003.007 | OS Credential Dumping: /proc Filesystem | Credential Access | 101001 | 12 | ~0.4–1.5 s | 🟡 Medium | ✅ Validated |
| T1136.001 | Create Account: Local Account | Persistence | 101002 | 10 | ~1.2 s | 🟢 High | ✅ Validated |
| T1070.001 | Indicator Removal: Clear Windows Event Logs | Defense Evasion | 101030 / 101031 / 101032 | 12 / 10 | ≤ 0.06 s / ≤ 0.05 s / 0.7–1.0 s¹ | 🟢 High | ✅ Validated (Windows) |
| T1070.003 | Indicator Removal: Clear Command History | Defense Evasion | 101004 | 9 | ~0.5 s | 🟡 Medium | ✅ Validated (incl. negative test) |
| T1053.003 | Scheduled Task/Job: Cron | Execution / Persistence | 101005 | 10 | ~0.6 s | 🟢 High | ✅ Validated |
| T1110.001 | Brute Force: Password Guessing (SSH) | Credential Access | 101006 / 101007 | 14 | ~1 s | 🟢 High | ✅ Validated |
| T1543.002 | Create/Modify System Process: Systemd Service | Persistence | 101009 | 11 | ~0.9 s | 🟢 High | ✅ Validated |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence | 101021 | 10 | 0.9–1.0 s¹ | 🟡 Medium | ✅ Validated (Windows, Sysmon) |
| T1003.001 | OS Credential Dumping: LSASS Memory | Credential Access | 101025 / 101026 / 101027 / 101035 | 12 / 10 / 12 | 0.9–1.0 s / 1.0–1.1 s / 0.7–1.0 s¹ | 🟢 High / 🟡 Medium | ✅ Validated (Windows; 101025 real dump; 101035 logic-verified) |
| T1105 | Ingress Tool Transfer (certutil) | Command and Control | 101033 / 101034 | 12 | 0.85–5.6 s / 0.9–1.0 s¹ | 🟢 High² | ✅ Validated (Windows) |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Defense Evasion | 101010 / 101015 | 14 | ≤ 8 s / ~1.7 s | 🟢 High / 🟡 Medium | ✅ Validated |
| T1046 | Network Service Discovery | Discovery | 86601 + Suricata sid 1000101 | 10 | ~0.8 s | 🟡 Medium | ✅ Validated |
| T1082 | System Information Discovery | Discovery | 101014 | 5 | ~0.1 s | 🟡 Medium | ✅ Validated |
| T1548.003 | Abuse Elevation Control: Sudo and Sudo Caching | Privilege Escalation | 101011 | 3 | ~0.4 s | 🔴 Low | ✅ Validated (`sudo -l` gap) |
| T1021.004 | Remote Services: SSH | Lateral Movement | 101037 / 101036 | 7 / 14 | ~1 s | 🟡 Medium / 🟢 High | ✅ Validated (Linux; 101037 live, 101036 logic-verified) |
| T1560.001 | Archive via Utility | Collection | 101039 | 6 | ~1 s | 🟡 Medium | ✅ Validated (Linux; auditd execve) |
| T1048 | Exfiltration Over Alternative Protocol | Exfiltration | 101041 / 101042 | 7 / 8 | ~1 s | 🟡 Medium | ✅ Validated (Linux; scp + curl -T live) |
| T1190 | Exploit Public-Facing Application | Initial Access | 101043 | 10 | ~1 s | 🟡 Medium | ✅ Validated (Linux; Apache access log) |
| T1490 | Inhibit System Recovery | Impact | 101044 / 101045 | 13 | ~1 s | 🟢 High | ✅ Validated (Windows; vssadmin live) |

Time-to-detect is measured from the attack finishing to the Wazuh alert, on a single clock (both taken
on ubuntuai), with about ±0.6 s of noise. T1046 is measured from Suricata's detection to the Wazuh alert.
¹ Windows rules (measured 2026-12-06; T1105 101033 on 2026-12-07): the test was sent from ubuntuai over SSH and ubuntuai recorded the time just
before and just after it, so the alert time can be bracketed on one clock without using the Windows VM's own clock.
Each figure is the range *alert − end* to *alert − start*; "≤" means the alert arrived before the SSH command returned.
101033's range is wide because certutil waited about 4.7 s on DNS before returning (see ²).
² T1105: both rules fired live. Microsoft Defender blocks the certutil `-f` download on this host before a Sysmon event
is generated (`Trojan:Win32/Ceprolad.A`, a useful defense-in-depth finding), so the 101033 test (2026-12-07) set only that
threat ID to Allow and removed it right after. Details are in the technique's validation record.

**Confidence** (scored 2026-12-04 from each rule's validation record and false-positive history):
- 🟢 **High**: real captured alert, measured time-to-detect, and no open false-positive issue (or one fixed and re-tested).
- 🟡 **Medium**: detects reliably, but has known noise, a narrow scope, or was only re-tested against a stand-in.
- 🔴 **Low**: not re-tested since its last fix, or misses a variant documented in its own record.

The reason for each score is in the rule's `RUNBOOK.md`.

**Coverage matrix and heatmap:** [**🗺️ View the heatmap in ATT&CK Navigator**](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2Fenak223%2Fproject-tripwire%2Fmain%2Fcoverage%2Ftripwire_navigator_v20.json) (opens in one click, colored by
confidence). [`coverage/COVERAGE.md`](coverage/COVERAGE.md) lists every technique by tactic. Two Navigator layers are generated:
[`tripwire_navigator.json`](coverage/tripwire_navigator.json) uses ATT&CK v18.1, the IDs Tripwire and Wazuh 4.12 use, and
[`tripwire_navigator_v20.json`](coverage/tripwire_navigator_v20.json) uses the current ATT&CK, because the public Navigator only
offers the newest version (T1562.001 appears there as its replacement, T1685). All three files are generated from the `rules/`
folder and checked in CI, so they cannot drift from the rules.

*ID correction (2026-12-05):* the systemd-service rule was tagged T1543.003, which is ATT&CK's *Windows Service*. It is now
T1543.002 (Systemd Service). A new CI check compares every technique ID, name and tactic with MITRE's own ATT&CK data.

Full measurements and the fixes made during re-validation are in each rule's `validation/art_test.md`.

---

## 🏗️ Architecture
```
┌──────────────────────────────────────────────────────────────────────┐

│                       TRIPWIRE PIPELINE                              │

│                                                                      │

│  ┌──────────────┐      ┌──────────────┐      ┌──────────────────┐    │

│  │   SIMULATE   │────▶│    DETECT    │────▶│    VALIDATE      │     │

│  │              │      │              │      │                  │    │

│  │ Atomic Red   │      │ Wazuh Rules  │      │ Alert Confirmed  │    │

│  │ Team (ART)   │      │ Sigma Rules  │      │ Log Evidence     │    │

│  │ Kali Linux   │      │ Decoders     │      │ No False Neg.    │    │

│  └──────────────┘      └──────────────┘      └──────────────────┘    │

│                                                       │              │

│  ┌──────────────┐      ┌──────────────┐      ┌────────▼─────────┐    │

│  │   DOCUMENT   │◀────│     MAP      │◀────│    TUNE           │    │

│  │              │      │              │      │                  │    │

│  │ Analyst      │      │ MITRE ATT&CK │      │ Threshold Adj.   │    │

│  │ Runbook      │      │ Tactic/Tech  │      │ False Pos. Rate  │    │

│  │ Triage Guide │      │ Sub-technique│      │ Rule Confidence  │    │

│  └──────────────┘      └──────────────┘      └──────────────────┘    │

│                                                                      │

│         ┌─────────────────────────────────────────┐                  │

│         │         DETECTION COVERAGE MATRIX       │                  │

│         │   ATT&CK Navigator heatmap per phase    │                  │

│         │   Rule count by tactic · confidence     │                  │

│         └─────────────────────────────────────────┘                  │

└──────────────────────────────────────────────────────────────────────┘
```

**Rule Lifecycle:**
```
Atomic Red Team test selected (MITRE technique)

└──▶ Attack simulated on homelab endpoint (Kali / Windows 11 / Ubuntu)

└──▶ Wazuh ingests logs (Sysmon / Auditd / ossec agent)

└──▶ Custom Wazuh rule written → alert fires

└──▶ Sigma rule authored for portability

└──▶ MITRE ATT&CK technique mapped

└──▶ Analyst runbook documented

└──▶ Rule committed to library

```
---

## 🧰 Tech Stack

| Component | Tool | Role |
| --------- | ---- | ---- |
| **SIEM** | Wazuh 4.12 | Log ingestion, rule engine, alert correlation, active response |
| **Rule Standard** | Sigma + pySigma | Vendor-neutral rules, compiled to Splunk SPL and Elastic Lucene/EQL |
| **ATT&CK Framework** | MITRE ATT&CK v18.1 | Tactic/technique mapping for every rule (v18.1 matches Wazuh 4.12's built-in MITRE data) |
| **ATT&CK Visualization** | ATT&CK Navigator | Coverage heatmap generation per tactic |
| **Attack Simulation** | Atomic Red Team | Validated test cases per technique (T-codes) |
| **Windows Telemetry** | Sysmon (SwiftOnSecurity cfg) | Process creation, network, registry, file event logging |
| **Linux Telemetry** | Auditd | Syscall-level event logging on Ubuntu endpoints |
| **Attacker Platform** | Kali Linux | ART execution, manual attack simulation |
| **Network IDS** | Suricata 8 | T1046 scan detection on ubuntuai (`ens37`), eve.json shipped to Wazuh |
| **Log Visualization** | Wazuh Dashboard | Real-time alert review and rule tuning |
| **Scripting** | Python 3.10+ | Coverage matrix generation, ATT&CK Navigator JSON export |
| **Host OS** | Ubuntu 26.04 | Wazuh manager host (192.168.248.20 lab / 192.168.31.20 management) and Linux target (192.168.248.139) |
| **Virtualization** | VMware Workstation | Homelab multi-VM environment |

---

## ✨ Features

### 🪤 Detection Rule Library

- Native **Wazuh XML rules** deployable directly to `/var/ossec/etc/rules/`
- Companion **Sigma rules** for every detection, compiled to **Splunk SPL** and **Elastic** (Lucene and EQL) in [`sigma/compiled/`](sigma/compiled/),
  with field mappings for Linux auditd/syslog in `sigma/backends/` (see [`sigma/README.md`](sigma/README.md)); other SIEMs via `sigma-cli`
- Rules organized by MITRE ATT&CK tactic: Reconnaissance → Resource Development → Initial Access → Execution → Persistence → Privilege Escalation → Defense Evasion → Credential Access → Discovery → Lateral Movement → Collection → Exfiltration → Command & Control → Impact
- Rule severity levels aligned to Wazuh's 1-15 scale with documented rationale
- Each rule targets a specific log source: Sysmon (Windows), Auditd (Linux), or Wazuh agent (both)

### 🧪 Atomic Red Team Validation

- Every rule in the library has at least one documented Atomic Red Team test case
- Tests executed live in the homelab against real endpoints — not mocked
- Validation record includes: ART test ID, command executed, expected log artifact, Wazuh rule fired, alert level, time-to-detect
- Time-to-detect measured on a single clock (attack and alert timestamps both taken on the Wazuh host) — see the coverage table above
- False negative testing: rules are tuned until detection is confirmed before committing
- False positive testing where it matters: T1070.003 is proven silent on normal shell exits (history append), not just loud on a wipe
- Periodic re-validation: the 2026-12-02 pass found and fixed five detections that had silently stopped working

### 🗺️ MITRE ATT&CK Coverage Matrix

- ATT&CK Navigator JSON heatmap generated from the rule library — shows exactly which techniques are covered
- Coverage tracked by tactic phase, technique, and sub-technique
- Confidence scoring per rule: High / Medium / Low based on validation results and false positive rate (see the Confidence column in the coverage table)
- Generated by `scripts/generate_navigator.py` into `coverage/tripwire_navigator.json` (v18.1) and `tripwire_navigator_v20.json` (current ATT&CK, retired IDs mapped from MITRE's revoked-by data); `scripts/coverage_report.py` writes the
  markdown matrix `coverage/COVERAGE.md`. Both read the same catalog (`scripts/tripwire_catalog.py`): technique IDs from the
  folders, rules and levels from `wazuh_rule.xml`, confidence from each `RUNBOOK.md`
- Mapped to **ATT&CK v18.1**. v19 (April 2026) split Defense Evasion into *Stealth* and *Defense Impairment* and revoked
  T1562.001 (now T1685); Wazuh 4.12's built-in MITRE data still uses the v18 IDs, so the library stays on v18.1 until a
  planned migration

### 📋 Analyst Runbooks

- Every rule ships with a markdown runbook in `rules/<tactic>/<technique>/RUNBOOK.md`
- Runbook structure: Alert Summary → What Triggered It → False Positive Scenarios → Triage Steps → Escalation Criteria → References
- Written for a Tier 1 SOC analyst — actionable within 5 minutes of alert receipt

### 🔧 Wazuh Decoder Library

- **auditd (`wazuh/decoders/0040-auditd_decoders.xml`)**: a patched copy of Wazuh 4.12.0's auditd decoders that backports the
  4.14.0 fix for `audit.exe` (and `audit.command`) being cut at the first `-` or `.` in a path. Only the three SYSCALL regexes
  differ from 4.12.0; the stock file is skipped with `<decoder_exclude>` in `ossec.conf`, following Wazuh's documented
  copy-exclude-edit process. Remove both when the manager moves to 4.14+. Verified with `wazuh-logtest` on real events: every
  auditd-based Tripwire rule still fires (101001, 101004, 101009, 101014 and the 101018/101020 tuning children), and
  `exe="/usr/libexec/ptyxis-agent"` now decodes in full instead of as `/usr/libexec/ptyxis`
- **sshd-session (`wazuh/decoders/tripwire_decoders.xml`)**: maps Ubuntu's split SSH daemon (`sshd-session`) onto the stock sshd decoders
- **Sysmon needs no custom decoder**: Wazuh decodes Windows event logs, Sysmon included, with a built-in EventChannel decoder
  (compiled into Wazuh, so it cannot take child decoders) into `win.eventdata.*` fields. Windows detections are written as rules on
  those fields, under Wazuh's stock Sysmon rules
- Decoders are loaded by Wazuh's own config test in CI on every push (see Continuous Validation below)

### ✅ Continuous Validation (CI)

- GitHub Actions workflow (`.github/workflows/validate-rules.yml`) runs on every push or pull request that touches the rules
- **Static checks** (`scripts/validate_rules.py`): well-formed XML, unique rule IDs inside the reserved 101000–101999 range,
  outer group names ending in a comma, each per-technique `wazuh_rule.xml` identical to the master `wazuh/tripwire_rules.xml`,
  valid `alert_sample.json` and `sigma_rule.yml` in every technique folder
- **Wazuh config test**: installs Wazuh manager 4.12.0, loads the rules and decoders, and runs `wazuh-analysisd -t`, the same
  check run on the live manager before every restart
- **ATT&CK check** (`scripts/check_attack_ids.py`): downloads MITRE's ATT&CK v18.1 STIX data and checks that every technique
  ID exists and is not revoked, that ATT&CK's name for it appears in the runbook title, that the folder's tactic is one of
  the technique's tactics, and that every rule is tagged with its folder's technique ID.
  It also checks the current ATT&CK release: every technique must still exist there, or be mapped to the replacement
  MITRE lists in its revoked-by data
- **Sigma** (`scripts/compile_sigma.py`): validates every Sigma rule with pySigma's own validators (ATT&CK tags checked
  against v18.1) and fails if the compiled Splunk/Elastic queries in `sigma/compiled/` are out of date
- **Coverage freshness**: regenerates `coverage/` and fails if the committed files are out of date
- Catches the classes of bugs found by hand in December 2026: a missing group comma, per-rule copies drifting from the
  master file, a stale alert sample naming the wrong rule, and a wrong ATT&CK ID (T1543.003 vs T1543.002)

---

## 📁 Project Structure
```
project-tripwire/
├── README.md
├── LICENSE
├── CASE_STUDY_butter.md                       # Persistence-artifact investigation (being revised)
├── .gitignore
│
├── .github/workflows/
│   └── validate-rules.yml                     # CI: static checks + Wazuh 4.12 config test
│
├── scripts/
│   ├── validate_rules.py                      # Static ruleset checks (run by CI, or locally)
│   ├── check_attack_ids.py                    # Technique IDs/names/tactics vs MITRE ATT&CK data (v18.1 + current)
│   ├── tripwire_catalog.py                    # Reads rules/ into one catalog for the generators
│   ├── generate_navigator.py                  # Writes both Navigator layers in coverage/
│   ├── coverage_report.py                     # Writes coverage/COVERAGE.md
│   └── compile_sigma.py                       # Validates Sigma rules, writes sigma/compiled/
│
├── coverage/
│   ├── tripwire_navigator.json                # ATT&CK Navigator layer (generated)
│   ├── tripwire_navigator_v20.json            # Same layer on current ATT&CK, for the public Navigator
│   └── COVERAGE.md                            # Coverage matrix by tactic (generated)
│
├── docs/                                     # Guides: rule writing, rule levels, ART testing, Sigma
│   ├── README.md
│   ├── RULE_WRITING.md
│   ├── WAZUH_RULE_LEVELS.md
│   ├── ART_TESTING.md
│   └── SIGMA_CONVERSION.md
│
├── sigma/
│   ├── README.md                              # How the Sigma rules are compiled
│   ├── backends/                              # Field mappings: Splunk add-ons, Elastic ECS (Filebeat, Sysmon)
│   └── compiled/                              # splunk/*.spl, elastic-lucene/*.lucene, elastic-eql/*.eql (generated)
│
├── rules/                                     # 19 techniques · 12 tactics · ART-validated
│   ├── command-and-control/
│   │   └── T1105-ingress-tool-transfer/       # Windows (certutil download, Sysmon event 1)
│   ├── credential-access/
│   │   ├── T1003.001-lsass-memory/            # Windows (Sysmon events 1 + 11)
│   │   ├── T1003.007-proc-filesystem/
│   │   └── T1110.001-brute-force/
│   ├── defense-evasion/
│   │   ├── T1070.001-clear-event-logs/        # Windows (events 1102 / 104 / Sysmon 1)
│   │   ├── T1070.003-clear-history/
│   │   └── T1562.001-disable-security-tools/
│   ├── discovery/
│   │   ├── T1046-network-scan/
│   │   └── T1082-system-info/
│   ├── execution/
│   │   └── T1053.003-cron-job/
│   ├── persistence/
│   │   ├── T1136.001-local-account/
│   │   ├── T1543.002-systemd-service/
│   │   └── T1547.001-registry-run-keys/       # Windows (Sysmon event 13)
│   └── privilege-escalation/
│       └── T1548.003-sudo-caching/
│
│   Each technique folder contains:
│       ├── wazuh_rule.xml                     # Wazuh detection rule
│       ├── sigma_rule.yml                     # Portable Sigma companion rule
│       ├── RUNBOOK.md                         # Analyst triage runbook
│       └── validation/
│           ├── art_test.md                    # Atomic Red Team test record
│           └── alert_sample.json              # Captured Wazuh alert
│
├── wazuh/
│   ├── decoders/
│   │   ├── tripwire_decoders.xml              # sshd-session → sshd
│   │   └── 0040-auditd_decoders.xml           # Wazuh 4.12 auditd decoders + 4.14 exe/comm fix (GPLv2, Wazuh Inc.)
│   └── tripwire_rules.xml                     # Master Wazuh rule file (all techniques)
│
├── auditd/
│   └── audit.rules                            # Validated auditd rules for ubuntu-webserver
│
└── suricata/
    └── tripwire_local.rules                   # T1046 SYN-burst rule (sid 1000101) for ubuntuai
```

---

## ⚙️ Setup & Installation

### Prerequisites

Wazuh 4.12 manager running on the ubuntuai VM: 192.168.248.20 on the lab network (`ens37`), 192.168.31.20 on the management network (`ens33`)
Wazuh agents enrolled on Windows 11 (192.168.248.129, DHCP) and Ubuntu Web Server (192.168.248.139). The web server's agent reports to the manager over the management network (192.168.31.20:1514), so agent traffic stays off the lab network Suricata monitors
Sysmon installed on Windows 11 with SwiftOnSecurity config
Auditd running on Ubuntu endpoints
Suricata on ubuntuai (192.168.248.20) monitoring ens37, with eve.json read by the local Wazuh agent
Kali Linux (192.168.248.130) for Atomic Red Team execution
Python 3.10+
sigma-cli (for Sigma rule conversion)


### 1. Clone the Repository

```bash
git clone https://github.com/enak223/project-tripwire.git
cd project-tripwire
```

### 2. Register Tripwire Audit Keys in Wazuh CDB List

```bash
# Run on ubuntuai (192.168.248.20) — inside Wazuh Docker container
sudo docker exec single-node-wazuh.manager-1 bash -c "
echo tripwire_proc_cred:write >> /var/ossec/etc/lists/audit-keys
echo tripwire_account_create:write >> /var/ossec/etc/lists/audit-keys
echo tripwire_clear_history:write >> /var/ossec/etc/lists/audit-keys
echo tripwire_cron:write >> /var/ossec/etc/lists/audit-keys
"
```

### 3. Deploy Wazuh Detection Rules

```bash
# Run on ubuntuai (192.168.248.20)
sudo docker cp wazuh/tripwire_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/tripwire_rules.xml
sudo docker exec single-node-wazuh.manager-1 chmod 664 /var/ossec/etc/rules/tripwire_rules.xml
# Decoders: sshd-session mapping, plus the patched auditd decoders (Wazuh 4.12 only; skip on 4.14+)
sudo docker cp wazuh/decoders/tripwire_decoders.xml single-node-wazuh.manager-1:/var/ossec/etc/decoders/
sudo docker cp wazuh/decoders/0040-auditd_decoders.xml single-node-wazuh.manager-1:/var/ossec/etc/decoders/
sudo docker exec single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/decoders/0040-auditd_decoders.xml
# ...and in ossec.conf (host config/wazuh_cluster/wazuh_manager.conf and the live /var/ossec/etc/ossec.conf), after
# <decoder_dir>ruleset/decoders</decoder_dir> add:
#   <decoder_exclude>ruleset/decoders/0040-auditd_decoders.xml</decoder_exclude>
# Test the config first; restart only if it passes (a bad rules file stops the manager loading rules)
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t && \
  sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

### 4. Deploy Auditd Rules on Linux Endpoints

```bash
# Run on ubuntu-webserver (192.168.248.139)
sudo cp auditd/audit.rules /etc/audit/rules.d/tripwire.rules
sudo augenrules --load
sudo auditctl -l | grep -c tripwire        # expect 19
```

### 5. Deploy the Suricata Rule (T1046)

```bash
# Run on ubuntuai (192.168.248.20)
sudo install -d -o root -g suricata -m 750 /etc/suricata/rules
sudo install -o root -g suricata -m 640 suricata/tripwire_local.rules /etc/suricata/rules/
# Add "  - /etc/suricata/rules/tripwire_local.rules" under rule-files: in /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml && sudo systemctl restart suricata
```

### 6. Validate (and Clean Up)

```bash
# Run on ubuntu-webserver (192.168.248.139)

# T1003.007
sudo cat /proc/1/environ > /dev/null

# T1136.001
sudo useradd tripwire-test && sudo userdel tripwire-test

# T1070.003
cat /dev/null > ~/.bash_history

# T1053.003 — then remove the test job
(crontab -l 2>/dev/null; echo "* * * * * echo tripwire") | crontab -
crontab -l | grep -v 'echo tripwire' | crontab -
```

```bash
# T1046 — run on Kali (192.168.248.130); needs 20+ ports to cross the threshold
sudo nmap -n -sS -T4 192.168.248.139
```

```bash
# Confirm alerts fired — run on ubuntuai (192.168.248.20)
sudo docker exec single-node-wazuh.manager-1 grep -E '"id":"(101001|101002|101004|101005|86601)"' /var/ossec/logs/alerts/alerts.json | tail -5
```

Always run each test's cleanup. Leftover test persistence is indistinguishable from the real thing —
the 2026-12-02 re-validation found Atomic Red Team cron and account artifacts that had been left in
place for months.

---

## 🔧 Engineering Notes

### Wazuh 4.12 Known Bug — audit.exe Truncation (backported fix)
Wazuh 4.12's auditd decoder matches `exe=\p(\S+)\p`, and `\p` (punctuation) includes `-` and `.`, so `audit.exe` stops at
the first one: `/usr/libexec/ptyxis-agent` decodes as `/usr/libexec/ptyxis`, and the real 101020 event from
`/usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator` was recorded as `/usr/lib/systemd/user`.
Fixed upstream in 4.14.0 (https://github.com/wazuh/wazuh/issues/18477, PR #30612). Tripwire backports that fix with a patched
copy of the decoder file (see the Decoder Library above). A first attempt, an extra sibling decoder in a custom file, loaded
cleanly but never ran: a stock decoder chain does not continue into decoders defined in another file, which `wazuh-logtest`
showed immediately. Rules still prefer `audit.command` where a short name is enough.

### Wazuh CDB List Requirement
Custom auditd keys must be registered in `/var/ossec/etc/lists/audit-keys` on the
Wazuh manager for proper event routing. Without this, auditd events with custom
keys may not match rules correctly. See Setup Step 2 above.

### False Positive Tuning — Desktop Environment Noise
ubuntu-webserver runs a full GNOME desktop, which generates background activity
from processes like `gvfsd-metadata`, `ptyxis-agent`, and `gsd-housekeeping`.
Detection rules are tuned to minimize noise:
- T1003.007: Auditd rule scoped to `/proc/1/environ` and to logged-in users (`auid>=1000`), which removed a
  burst of level-12 alerts every time the Wazuh agent restarted (its `wazuh-control` script runs `ps -p`, and
  `ps` reads `/proc/1/environ`; 750 alerts in one burst on Dec 2). Level-3 child rules then handle what is left:
  101020 for denied reads (EACCES) by desktop session processes, and 101018/101019 as a backstop for agent
  reads with no login session. `ps` is not excluded by name, because `ps eww -p 1` is the technique itself
- T1070.003: Auditd watch scoped to .bash_history files only (not all of /home); bash appending or chowning
  the file on shell exit is silenced by rule 101016 based on the open flags, not the process name
- T1136.001 and T1053.003: Clean detections via syslog/journald with no FP noise

### Rule Evaluation Order — First Match Wins
Custom rules chain from built-in rules normally with `<if_sid>`. What bites is sibling order: Wazuh tries a
parent's children in order and stops at the first match, and built-in children load first. Stock rule 5407
("Successful sudo executed") matches every sudo, so a custom child of 5400 never ran. Tripwire's sudo rules
are therefore children of stock 5402, with the specific rule (101015) ordered before the general one (101011).

### Rule Group Names Need a Trailing Comma
Wazuh joins the outer `<group name="…">` and each rule's inner `<group>` as plain text. Tripwire's outer
`<group name="tripwire">` had no trailing comma, so every alert carried the group `tripwiretripwire` (and
Suricata rule 101012 got `tripwireids`), and a dashboard filter on `rule.groups: tripwire` matched nothing.
Fixed 2026-12-04 the way the stock ruleset does it: `<group name="tripwire,">` outside, and inner lists like
`credential_access,brute_force,` with a trailing comma. Confirmed with `wazuh-logtest`:
`groups: ['tripwire', 'credential_access', 'proc_filesystem']`.

### OS_Regex Is Not Regex
Wazuh's legacy `<regex>` (OS_Regex) has no alternation inside groups, `.` is a literal dot (`\.` is any
character), and `*`/`+` only follow backslash classes. `<match>` is a plain string match. Rules that need
`(stop|disable|mask)` or `.*` use `<regex type="pcre2">`. Test with `wazuh-analysisd -t` before restarting.

### if_matched_sid Needs a Time Window
`<if_matched_sid>` and `<same_source_ip />` only work together with `frequency`/`timeframe`. To raise the
severity of a stock frequency rule (5712, 5763), use a plain `<if_sid>` child, which fires on the same event.

### T1046 — Why Stock Signatures Missed Scans
ET 2024364 (Nmap user-agent) needs an HTTP service on the target and a default NSE user-agent. ET 2009582
(`NMAP -sS window 1024`) is disabled by default and only matches `$EXTERNAL_NET` sources, so it can never
fire for an attacker inside `HOME_NET`. Tripwire uses a behavioral local rule instead: 20+ bare SYNs from
one source to `$HOME_NET` within 10 s (`suricata/tripwire_local.rules`).

### The Sigma Rules Had Never Been Run Through Sigma Tools
Compiling the Sigma rules (2026-12-05) showed they had only ever been written, not converted: 8 of 10 had
rule IDs that were not UUIDs (`e1f7g5h4-…`), which pySigma rejects outright; T1110.001 used the deprecated
`| count() by` aggregation, now rewritten as a Sigma correlation rule; T1053.003 defined keywords it never
used in its condition; and tactic tags used underscores instead of hyphens. CI now validates and compiles
them on every push, so a Sigma rule that does not parse can no longer sit in the repo unnoticed.

### Package Upgrades Can Silently Break Detections
A Suricata package upgrade reset the capture interface to `eth0`, and Suricata crash-looped for months
while systemd reported it as active. After any upgrade, check `suricata.log`, not just `systemctl status`.
Ubuntu 26.04 also ships Rust coreutils and sudo-rs; both still produce the fields Tripwire relies on.

---

## 🏠 Homelab Environment
```
┌──────────────────────────────────────────────────────────────┐

│            TRIPWIRE HOMELAB — VMware Workstation             │

│                                                              │

│  Lab network:        192.168.248.0/24 (ens37)                │

│  Management network: 192.168.31.0/24  (ens33)                │

│                                                              │

│  ┌──────────────────────────────────────────────────────┐    │

│  │  VM 1: ubuntuai — Wazuh Manager + Rule Engine        │    │

│  │  IP: 192.168.248.20 (lab), 192.168.31.20 (mgmt)      │    │

│  │  Role: Wazuh 4.12, custom rules, decoders, coverage  │    │

│  │        scripts, ATT&CK Navigator JSON generation     │    │

│  └──────────────────────────────────────────────────────┘    │

│                                                              │

│  ┌──────────────────────────────────────────────────────┐    │

│  │  VM 2: ubuntu-webserver — Linux Detection Target     │    │

│  │  IP: 192.168.248.139 (lab), 192.168.31.133 (mgmt)    │    │

│  │  Role: Wazuh agent, Auditd telemetry, ART target     │    │

│  └──────────────────────────────────────────────────────┘    │

│                                                              │

│  ┌──────────────────────────────────────────────────────┐    │

│  │  VM 3: Kali Linux — Attack Simulation                │    │

│  │  IP: 192.168.248.130                                 │    │

│  │  Role: Atomic Red Team execution, manual TTPs        │    │

│  └──────────────────────────────────────────────────────┘    │

│                                                              │

│  ┌──────────────────────────────────────────────────────┐    │

│  │  VM 4: Windows 11 — Windows Detection Target         │    │

│  │  IP: 192.168.248.129 (DHCP)                          │    │

│  │  Role: Wazuh agent, Sysmon telemetry, ART target     │    │

│  └──────────────────────────────────────────────────────┘    │

└──────────────────────────────────────────────────────────────┘
```


### Timekeeping caveat
The Windows 11 host (AMD Ryzen 7 7800X3D) runs Virtualization-Based Security, so VMware Workstation runs every VM
in its user-level monitor mode on top of Hyper-V (`Monitor Mode: ULM` in each `vmware.log`, checked 2026-12-05).
In this mode the Linux guests' clocks run about 6.8% fast: VMware reports the timer (TSC) at 4,199.9 MHz, and chrony
corrects the difference continuously (67,750 ppm on ubuntuai). The guests still use the `tsc` clocksource and chrony
keeps them close to NTP (6 µs off when checked), so time-to-detect figures are taken on a single clock (ubuntuai) and carry
about ±0.6 s of noise. VMware Tools periodic time sync is also enabled on ubuntuai and ubuntu-webserver, and it is **needed**: on 2026-12-06
it was turned off on both, and within minutes the clocks fell 3–15 s behind NTP, chrony rejected every source, and
ubuntu-webserver lost its NTS session. In ULM mode the guest timer rate is not steady, so chrony's fixed frequency
correction alone cannot keep up; Tools sync was turned back on and chrony restarted. A test run during that
window recorded an end time earlier than its start (the clock stepped backwards) and was discarded.
Turning off VBS would likely fix the rate, but it removes host protections (Memory Integrity, Credential Guard),
so the lab keeps VBS on and documents the drift.

---

## 🔐 Security Notes

- Rule IDs in the `101000-101999` range are reserved for Tripwire — no conflict with Wazuh defaults, or GhostNet (100600-100699).
- No credentials, API keys, or host-identifying data committed to the repository.
- Atomic Red Team tests are run only on owned homelab VMs — never against external or production systems.
- Suricata local rules use SIDs in the local range (`1000101`) to avoid clashes with Emerging Threats.
- Sigma rules are marked `status: test` until validated against live telemetry.
- **Authorized use only.** All detection content must only be deployed on systems you own or have explicit written authorization to monitor.

---

## 🗺️ Roadmap

| Phase | Feature | Status |
| ----- | ------- | ------ |
| v0.1 | Repo scaffold + folder structure | ✅ Complete |
| v0.1 | Wazuh manager ready + agents enrolled (Win11 + Ubuntu) | ✅ Complete |
| v0.1 | Sysmon deployed on Windows 11 | ✅ Complete |
| v0.1 | Auditd configured on Ubuntu endpoints | ✅ Complete |
| v0.2 | 4 seed rules — T1003.007, T1136.001, T1070.003, T1053.003 | ✅ Complete |
| v0.2 | Sigma companion rules for all 4 seed techniques | ✅ Complete |
| v0.2 | Analyst runbooks for all 4 seed techniques | ✅ Complete |
| v0.2 | ART validation records for all 4 seed techniques | ✅ Complete |
| v0.2 | Wazuh CDB list updated with custom Tripwire keys | ✅ Complete |
| v0.3 | 10 rules across 6 tactics — all ART validated | ✅ Complete |
| v0.3.1 | Re-validation: time-to-detect for all 10 rules; 5 broken detections fixed; Suricata restored | ✅ Complete |
| v0.4 | Real captured alert samples for every rule; cleanup step in every validation record | ✅ Complete |
| v0.4 | ATT&CK Navigator heatmap (auto-generated) | ✅ Complete |
| v0.5 | 25 rules across all 14 ATT&CK Enterprise tactics | 🔲 Planned |
| v0.5 | Windows detections on Sysmon, batch 1: T1547.001 ✅ · T1003.001 ✅ · T1070.001 ✅ · T1105 ✅ | ✅ Complete |
| v0.5 | Coverage matrix markdown report | ✅ Complete |
| v1.0 | Sigma → Splunk SPL conversion pipeline | ✅ Complete |
| v1.0 | Sigma → Elastic EQL conversion pipeline (plus Lucene) | ✅ Complete |
| v1.1 | Tripwire + GhostNet unified alert dashboard | ✅ Complete — [`dashboards/`](dashboards/) |
| v1.2 | CI pipeline — auto-validate rule XML on push | ✅ Complete |
| v1.3 | Migrate mapping to ATT&CK v19+ (Stealth / Defense Impairment, T1562.001 → T1685) once Wazuh's MITRE data supports it | 🟡 Ready — one-command migration in place ([`scripts/migrate_attack_version.py`](scripts/migrate_attack_version.py), [guide](docs/ATTACK_V19_MIGRATION.md)); gated on Wazuh shipping v19+ MITRE data |

---

## 🔗 Related Projects

| Project | Description | Link |
| ------- | ----------- | ---- |
| **Project GhostNet** | Passive network baselining & anomaly detection — Zeek · Suricata · Wazuh | [github.com/enak223/project-ghostnet](https://github.com/enak223/project-ghostnet) |
| **CVETriage** | Automated CVE detection & AI triage — Nmap · NVD API (CPE matching) · Claude | [github.com/enak223/cvetriage](https://github.com/enak223/cvetriage) |
| **Project Huntsman** | AI threat hunter agent — Wazuh · n8n · LLM benchmarking | [github.com/enak223/huntsman](https://github.com/enak223/huntsman) |

---

## 👤 Author

**Eliezer Fuentes** — Cybersecurity Professional

Detection Engineering | Threat Hunting | SOC Automation | Vulnerability Management

[![GitHub](https://img.shields.io/badge/GitHub-enak223-181717?style=flat&logo=github)](https://github.com/enak223)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-eliezerfuentes-0A66C2?style=flat&logo=linkedin)](https://www.linkedin.com/in/eliezerfuentes/)

---

> *Set the trap. Know the trigger. Never miss.*

---

## Bonus Case Study: Persistence Artifacts on ubuntu-webserver

An investigation of a root-group account (`butter`), anti-forensics in `/root` and, later, a root cron job
running `/tmp/evil.sh`. The artifacts were traced to Atomic Red Team test defaults whose cleanup had never
been run. See [`CASE_STUDY_butter.md`](CASE_STUDY_butter.md) (being revised to reflect this attribution).
