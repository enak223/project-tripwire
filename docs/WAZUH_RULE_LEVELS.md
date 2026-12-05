# Wazuh Rule Levels in Tripwire

Wazuh levels run from 0 to 15. The level decides whether an alert is written at all, how it is
prioritized on the dashboard, and, in this lab, whether CASEFILE sends it to AI triage and DFIR-IRIS
(level **9 and above**). Pick the level from what the event *means*, not from how bad the technique sounds.

## Wazuh's scale (summarized from the Wazuh rules classification docs)

| Level | Meaning in Wazuh's scale |
|---|---|
| 0 | Ignored: no alert; used to silence known noise |
| 1–2 | Very low relevance; routine system messages |
| 3 | Successful or authorized activity (a login, allowed traffic) |
| 4 | Minor system errors (configuration, unused software) |
| 5 | Errors caused by a user (a mistyped password, a denied action) |
| 6 | Low-relevance attacks and frequent IDS noise |
| 7 | Keyword matches ("error", "bad") with possible relevance |
| 8 | First time seen (a new IDS event or login, a sniffer enabled) |
| 9 | Errors from an invalid source (unknown users, root/admin errors) |
| 10 | Repeated user errors (many bad passwords) |
| 11 | Integrity warnings (modified binaries, rootkit signs) |
| 12 | High-importance events, often pointing at an attack on an application |
| 13 | Unusual errors that match a common attack pattern |
| 14 | High-importance security events, usually from correlation |
| 15 | Severe attack, near-certain true positive |

Levels below 3 are not written as alerts by default.

## Thresholds that matter in this lab

| Threshold | Effect |
|---|---|
| **0** | No alert. Tripwire uses it for base rules (`noalert="1"`) that children build on, and for known-benign matches |
| **3** | Alert is stored and searchable, but stays out of triage. Used for tuning children and for routine-but-useful context |
| **9** | CASEFILE's `custom-n8n` integration forwards the alert to AI triage and DFIR-IRIS (raised from 7 on 2026-12-04, which cut triage volume by about half) |

## Tripwire's levels and why

| Rule | Technique | Level | Reasoning |
|---|---|---|---|
| 101001 | T1003.007 `/proc/1/environ` read | 12 | Reading PID 1's environment from a login session has no routine reason and can expose secrets |
| 101018–101020 | T1003.007 tuning | 3 | Wazuh agent self-checks and denied reads: kept visible, not triaged |
| 101002 | T1136.001 new local account | 10 | Persistence via accounts is high-value; stock 5902 alone is level 8 |
| 101004 | T1070.003 history cleared | 9 | Anti-forensics, but users do clear history; just high enough to reach triage |
| 101016 / 101017 | T1070.003 benign writes | 0 | bash appending on exit and `auditctl` loading the watch are expected |
| 101005 | T1053.003 crontab modified | 10 | Persistence; admins edit cron too, so not higher |
| 101006 / 101007 | T1110.001 SSH brute force | 14 | Built on stock correlation (8 failures in 2 minutes), matching level 14's "correlation indicates an attack" |
| 101009 | T1543.002 systemd service written | 11 | Persistence that survives reboots, close to an integrity warning |
| 101010 / 101015 | T1562.001 agent or security tool stopped | 14 | Blinding the defenders: always worth an analyst |
| 86601 | T1046 network scan (Suricata) | 10 | Scans are frequent; Suricata thresholds keep the count down (2024364/2036252 limited to one per source per 10 minutes) |
| 101012 | other Suricata alerts | 3 | Context for correlation, not triage |
| 101014 | T1082 system info commands | 5 | `uname`/`id`/`whoami` are routine on their own; useful only next to other alerts |
| 101011 | T1548.003 sudo to root | 3 | Sudo is routine; the alert exists for context and hunting |

## Guidelines

- **Level the event, not the technique.** `sudo` is technically T1548.003, but one sudo is level 3. A sudo that
  stops auditd (101015) is level 14.
- **Use correlation for high levels.** A single failed SSH login is level 5 in Wazuh; eight in two minutes from one
  source is what earns 14.
- **Tune down, don't delete.** Moving noise to level 3 keeps the evidence and keeps it out of triage.
- **Check the integration threshold before choosing 8 or 9.** In this lab that one step decides whether every hit
  costs an AI triage call.
- **Write the reason down.** The level and its reason belong in the rule's RUNBOOK.md, next to its Confidence score.
