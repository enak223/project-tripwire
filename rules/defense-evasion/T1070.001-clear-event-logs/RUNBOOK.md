# RUNBOOK: T1070.001 — Indicator Removal: Clear Windows Event Logs
**Rule IDs:** 101030 (Security 1102, level 12) / 101031 (System 104, level 10) / 101032 (clearing command, level 12)
**Level:** 12 (High) | **Tactic:** Defense Evasion
**Platform:** Windows | **Log Source:** Windows Security/System channels and Sysmon event 1 -> Wazuh EventChannel

**Confidence:** 🟢 High. All three rules fired on live events (a real log clear produced 1102 and 104; the clearing command produced the Sysmon event-1 alert). Time-to-detect is not on a single clock (the Windows 11 VM has no time sync), but the detections themselves are confirmed.

---

## Alert Summary
A Windows event log was cleared. Attackers clear logs to destroy evidence — removing the record of
their logons, process launches, and other activity. Clearing the **Security** log in particular wipes
the audit trail most investigations depend on.

## What Triggered It
- **101030 (level 12)** — the **Security** audit log was cleared (event **1102**). This is the strongest
  signal: it means the security audit trail itself was wiped. Chains off stock rule 63103.
- **101031 (level 10)** — some Windows event log was cleared (System event **104**). This covers the
  System, Application, PowerShell, Setup and operational logs. Chains off stock rule 63104.
- **101032 (level 12)** — the clearing **command** ran (Sysmon event 1): `wevtutil cl` / `clear-log`,
  PowerShell `Clear-EventLog`, or a `[System.Diagnostics.EventLog]` clear. This fires even when the
  cleared log is one the agent does not forward, and it names the user and process that did it.

## Detection Architecture Notes
- The win11 agent forwards the **Security**, **System** and **Application** channels plus Sysmon, so
  all three signals reach the manager. If an endpoint does not forward Security/System, only 101032
  (the command, via Sysmon) will fire — keep that rule as the backstop.
- Stock rule 63103 tags event 1102 as **T1070** (Indicator Removal, the parent technique). Tripwire
  101030 narrows it to the exact sub-technique **T1070.001** and raises it to level 12. (On this
  manager 1102 is caught by 63103, from the Microsoft-Windows-Eventlog provider, not by 60117.)
- 1102 and 104 are emitted by the EventLog service itself, so they fire however the log was cleared
  (command line, API, GUI, or remotely) — but they do not name the tool. 101032 supplies the tool and
  command line. A single `wevtutil cl Security` therefore raises both 101030 and 101032.
- **ATT&CK version:** T1070.001 is valid in v18.1 (this library's pinned version). It is revoked in
  v20.1 and replaced by **T1685.005** (Clear Windows Event Logs, under the new Defense Impairment
  tactic). The v20 Navigator layer carries that alias; the tag stays T1070.001 here.

## False Positive Scenarios
- An administrator clearing a log during maintenance or troubleshooting.
- Backup/log-forwarding tooling that clears a log after archiving it.
- Imaging or provisioning that resets logs on first boot.
In every case, confirm the account, the host, and whether the clear was expected.

## Triage Steps
1. On a 101032 alert, read `win.eventdata.commandLine` and `image`: which log was cleared, and by what
   tool? Read `parentImage` to see what launched it (a shell, a remote tool, a script).
2. On a 101030/101031 alert, read `win.eventdata.subjectUserName`: who cleared it? Was it an admin or
   an unexpected account?
3. Check the time: does the clear line up with a change window, or does it follow suspicious activity?
4. A cleared **Security** log immediately after a logon or privilege-escalation alert is a strong
   anti-forensics signal — treat as likely malicious.
5. Correlate with the host's other recent Tripwire alerts. Log clearing usually comes *after* the
   activity the attacker is trying to hide, so look backward.
6. Check whether forwarded copies survive: if logs are shipped to Wazuh in real time, the manager still
   holds what the endpoint lost — compare.

## Malicious Example
An attacker finishing up and covering their tracks:

    wevtutil cl Security        (clear the audit log — 101030 + 101032)
    wevtutil cl System          (clear the system log — 101031 + 101032)
    Clear-EventLog -LogName Windows PowerShell   (clear PowerShell history — 101031 + 101032)

## Escalation Criteria
Escalate immediately if:
- The Security log was cleared (101030) and no change window or admin action explains it
- The clear follows another Tripwire alert on the same host
- The clearing account is not a known administrator, or the parent process is a shell, Office app, or remote-access tool
- Several logs were cleared in quick succession

## Response (confirmed malicious)
1. Preserve what remains: the Wazuh manager's forwarded copy is not affected by an endpoint clear — pull it.
2. Isolate the host and investigate the activity that preceded the clear.
3. Treat the local logs as unreliable from the clear onward.

## References
- https://attack.mitre.org/techniques/T1070/001/
- Atomic Red Team T1070.001, validated 2026-12-05 (see `validation/art_test.md`)
