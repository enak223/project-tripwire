# RUNBOOK: T1003.001 — OS Credential Dumping: LSASS Memory
**Rule IDs:** 101025, 101026 (command line, level 12) / 101027 (.dmp file, level 10) / 101028, 101029 (known-benign dump writers, level 3) / 101035 (PowerShell `.dmp` write, level 12)
**Level:** 12 (High) | **Tactic:** Credential Access
**Platform:** Windows | **Log Source:** Sysmon event 1 (process creation) and event 11 (file creation) -> Wazuh EventChannel + PowerShell Script Block Logging (event 4104)

**Confidence:** 🟢 High (101025) / 🟡 Medium (101026, 101027). 101025 was validated 2026-12-07 with a **real** comsvcs LSASS dump: the genuine `rundll32 … comsvcs.dll, MiniDump <lsass_pid>` ran (Defender's `HackTool:PowerShell/Lsassdump.A` and `HackTool:Win32/DumpLsass.H` allowed only for the test, removed after) and fired at level 12, while LSA protection blocked the memory read so no credentials were taken. 101026's pattern was also satisfied by that real command line (101025 won the alert); 101027 keeps its stand-in validation, since a blocked dump writes no `.dmp`. A truncated comsvcs load correctly produced no alert. Time-to-detect measured on one clock from ubuntuai.

---

## Alert Summary
A process attempted to read and dump the memory of LSASS (Local Security Authority Subsystem
Service), or a memory dump file was written. LSASS holds credential material — password hashes,
Kerberos tickets, and sometimes plaintext secrets — so dumping it is one of the most direct ways
for an attacker to harvest credentials for lateral movement.

## What Triggered It
- **101025 / 101026 (level 12)** — a process creation (Sysmon event 1) whose command line matches a
  known LSASS-dump method: `comsvcs.dll MiniDump` (by name or by its `#24` ordinal), or a command
  that names `lsass` together with a dump option (`procdump -ma`, `minidump`, `sekurlsa`, a `.dmp`
  output). 101025 is the comsvcs case; 101026 is the general lsass-plus-dump-option case.
- **101027 (level 10)** — a new `.dmp` file (Sysmon event 11). Lower, because the file alone does not
  say which process was dumped.
- **101028 / 101029 (level 3)** — benign dump writers: Windows Error Reporting (`WerFault.exe` under
  `\WER\` or a `CrashDumps` folder) and the display watchdog (`dwm.exe` under `\LiveKernelReports\`).
  Each needs the exact program path and folder, and any file whose name contains `lsass` is never
  dropped, so an LSASS dump hidden inside a WER folder still alerts at 101027.
- **101035 (level 12)** — a PowerShell script block (event 4104) that writes to a `.dmp` via
  `Set-Content`/`Add-Content`/`Out-File`/`[IO.File]::Write*`. This catches an **in-place rewrite** of an
  existing `.dmp`, which fires no Sysmon event 11 and so is missed by 101027. Requires PowerShell Script
  Block Logging enabled and the `Microsoft-Windows-PowerShell/Operational` channel collected by the agent.

## Detection Architecture Notes
- This Sysmon config (SwiftOnSecurity) logs **no event 10** (process access), so Wazuh's stock
  LSASS-access rules (the 92900 series, which key on event 10) never fire here. These rules use
  process creation (event 1) and file creation (event 11) instead.
- The command-line rules sit under stock base 61603 (event 1); the file rule under 61613 (event 11).
  No stock child of either matches these commands (screened against the 4.12.0 ruleset), so there is
  no first-match-wins problem.
- 101025 is checked before 101026, so a comsvcs dump is tagged as the comsvcs case, not the generic one.
- LSA protection (`RunAsPPL`) is on and Defender is active on the workstation, so a real comsvcs or
  procdump run against LSASS is expected to be **blocked** — but the process-creation event is logged
  before the block, so the attempt still alerts.
- **Known gap (narrowed 2026-12-06):** Sysmon logs event 11 when an existing `.dmp` is *replaced*
  (.NET `File.WriteAllText`, `cmd` `>` redirect: both logged), but **not** when PowerShell `Set-Content`
  rewrites it in place, so 101027 misses that one case. Dump tools normally replace the file, but no real
  dump tool was tested. Event 26 (FileDeleteDetected) does not cover it either: with a temporary `.dmp`
  rule it logged the delete but not the `Set-Content` overwrite. The command-line rules (101025/101026)
  still catch a matching dump command. See the validation record.
- **Gap closed (2026-12-18):** rule **101035** (level 12) covers the `Set-Content` in-place rewrite via
  **PowerShell Script Block Logging** (event 4104). Prerequisite on the monitored host: enable script-block
  logging (`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging=1`,
  or GPO: Computer Configuration -> Administrative Templates -> Windows PowerShell -> *Turn on PowerShell
  Script Block Logging*) and collect the channel in the agent `ossec.conf`
  (`<location>Microsoft-Windows-PowerShell/Operational</location>` with `<log_format>eventchannel</log_format>`).
  The rule chains from the stock PowerShell rule **91802** (not 91801): 91802 is the broad sibling that would
  otherwise shadow a child of 91801 (first-match-wins). **Validation status (2026-12-18):** logic-verified. A
  real decoded 4104 event on the manager carries the exact fields 101035 keys on
  (`win.eventdata.scriptBlockText`, channel `Microsoft-Windows-PowerShell/Operational`), and the rule+fields
  were confirmed with `wazuh-logtest`. A clean live end-to-end fire is **pending reliable 4104 forwarding**
  from win11-workstation, whose domain trust is currently broken — a known Wazuh eventchannel issue where the
  PowerShell channel goes silent between agent restarts.

## False Positive Scenarios
- A developer or support engineer capturing a crash dump of a process for debugging (procdump, Task
  Manager "Create dump file", Visual Studio) — review which process and who ran it.
- Application crash dumps written by Windows Error Reporting (filtered at 101028) or a debugger.
- A security tool that legitimately reads LSASS (some EDR or backup agents) — confirm the program.

## Triage Steps
1. Read the command line (`win.eventdata.commandLine`): which tool and which target process? Is the
   output path a temp or user-writable folder?
2. Read `win.eventdata.image` and `parentImage`: what ran the dump, and what launched it (a shell, an
   Office app, a remote-management tool)?
3. On a 101027 file alert, read `win.eventdata.targetFilename` and `image`: where was the `.dmp`
   written, and by what? A dump named for or sized like LSASS in a temp folder is high priority.
4. Check whether the dump succeeded: on this host LSA protection should block it — look in the System
   log for a Defender detection or an LSASS-access denial around the same time.
5. Check `integrityLevel` and `user`: credential dumping needs admin/SYSTEM; an unexpected account is a red flag.
6. Correlate with nearby alerts on the same agent: a download, a new service, or lateral-movement signals.
7. If a real dump landed, treat every credential on the host as exposed and begin rotation.

## Malicious Example
Dumping LSASS with the built-in comsvcs.dll, then exfiltrating the dump for offline cracking:

    rundll32 comsvcs.dll, MiniDump <lsass-pid> <output>.dmp full   (dump — detected by 101025)
    (the .dmp is then copied off-host and parsed with Mimikatz sekurlsa::minidump)

The `.dmp` write is caught by 101027; the dump command by 101025; a later Mimikatz command line by 101026.

## Escalation Criteria
Escalate immediately if:
- The target is LSASS and the dump was not blocked (a `.dmp` file actually appeared)
- The writer is a shell, Office app, or an unsigned/renamed binary, or runs from a temp/user folder
- The command uses `sekurlsa`, `comsvcs MiniDump`, or procdump against `lsass.exe`
- The activity follows initial access, privilege escalation, or another Tripwire alert on the host

## Cleanup (confirmed malicious)
1. Isolate the host; assume all credentials used on it are compromised.
2. Quarantine the dump file and any tooling; record hashes.
3. Rotate credentials: local accounts, any domain accounts that logged on, and service accounts.
4. Hunt for the same tool or dump-file name on other agents.

## References
- https://attack.mitre.org/techniques/T1003/001/
- Atomic Red Team T1003.001, validated with safe stand-ins 2026-12-05 (see `validation/art_test.md`)
