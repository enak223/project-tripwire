# RUNBOOK: T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder
**Rule IDs:** 101021 (alert) / 101022, 101023, 101024 (known-benign writers, level 3)
**Level:** 10 (High) | **Tactic:** Persistence (also Privilege Escalation in ATT&CK)
**Platform:** Windows | **Log Source:** Sysmon event 13 (registry value set) -> Wazuh EventChannel

**Confidence:** 🟡 Medium. Captured live alert from an Atomic Red Team test (2026-12-05), but time-to-detect is not yet measured on a single clock (the Windows 11 VM has no time sync), and the benign-writer list comes from one day of the workstation's history.

---

## Alert Summary
A program wrote a value under a Run-type registry key. Windows starts every program listed under
`...\CurrentVersion\Run` (and `RunOnce`, `RunOnceEx`, `RunServices`, `RunServicesOnce`) when a user
logs on, in both `HKLM` (all users) and each user's own hive (`HKU\<SID>`, shown as `HKCU` to that
user). It is one of the most common ways malware and attackers keep access after a reboot, because a
normal user can write their own Run key without admin rights.

## What Triggered It
Sysmon logged event 13 (registry value set) under a Run-type key. Wazuh's stock rules match it first:
92300 (any Run-key change, level 0) or 92302 (the change was made with `reg.exe`, level 6). Tripwire
rule 101021 sits under both and raises it to level 10 with the T1547.001 tag.

## Detection Architecture Notes
- Sysmon uses the SwiftOnSecurity config, which tags these events `RuleName: T1060,RunKey`
  (T1060 is the pre-2019 ATT&CK ID for Run keys).
- Wazuh decodes Windows events with its built-in EventChannel decoder into `win.eventdata.*` fields.
  In those fields every path separator is stored as two backslashes, so the rules match `\\\\` in pcre2.
- 101021 is a child of **both** 92300 and 92302. Wazuh stops at the first rule that matches among
  siblings, so a child of 92300 alone would never see a `reg.exe` change (it ends at 92302).
- Only the five Run-type keys count. Stock 92300 also matches `RunNotification`, which `sihost.exe`
  writes for notification state; that is not persistence, so 101021 leaves it out.
- 101022-101024 drop three known-benign writers to level 3 (kept for searching, below the CASEFILE
  threshold of 9). Each matches the **exact program path and the exact key**, never the program name
  alone, so malware named `msedge.exe` in another folder still alerts:
  - 101022: Microsoft Edge (`msedge.exe` or its installer) writing `MicrosoftEdgeAutoLaunch_<hex>` or `msedge_cleanup_{GUID}`
  - 101023: OneDrive and its updaters writing `Run\OneDrive` or their `RunOnce` cleanup values
  - 101024: `MsiExec.exe` writing `HKLM\...\Run\VMware User Process` (VMware Tools install)
- A related stock rule may fire for the same action: 92041 (level 10, "Value added to registry key has
  Base64-like pattern") matched the `reg.exe` process-creation event in the ART test. Treat it as the
  same incident.

## False Positive Scenarios
- Software installers and updaters registering their own startup program (new apps, Teams, Zoom, Discord, Spotify)
- A user enabling "start at login" in an application's settings
- IT tooling or login scripts setting a Run value for all users

## Triage Steps
1. Read `win.eventdata.image`: which program wrote the value? Is it in a normal install folder
   (`C:\Program Files\...`) or somewhere users can write (`%TEMP%`, `%APPDATA%`, `C:\Users\Public`, Downloads)?
2. Read `win.eventdata.details`: what will run at logon? Look for script hosts and LOLBins
   (`powershell`, `cmd /c`, `mshta`, `rundll32`, `regsvr32`, `wscript`), encoded commands, or a file in a temp folder.
3. Read `win.eventdata.targetObject`: `HKLM` needs admin rights and affects every user; `HKU\<SID>` is one user's hive.
4. Check the value on the endpoint (PowerShell):
   `Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'` (and the `HKLM:` path).
5. Check the file the value points to: does it exist, is it signed (`Get-AuthenticodeSignature <path>`), and what is its hash?
6. Find the parent: search Sysmon event 1 for the same `processGuid` to see what launched the writer.
7. Look for related alerts on the same agent within the hour (downloads, new services, scheduled tasks).

## Malicious Example
A value that runs a hidden PowerShell download at every logon:

    HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDriveUpdate
      = powershell -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...

The name imitates a real program; the writer would be `powershell.exe` or `reg.exe`, not OneDrive.

## Escalation Criteria
Escalate immediately if:
- The value runs a script host, an encoded command, or a file in a user-writable or temp folder
- The writer is `reg.exe`, `powershell.exe`, `cmd.exe` or an Office application, with no matching software install
- The value name imitates a known program but the writer or target path does not match it
- The change follows a download, a phishing attachment, or another Tripwire alert on the same host

## Cleanup (confirmed malicious)
1. Record the value first (name, data, writer, time), then remove it:
   `reg delete "<key>" /v "<value name>" /f`
2. Quarantine the file it pointed to and check its hash against threat intel.
3. Hunt for the same value name or target file on other agents.

## References
- https://attack.mitre.org/techniques/T1547/001/
- Atomic Red Team T1547.001 test #1 ("Reg Key Run"), validated 2026-12-05 (see `validation/art_test.md`)
