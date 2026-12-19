# ART Validation: T1490 — Inhibit System Recovery

## Test Details
- **ART Technique:** T1490
- **Test ID:** Manual (safe, non-destructive — uses the help flag so nothing is actually deleted)
- **Target / Actor:** win11-workstation (Wazuh agent 002), Sysmon event 1
- **Date Validated:** 2026-12-18

## Command Executed (SAFE)
Run in an elevated prompt on win11. `vssadmin delete shadows /?` prints help and deletes **nothing**, but
the process-creation command line still matches the rule — so detection is validated without destroying any
shadow copies:

    vssadmin delete shadows /?

(Optional, also non-destructive — a bogus GUID makes bcdedit fail while still logging the command line:)

    bcdedit /set {00000000-0000-0000-0000-000000000000} bootstatuspolicy ignoreallfailures

## Result
- **Sysmon event 1:** process creation logged with the command line — YES
- **Stock rule 61603 / windows_eventchannel decoder:** decodes the Sysmon event — YES
- **Tripwire 101044 (shadow/backup deletion, level 13):** fired on vssadmin — **YES (validated live)**
- **MITRE mapping:** T1490 (Impact) correctly tagged — YES
- **Note:** `cmd.exe /c vssadmin delete shadows /?` fired 101044 twice — once for the cmd.exe wrapper and
  once for the vssadmin.exe child (both command lines contain the pattern); expected. The `/?` help form
  means **nothing was deleted**. 101045 (bcdedit) not exercised in this run; same `61603`/commandLine
  mechanism, logic-sound.

## Alert Sample
See `alert_sample.json` (101044 vssadmin, captured live 2026-12-18 on win11-workstation).
