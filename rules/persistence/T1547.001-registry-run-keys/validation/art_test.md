# ART Validation: T1547.001 — Registry Run Keys / Startup Folder

## Test Details
- **ART Technique:** T1547.001
- **Test ID:** Atomic Red Team T1547.001 test #1, "Reg Key Run" (run by hand with the same command)
- **Executed On:** win11-workstation (192.168.248.129, Wazuh agent 002), Sysmon with the SwiftOnSecurity config
- **Executed By:** local administrator account, PowerShell as Administrator
- **Date Validated:** 2026-12-05

## Before the test: what writes Run keys normally
Sysmon event 13 history on the workstation was reviewed before writing the rule, to see which programs
set Run-key values in normal use:

| Writer | Key / value | Seen | Handling |
|---|---|---|---|
| `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` (and its installer) | `Run\MicrosoftEdgeAutoLaunch_<hex>`, `RunOnce\msedge_cleanup_{GUID}` | 24× | 101022, level 3 |
| `%LOCALAPPDATA%\Microsoft\OneDrive\OneDrive.exe` and its updaters | `Run\OneDrive`, `RunOnce\Uninstall <version>`, `RunOnce\Delete Cached (Standalone) Update Binary` | several | 101023, level 3 |
| `C:\Windows\System32\MsiExec.exe` | `HKLM\...\Run\VMware User Process` | 1× (VMware Tools install) | 101024, level 3 |
| `sihost.exe` | `...\CurrentVersion\RunNotification\...` | several | Not a Run key; excluded by 101021's pattern |

## Commands Executed

    $t = Get-Date; "Test started: $t"
    reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "Atomic Red Team" /t REG_SZ /d "C:\Path\AtomicRedTeam.exe" /f
    Start-Sleep 5
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=13; StartTime=$t} |
      Where-Object { $_.Message -match 'Atomic Red Team' } | Format-List TimeCreated, Message

The value points to a file that does not exist, so nothing runs at the next logon.

## Result
- **Sysmon event 13:** logged YES (`Image: C:\WINDOWS\system32\reg.exe`, `RuleName: T1060,RunKey`,
  `TargetObject: HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team`)
- **Stock rule 92302** (Run key set with `reg.exe`, level 6): matched first, as designed
- **Wazuh live alert rule 101021:** fired at level 10 YES, tagged T1547.001 (Persistence, Privilege Escalation)
- **Benign-writer rules 101022-101024:** did not match (correct: the writer was `reg.exe`)
- **Also fired:** stock rule 92041, level 10, "Value added to registry key has Base64-like pattern"
  (T1027, T1112), on the Sysmon process-creation event for the same `reg.exe` command, 41 ms earlier.
  Most likely its Base64 pattern matched the long `AtomicRedTeam` string in the command line. It is a
  second, independent signal for the same action.

| Alert | Rule | Level | Manager time (UTC) |
|---|---|---|---|
| Value added to registry key has Base64-like pattern | 92041 (stock) | 10 | 19:59:24.685 |
| Tripwire [T1547.001]: Registry Run key set by reg.exe | 101021 | 10 | 19:59:24.726 |

## Time-to-Detect
Measured 2026-12-06 from **ubuntuai**: the command was sent to the workstation over SSH (key login as the local
administrator, high integrity, one shared connection via `ControlMaster`), and ubuntuai recorded the time just
**before** sending it and just **after** it returned. The alert time is the manager's `timestamp`, also on ubuntuai,
so all three times come from one clock and the Windows VM's own clock (never synced) is not used. The true
time-to-detect lies between *alert − end* and *alert − start*. When the alert lands before the command has
returned, only the upper bound is known.

| Rule | Start (UTC) | End (UTC) | Alert (UTC) | Time-to-detect |
|---|---|---|---|---|
| 101021 | 02:38:43.588 | 02:38:43.651 | 02:38:44.544 | **0.89–0.96 s** |

The same `reg add` command as above was sent as the SSH command; the value was deleted right after
(`reg delete ... /f`, confirmed by the command's success).

An earlier run the same night (password login, end time only) gave 0.28 s, which understated the figure
because Windows' SSH session teardown pushed the end time later. The Windows VM's own clock reads about
2.2 s ahead of the manager (Sysmon `UtcTime` vs alert time), which is why it is not used.

---

## Captured alert (real)

Extracted on 2026-12-05 from the Wazuh manager's alert log (`/var/ossec/logs/alerts/alerts.json`),
trimmed to the fields a reviewer needs. **Redacted:** the user's SID, the computer name and the account
name were replaced (`S-1-5-21-<redacted>-1001`, `WIN11-LAB`, `labadmin`); everything else is as recorded.
The doubled backslashes are how Wazuh stores Windows paths in EventChannel fields.

**Rule 101021**

```json
{
  "timestamp": "2026-12-05T19:59:24.726+0000",
  "rule": {
    "id": "101021",
    "level": 10,
    "description": "Tripwire [T1547.001]: Registry Run key set by C:\\\\WINDOWS\\\\system32\\\\reg.exe — HKU\\\\S-1-5-21-<redacted>-1001\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Atomic Red Team",
    "mitre": {
      "id": [
        "T1547.001"
      ],
      "tactic": [
        "Persistence",
        "Privilege Escalation"
      ],
      "technique": [
        "Registry Run Keys / Startup Folder"
      ]
    },
    "groups": [
      "tripwire",
      "persistence",
      "registry_run_keys"
    ]
  },
  "agent": {
    "id": "002",
    "name": "win11-workstation",
    "ip": "192.168.248.129"
  },
  "decoder": {
    "name": "windows_eventchannel"
  },
  "location": "EventChannel",
  "data": {
    "win": {
      "system": {
        "providerName": "Microsoft-Windows-Sysmon",
        "eventID": "13",
        "systemTime": "2026-12-05T19:59:26.9628132Z",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-LAB"
      },
      "eventdata": {
        "ruleName": "T1060,RunKey",
        "eventType": "SetValue",
        "utcTime": "2026-12-05 19:59:26.960",
        "processGuid": "{9de10a90-6d1e-6b14-9203-000000002b00}",
        "processId": "2900",
        "image": "C:\\\\WINDOWS\\\\system32\\\\reg.exe",
        "targetObject": "HKU\\\\S-1-5-21-<redacted>-1001\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Atomic Red Team",
        "details": "C:\\\\Path\\\\AtomicRedTeam.exe",
        "user": "WIN11-LAB\\\\labadmin"
      }
    }
  }
}
```

---

## Cleanup

**Left behind by the test:** the value `Atomic Red Team` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.

**Cleanup command:** `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "Atomic Red Team" /f`

**Checked on win11-workstation, 2026-12-05:** `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "Atomic Red Team"`
→ `ERROR: The system was unable to find the specified registry key or value.` (the value is gone).
Removing a value is Sysmon event 12, not 13, so the cleanup is not expected to raise 101021.
