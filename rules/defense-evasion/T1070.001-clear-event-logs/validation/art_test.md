# ART Validation: T1070.001 — Indicator Removal: Clear Windows Event Logs

## Test Details
- **ART Technique:** T1070.001 (valid in ATT&CK v18.1; revoked in v20.1, replaced by T1685.005)
- **Executed On:** win11-workstation (192.168.248.129, Wazuh agent 002)
- **Executed By:** local administrator, PowerShell as Administrator
- **Date Validated:** 2026-12-05

## Baseline / sensor check
The win11 agent forwards the Security, System, Application and Sysmon channels (confirmed in its
ossec.conf). The three signals used here:
- **Security event 1102** ("audit log was cleared") — raised on the live manager by stock rule 63103
  (from the Microsoft-Windows-Eventlog provider). Tripwire 101030 chains off it.
- **System event 104** ("a log file was cleared") — stock rule 63104. Tripwire 101031 chains off it.
- **Sysmon event 1** (process creation) for the clearing command — no stock rule; Tripwire 101032 adds one.

## Commands Executed

    # 101031 + 101032 — clear a throwaway custom log (no real data lost)
    New-EventLog -LogName TripwireTest -Source TripwireTest      # one-time setup
    Write-EventLog -LogName TripwireTest -Source TripwireTest -EventId 1 -Message "tripwire test entry"
    wevtutil cl TripwireTest

    # 101030 + 101032 — clear the Security log (the real T1070.001 action)
    wevtutil cl Security

## Result

| Test | Rule | Level | Fired |
|---|---|---|---|
| Security log cleared (event 1102) | 101030 | 12 | YES |
| Throwaway log cleared (event 104) | 101031 | 10 | YES |
| `wevtutil cl` command (Sysmon event 1) | 101032 | 12 | YES |

Each log clear produced two alerts: the EventLog-service event (1102 or 104) and the `wevtutil`
process-creation event, so a single `wevtutil cl Security` raised both 101030 and 101032.

### Notes from validation
- **101032 pattern:** Wazuh stores the command line with the opening quote escaped (`\"...wevtutil.exe\"`),
  so the rule's separator class allows a backslash/quote run between `wevtutil(.exe)` and the subcommand.
- **101030 parent:** on this manager event 1102 is caught by stock **63103** (not 60117), the sibling of
  63104 that handles 104. 101030 chains off 63103; both re-tag the stock T1070 to the T1070.001 sub-technique.
- **User/channel fields:** the cleared-log details live under `win.logFileCleared.*` (not `win.eventdata.*`);
  the descriptions reference `subjectUserName` and, for 104, the `channel` name.

## Time-to-Detect
Measured 2026-12-06 from **ubuntuai**: the command was sent to the workstation over SSH (key login as the local
administrator, high integrity, one shared connection via `ControlMaster`), and ubuntuai recorded the time just
**before** sending it and just **after** it returned. The alert time is the manager's `timestamp`, also on ubuntuai,
so all three times come from one clock and the Windows VM's own clock (never synced) is not used. The true
time-to-detect lies between *alert − end* and *alert − start*. When the alert lands before the command has
returned, only the upper bound is known.

| Test | Rule | Start (UTC) | End (UTC) | Alert (UTC) | Time-to-detect |
|---|---|---|---|---|---|
| `wevtutil cl Security` (1102) | 101030 | 02:38:58.291 | 02:38:58.356 | 02:38:58.347 | **≤ 0.06 s** (alert before the command returned) |
| same command (process) | 101032 | 02:38:58.291 | 02:38:58.356 | 02:38:59.313 | **0.96–1.02 s** |
| `wevtutil cl TripwireTest` (104) | 101031 | 03:16:31.580 | 03:16:31.633 | 03:16:31.626 | **≤ 0.05 s** (alert before the command returned) |
| same command (process) | 101032 | 03:16:31.580 | 03:16:31.633 | 03:16:32.341 | **0.71–0.76 s** |

The EventLog-service alerts (1102, 104) arrive faster than the Sysmon process alert for the same command.
The Security log was cleared twice that night as part of these runs (copies of earlier events are on the
manager). One 101031 run was discarded: ubuntuai's clock stepped backwards during it (end earlier than
start) while VMware Tools time sync was briefly turned off; see the README's Timekeeping caveat.
The throwaway `TripwireTest` log was removed afterwards (`Remove-EventLog -LogName TripwireTest`, succeeded).

---

## Captured alerts (real, redacted)

Extracted 2026-12-05 from `/var/ossec/logs/alerts/alerts.json`, trimmed to the fields a reviewer needs.
**Redacted:** the user SID, computer name and account were replaced (`S-1-5-21-<redacted>-1001`,
`WIN11-LAB`, `labadmin`). Doubled backslashes are how Wazuh stores Windows paths.

**Rule 101030 (Security audit log cleared, event 1102, level 12)**

```json
{
  "timestamp": "2026-12-06T00:46:27.078+0000",
  "rule": {
    "id": "101030",
    "level": 12,
    "description": "Tripwire [T1070.001]: Windows Security audit log was cleared (event 1102) by labadmin",
    "mitre": {
      "id": [
        "T1070.001"
      ],
      "tactic": [
        "Defense Evasion"
      ],
      "technique": [
        "Clear Windows Event Logs"
      ]
    },
    "groups": [
      "tripwire",
      "defense_evasion",
      "log_clearing"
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
        "providerName": "Microsoft-Windows-Eventlog",
        "eventID": "1102",
        "systemTime": "2026-12-06T00:46:28.0128008Z",
        "channel": "Security",
        "computer": "WIN11-LAB"
      },
      "logFileCleared": {
        "subjectUserSid": "S-1-5-21-<redacted>-1001",
        "subjectUserName": "labadmin",
        "subjectDomainName": "WIN11-LAB",
        "subjectLogonId": "0x425248",
        "clientProcessId": "9984",
        "clientProcessStartKey": "12103423998559401"
      }
    }
  }
}
```

**Rule 101031 (a Windows log cleared, System event 104, level 10)**

```json
{
  "timestamp": "2026-12-06T00:31:19.798+0000",
  "rule": {
    "id": "101031",
    "level": 10,
    "description": "Tripwire [T1070.001]: Windows event log \"TripwireTest\" was cleared (System event 104) by labadmin",
    "mitre": {
      "id": [
        "T1070.001"
      ],
      "tactic": [
        "Defense Evasion"
      ],
      "technique": [
        "Clear Windows Event Logs"
      ]
    },
    "groups": [
      "tripwire",
      "defense_evasion",
      "log_clearing"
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
        "providerName": "Microsoft-Windows-Eventlog",
        "eventID": "104",
        "systemTime": "2026-12-06T00:31:20.5980616Z",
        "channel": "System",
        "computer": "WIN11-LAB"
      },
      "logFileCleared": {
        "subjectUserName": "labadmin",
        "subjectDomainName": "WIN11-LAB",
        "channel": "TripwireTest",
        "clientProcessId": "9888",
        "clientProcessStartKey": "12103423998559396"
      }
    }
  }
}
```

**Rule 101032 (event-log clearing command, Sysmon event 1, level 12)**

```json
{
  "timestamp": "2026-12-06T00:31:20.722+0000",
  "rule": {
    "id": "101032",
    "level": 12,
    "description": "Tripwire [T1070.001]: Event-log clearing command run by C:\\\\Windows\\\\System32\\\\wevtutil.exe: \\\"C:\\\\WINDOWS\\\\system32\\\\wevtutil.exe\\\" cl TripwireTest",
    "mitre": {
      "id": [
        "T1070.001"
      ],
      "tactic": [
        "Defense Evasion"
      ],
      "technique": [
        "Clear Windows Event Logs"
      ]
    },
    "groups": [
      "tripwire",
      "defense_evasion",
      "log_clearing"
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
        "eventID": "1",
        "systemTime": "2026-12-06T00:31:20.5891453Z",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-LAB"
      },
      "eventdata": {
        "utcTime": "2026-12-06 00:31:20.584",
        "processId": "9888",
        "image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe",
        "originalFileName": "wevtutil.exe",
        "commandLine": "\\\"C:\\\\WINDOWS\\\\system32\\\\wevtutil.exe\\\" cl TripwireTest",
        "parentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
        "parentCommandLine": "\\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\"",
        "integrityLevel": "High",
        "user": "WIN11-LAB\\\\labadmin"
      }
    }
  }
}
```

---

## Cleanup

- The throwaway log can be removed: `Remove-EventLog -LogName TripwireTest` (run once, as admin).
- The Security and TripwireTest logs were cleared as part of the test; the Wazuh manager retains all
  forwarded alerts, so no detection history was lost on the manager side.
