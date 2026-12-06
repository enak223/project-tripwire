# ART Validation: T1105 — Ingress Tool Transfer (certutil download)

## Test Details
- **ART Technique:** T1105 (certutil download variant; see LOLBAS and Atomic Red Team T1105)
- **Executed On:** win11-workstation (192.168.248.129, Wazuh agent 002), Sysmon SwiftOnSecurity config
- **Executed By:** local administrator, PowerShell as Administrator
- **Date Validated:** 2026-12-05

## Baseline
No certutil, curl, wget or bitsadmin process ran on the workstation in 6 months of Sysmon history
(2026-06-12 to 2026-12-05), so a broad certutil-download rule has no benign baseline to trip over.

## A real defense-in-depth finding
The first attempt ran the classic download form and it was **blocked by Microsoft Defender before the
process was even created**:

    certutil -urlcache -f https://www.msftconnecttest.com/connecttest.txt C:\temp\t1105_test.txt
    -> "Program 'certutil.exe' failed to run: Access is denied"

Defender logged a burst of event 1116/1117 (malware detected + remediation applied) at that moment,
and **no Sysmon event 1 was produced** — the process never started. On this hardened host Defender
neutralises the certutil download at launch, so Wazuh never sees the event. This is good defense-in-depth,
but it means the live `-f` download path (and therefore rule 101033, which chains off stock 92075) cannot
be exercised here.

## What was validated, and how

**101034 — validated live.** A read-only cache query carries the URL on the command line but downloads
nothing, so Defender allows it and Sysmon logs the process creation:

    certutil -urlcache https://www.msftconnecttest.com/connecttest.txt

certutil ran (output: `**** OFFLINE ****`, `CertUtil: -URLCache command completed successfully.`, exit 0),
Sysmon logged event 1 with `OriginalFileName: CertUtil.exe` and the URL on the command line, and **101034
fired at level 12** (T1105). The final rule requires a URL or the `-f` download form, so this command
(which has `https://`) matches while a benign `certutil -urlcache *` cache listing does not.

**101033 — validated by construction.** It chains off stock rule 92075 (`certutil … -urlcache … .dll/.exe`),
a shipped Wazuh 4.12 rule, and adds the Tripwire tag/level. It could not be fired live because the `-f`
download it depends on is blocked by Defender on this host (above). The pattern logic was checked offline
against realistic command lines.

## Result

| Test | Rule | Level | Fired |
|---|---|---|---|
| certutil query with a URL (`-urlcache <url>`) | 101034 | 12 | YES (live) |
| certutil `-urlcache -f <url> *.exe` download | 101033 (via stock 92075) | 12 | By construction — Defender blocks the live download |
| certutil `-urlcache -f` download attempt | (none) | — | **Blocked by Defender pre-execution; no Sysmon event 1** |

## Time-to-Detect
Measured 2026-12-06 from **ubuntuai**: the command was sent to the workstation over SSH (key login as the local
administrator, high integrity, one shared connection via `ControlMaster`), and ubuntuai recorded the time just
**before** sending it and just **after** it returned. The alert time is the manager's `timestamp`, also on ubuntuai,
so all three times come from one clock and the Windows VM's own clock (never synced) is not used. The true
time-to-detect lies between *alert − end* and *alert − start*. When the alert lands before the command has
returned, only the upper bound is known.

| Rule | Start (UTC) | End (UTC) | Alert (UTC) | Time-to-detect |
|---|---|---|---|---|
| 101034 | 02:38:04.815 | 02:38:04.920 | 02:38:05.823 | **0.90–1.01 s** |

Same read-only command as above (`certutil -urlcache <url>`). 101033 has no figure: it has never fired live
(Defender blocks the `-f` download first).

---

## Captured alert (real, redacted)

Extracted 2026-12-05 from `/var/ossec/logs/alerts/alerts.json`. **Redacted:** computer name and account
(`WIN11-LAB`, `labadmin`). Doubled backslashes are how Wazuh stores Windows paths.

**Rule 101034 (certutil fetched a URL, level 12)**

```json
{
  "timestamp": "2026-12-06T01:14:05.286+0000",
  "rule": {
    "id": "101034",
    "level": 12,
    "description": "Tripwire [T1105]: certutil fetched a file from a URL by C:\\\\Windows\\\\System32\\\\certutil.exe — \\\"C:\\\\WINDOWS\\\\system32\\\\certutil.exe\\\" -urlcache https://www.msftconnecttest.com/connecttest.txt",
    "mitre": {
      "id": [
        "T1105"
      ],
      "tactic": [
        "Command and Control"
      ],
      "technique": [
        "Ingress Tool Transfer"
      ]
    },
    "groups": [
      "tripwire",
      "command_control",
      "ingress_tool_transfer",
      "lolbin"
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
        "systemTime": "2026-12-06T01:14:04.2793180Z",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-LAB"
      },
      "eventdata": {
        "utcTime": "2026-12-06 01:14:04.268",
        "processId": "4760",
        "image": "C:\\\\Windows\\\\System32\\\\certutil.exe",
        "originalFileName": "CertUtil.exe",
        "commandLine": "\\\"C:\\\\WINDOWS\\\\system32\\\\certutil.exe\\\" -urlcache https://www.msftconnecttest.com/connecttest.txt",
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
- `certutil -urlcache * delete` clears the certutil URL cache (optional).
- The blocked `-f` attempts wrote nothing (Defender stopped them); no files to remove.
