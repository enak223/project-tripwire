# ART Validation: T1003.001 — OS Credential Dumping: LSASS Memory

## Test Details
- **ART Technique:** T1003.001
- **Executed On:** win11-workstation (192.168.248.129, Wazuh agent 002), Sysmon with the SwiftOnSecurity config
- **Executed By:** local administrator, PowerShell as Administrator
- **Date Validated:** 2026-12-05

## Why safe stand-ins were used
The workstation runs **LSA protection** (`RunAsPPL = 2`) with Microsoft Defender real-time protection,
behaviour monitoring and tamper protection all on, so a real LSASS dump is blocked here. These rules
match on the **command line** (events 1) and on **`.dmp` file creation** (event 11), not on the dump
itself, so they were validated with harmless commands that carry the same indicators without reading
any process memory:
- a command line containing the detection pattern, run through `cmd /c echo` (prints text, dumps nothing)
- a 1 KB text file named `...test.dmp` (a normal file, not a memory image)

This proves the Wazuh rule logic end to end (Sysmon event -> decoded -> alert). The real attack produces
the same command line and the same `.dmp` event, which is what the rules key on; on this host the dump
step would additionally be blocked by LSA protection, and that block is itself a useful signal.

**Update (2026-12-07): 101025 was re-validated with a real LSASS dump** — see the next section. The stand-in
run below is kept for the record.

## Real LSASS dump (2026-12-07)

The command-line rule 101025 was re-run with the genuine attack, not a stand-in: `rundll32.exe
comsvcs.dll, MiniDump <lsass_pid>` against the live LSASS process. On this host two Defender layers
block it, each identified from `Get-MpThreatDetection` and allowed **only for the test** (one threat ID
at a time, removed right after):

| Layer | ThreatID | Name | Resource |
|---|---|---|---|
| AMSI (PowerShell script text) | 2147807171 | `HackTool:PowerShell/Lsassdump.A` | `amsi:…powershell.exe` |
| Command-line / behavior block | 2147786203 | `HackTool:Win32/DumpLsass.H` | the rundll32 comsvcs MiniDump command line |

Procedure (both IDs removed afterwards; `Get-MpPreference` and the
`Windows Defender\Threats\ThreatIDDefaultAction` registry key both verified empty):

    Add-MpPreference -ThreatIDDefaultAction_Ids 2147807171 -ThreatIDDefaultAction_Actions Allow
    Add-MpPreference -ThreatIDDefaultAction_Ids 2147786203 -ThreatIDDefaultAction_Actions Allow
    # run the real dump (sent from ubuntuai over SSH), then:
    Remove-MpPreference -ThreatIDDefaultAction_Ids 2147786203
    Remove-MpPreference -ThreatIDDefaultAction_Ids 2147807171

With Defender's signatures allowed, `rundll32` launched and Sysmon logged event 1, so **101025 fired at
level 12** on the real command line. The dump itself still **failed** — `rundll32 … Access is denied` —
because LSA protection (`RunAsPPL = 2`, UEFI-locked) refuses the memory read in the kernel regardless of
Defender. So **no credentials were read and no `.dmp` was written**: the rule is proven on the genuine
attack while the host's own hardening prevents the actual theft. This is the intended defense-in-depth
outcome, and `RunAsPPL` was never touched.

Notes:
- The same command line also satisfies 101026 (it names `lsass` and `.dmp`), but Wazuh raised only the
  more specific 101025 for that event. 101026 keeps its stand-in validation below.
- 101027 (a `.dmp` **file** created) did not re-fire here, because the blocked dump wrote no file. That a
  real LSASS dump produces no `.dmp` on this host is itself the useful finding; 101027's file-creation
  logic stays validated by the stand-in and the WerFault/dwm baseline below.

## Baseline (before writing the rules)
Sysmon history on the workstation ran from 2026-06-12 to 2026-12-05. In that window:
- **No LSASS-dump command lines** (the only `lsass` process-creation event was `lsass.exe` starting at boot).
- **Four `.dmp` files**, all written by Windows itself:

| Writer | Folder | Handling |
|---|---|---|
| `C:\Windows\SysWOW64\WerFault.exe` | `...\systemprofile\AppData\Local\WazuhCrashDumps\` | 101028, level 3 |
| `C:\Windows\SysWOW64\WerFault.exe` | `C:\ProgramData\Microsoft\Windows\WER\Temp\` | 101028, level 3 |
| `C:\Windows\System32\WerFault.exe` | `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\` | 101028, level 3 |
| `C:\Windows\System32\dwm.exe` | `C:\Windows\LiveKernelReports\WATCHDOG\` | 101029, level 3 |

(One of those crash dumps was `wazuh-agent.exe.<pid>.dmp` from 2026-10-23 — the agent crashed once that day; it reports normally now. Noted, not acted on.)

## Commands Executed

    # 101025 — comsvcs MiniDump pattern on the command line (echo only)
    cmd.exe /c "echo comsvcs.dll, MiniDump 999 C:\temp\notreal.dmp full"

    # 101026 — lsass + a dump option on the command line (echo only)
    cmd.exe /c "echo procdump -ma lsass.exe C:\temp\notreal2.dmp"

    # 101027 — a new .dmp file (harmless 1 KB text file)
    Set-Content -Path C:\temp\harmless_tripwire_test.dmp -Value "not a real dump"

## Result

| Test | Rule | Level | Fired |
|---|---|---|---|
| comsvcs MiniDump pattern (stand-in, 2026-12-05) | 101025 | 12 | YES |
| **real comsvcs LSASS dump** (2026-12-07, Defender allowed, PPL blocked the read) | 101025 | 12 | **YES (live)** |
| lsass + dump option | 101026 | 12 | YES |
| `.dmp` file created | 101027 | 10 | YES |
| **Negative:** truncated `comsvcs.dll Mi` (no `MiniDump` keyword) | 101025 | — | **No alert (correct)** |

The negative case is a real run: earlier a `rundll32 ... comsvcs.dll Mi` process-creation event was
logged (the command was cut off before `MiniDump`), and no Tripwire alert fired — the rule requires the
full `MiniDump` keyword or the `#24` ordinal, so a partial or benign comsvcs load does not trigger it.

## Time-to-Detect
Measured 2026-12-06 from **ubuntuai**: the command was sent to the workstation over SSH (key login as the local
administrator, high integrity, one shared connection via `ControlMaster`), and ubuntuai recorded the time just
**before** sending it and just **after** it returned. The alert time is the manager's `timestamp`, also on ubuntuai,
so all three times come from one clock and the Windows VM's own clock (never synced) is not used. The true
time-to-detect lies between *alert − end* and *alert − start*. When the alert lands before the command has
returned, only the upper bound is known.

| Rule | Start (UTC) | End (UTC) | Alert (UTC) | Time-to-detect |
|---|---|---|---|---|
| 101025 | 02:13:49.691 | 02:13:49.758 | 02:13:50.674 | **0.92–0.98 s** (stand-in) |
| 101025 | 22:56:50.343 | 22:56:55.414 | 22:56:56.384 | **0.97–6.04 s** (real dump; span is rundll32's pre-block delay, detection ≈1 s after return) |
| 101026 | 02:14:49.364 | 02:14:49.428 | 02:14:50.439 | **1.01–1.08 s** |
| 101027 | 02:36:51.337 | 02:36:51.598 | 02:36:52.332 | **0.73–1.00 s** (new file `C:\temp\ttd_<n>.dmp`) |

### Finding: a `.dmp` rewritten with `Set-Content` is not seen
The first 101027 run wrote to `C:\temp\harmless_tripwire_test.dmp`, which was **still on disk from the
2026-12-05 validation** (its cleanup had not been run). No alert fired, and Sysmon on the workstation had
**no event 11** for it, although other event 11s were logged in the same minutes and the loaded config
(`C:\Tools\Sysmon\sysmonconfig.xml`, line 496) includes `.dmp`. A brand-new file name fired 101027, and
overwriting that same new file again produced no second alert.

**Follow-up, 2026-12-06 ~15:42 UTC** (each method wrote a new file, then overwrote it; event 11s counted on the workstation):

| Write method | Event 11 on overwrite |
|---|---|
| PowerShell `Set-Content` | **no** (only the create) |
| .NET `[IO.File]::WriteAllText` (replaces the file) | yes |
| `cmd /c "echo ...> file"` | yes |

So Sysmon does log overwrites when the file is replaced; only `Set-Content`'s in-place rewrite is missed.
Event 26 was also tried: a temporary `FileDeleteDetected` rule for `.dmp` (schema 4.60) logged the delete but
not the `Set-Content` overwrite. That test config was rolled back the same morning; the workstation runs the
unchanged SwiftOnSecurity config again (verified: create = 1 event 11, delete = 0 event 26).
Recorded as a narrowed known gap in the RUNBOOK.

---

## Captured alerts (real, redacted)

Extracted 2026-12-05 (stand-ins) and 2026-12-07 (real dump) from `/var/ossec/logs/alerts/alerts.json`, trimmed to
the fields a reviewer needs. **Redacted:** the computer name and account were replaced (`WIN11-LAB`, `labadmin`).
Doubled backslashes are how Wazuh stores Windows paths in EventChannel fields.

**Rule 101025 (real comsvcs LSASS dump, level 12 — 2026-12-07).** Parent is `sshd-session.exe` because the test was
sent from ubuntuai over SSH; the matched process is the `cmd /c` that carried the rundll32 comsvcs MiniDump line.

```json
{
  "timestamp": "2026-12-07T22:56:56.384+0000",
  "rule": {
    "id": "101025",
    "level": 12,
    "description": "Tripwire [T1003.001]: comsvcs.dll MiniDump run by C:\\\\Windows\\\\System32\\\\cmd.exe — LSASS memory dump attempt: \\\"c:\\\\windows\\\\system32\\\\cmd.exe\\\" /c \\\"rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump 812 C:\\\\temp\\\\lsass_ttd.dmp full\\\"",
    "mitre": { "id": [ "T1003.001" ], "tactic": [ "Credential Access" ], "technique": [ "LSASS Memory" ] },
    "groups": [ "tripwire", "credential_access", "lsass_dump" ]
  },
  "agent": { "id": "002", "name": "win11-workstation", "ip": "192.168.248.129" },
  "decoder": { "name": "windows_eventchannel" },
  "location": "EventChannel",
  "data": {
    "win": {
      "system": {
        "providerName": "Microsoft-Windows-Sysmon",
        "eventID": "1",
        "systemTime": "2026-12-07T22:56:55.3773082Z",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-LAB"
      },
      "eventdata": {
        "utcTime": "2026-12-07 22:56:50.362",
        "processId": "7208",
        "image": "C:\\\\Windows\\\\System32\\\\cmd.exe",
        "originalFileName": "Cmd.Exe",
        "commandLine": "\\\"c:\\\\windows\\\\system32\\\\cmd.exe\\\" /c \\\"rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump 812 C:\\\\temp\\\\lsass_ttd.dmp full\\\"",
        "parentImage": "C:\\\\Program Files\\\\OpenSSH\\\\sshd-session.exe",
        "parentCommandLine": "\\\"c:\\\\program files\\\\openssh/sshd-session.exe\\\" -z",
        "integrityLevel": "High",
        "user": "WIN11-LAB\\\\labadmin"
      }
    }
  }
}
```


**Rule 101025 (comsvcs MiniDump command line, level 12)**

```json
{
  "timestamp": "2026-12-05T22:23:21.486+0000",
  "rule": {
    "id": "101025",
    "level": 12,
    "description": "Tripwire [T1003.001]: comsvcs.dll MiniDump run by C:\\\\Windows\\\\System32\\\\cmd.exe — LSASS memory dump attempt: \\\"C:\\\\WINDOWS\\\\system32\\\\cmd.exe\\\" /c \\\"echo comsvcs.dll, MiniDump 999 C:\\\\temp\\\\notreal.dmp full\\\"",
    "mitre": {
      "id": [
        "T1003.001"
      ],
      "tactic": [
        "Credential Access"
      ],
      "technique": [
        "LSASS Memory"
      ]
    },
    "groups": [
      "tripwire",
      "credential_access",
      "lsass_dump"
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
        "systemTime": "2026-12-05T22:23:20.4694866Z",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-LAB"
      },
      "eventdata": {
        "utcTime": "2026-12-05 22:23:20.456",
        "processGuid": "{9de10a90-8ed8-6b14-1604-000000002b00}",
        "processId": "9172",
        "image": "C:\\\\Windows\\\\System32\\\\cmd.exe",
        "fileVersion": "10.0.26100.9549 (WinBuild.160101.0800)",
        "description": "Windows Command Processor",
        "product": "Microsoft® Windows® Operating System",
        "company": "Microsoft Corporation",
        "originalFileName": "Cmd.Exe",
        "commandLine": "\\\"C:\\\\WINDOWS\\\\system32\\\\cmd.exe\\\" /c \\\"echo comsvcs.dll, MiniDump 999 C:\\\\temp\\\\notreal.dmp full\\\"",
        "currentDirectory": "C:\\\\WINDOWS\\\\system32\\\\",
        "user": "WIN11-LAB\\\\labadmin",
        "logonGuid": "{9de10a90-3031-6b14-4852-420000000000}",
        "logonId": "0x425248",
        "terminalSessionId": "1",
        "integrityLevel": "High",
        "hashes": "MD5=040194D8B98280C088C5B435EDA3DD1F,SHA256=15CD209C995B7D3009C91CA40892D5B8F1FB162F3E5F10716642EA278E8E0D7B,IMPHASH=B0F049C014592B156EB1FA857E99CEB9",
        "parentProcessGuid": "{9de10a90-868d-6b14-e903-000000002b00}",
        "parentProcessId": "5664",
        "parentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
        "parentCommandLine": "\\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\"",
        "parentUser": "WIN11-LAB\\\\labadmin"
      }
    }
  }
}
```

**Rule 101026 (lsass + dump option command line, level 12)**

```json
{
  "timestamp": "2026-12-05T22:25:05.130+0000",
  "rule": {
    "id": "101026",
    "level": 12,
    "description": "Tripwire [T1003.001]: Command line names LSASS with a dump option (C:\\\\Windows\\\\System32\\\\cmd.exe): \\\"C:\\\\WINDOWS\\\\system32\\\\cmd.exe\\\" /c \\\"echo procdump -ma lsass.exe C:\\\\temp\\\\notreal2.dmp\\\"",
    "mitre": {
      "id": [
        "T1003.001"
      ],
      "tactic": [
        "Credential Access"
      ],
      "technique": [
        "LSASS Memory"
      ]
    },
    "groups": [
      "tripwire",
      "credential_access",
      "lsass_dump"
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
        "systemTime": "2026-12-05T22:25:07.5528133Z",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-LAB"
      },
      "eventdata": {
        "utcTime": "2026-12-05 22:25:07.544",
        "processGuid": "{9de10a90-8f43-6b14-1804-000000002b00}",
        "processId": "2496",
        "image": "C:\\\\Windows\\\\System32\\\\cmd.exe",
        "fileVersion": "10.0.26100.9549 (WinBuild.160101.0800)",
        "description": "Windows Command Processor",
        "product": "Microsoft® Windows® Operating System",
        "company": "Microsoft Corporation",
        "originalFileName": "Cmd.Exe",
        "commandLine": "\\\"C:\\\\WINDOWS\\\\system32\\\\cmd.exe\\\" /c \\\"echo procdump -ma lsass.exe C:\\\\temp\\\\notreal2.dmp\\\"",
        "currentDirectory": "C:\\\\WINDOWS\\\\system32\\\\",
        "user": "WIN11-LAB\\\\labadmin",
        "logonGuid": "{9de10a90-3031-6b14-4852-420000000000}",
        "logonId": "0x425248",
        "terminalSessionId": "1",
        "integrityLevel": "High",
        "hashes": "MD5=040194D8B98280C088C5B435EDA3DD1F,SHA256=15CD209C995B7D3009C91CA40892D5B8F1FB162F3E5F10716642EA278E8E0D7B,IMPHASH=B0F049C014592B156EB1FA857E99CEB9",
        "parentProcessGuid": "{9de10a90-868d-6b14-e903-000000002b00}",
        "parentProcessId": "5664",
        "parentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
        "parentCommandLine": "\\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\"",
        "parentUser": "WIN11-LAB\\\\labadmin"
      }
    }
  }
}
```

**Rule 101027 (.dmp file written, level 10)**

```json
{
  "timestamp": "2026-12-05T22:25:05.171+0000",
  "rule": {
    "id": "101027",
    "level": 10,
    "description": "Tripwire [T1003.001]: Memory dump file written by C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe — C:\\\\temp\\\\harmless_tripwire_test.dmp",
    "mitre": {
      "id": [
        "T1003.001"
      ],
      "tactic": [
        "Credential Access"
      ],
      "technique": [
        "LSASS Memory"
      ]
    },
    "groups": [
      "tripwire",
      "credential_access",
      "lsass_dump"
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
        "eventID": "11",
        "systemTime": "2026-12-05T22:25:07.6731907Z",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-LAB"
      },
      "eventdata": {
        "utcTime": "2026-12-05 22:25:07.672",
        "processGuid": "{9de10a90-868d-6b14-e903-000000002b00}",
        "processId": "5664",
        "image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
        "targetFilename": "C:\\\\temp\\\\harmless_tripwire_test.dmp",
        "creationUtcTime": "2026-12-05 22:25:07.672",
        "user": "WIN11-LAB\\\\labadmin"
      }
    }
  }
}
```

---

## Cleanup

**Left behind by the test:** one file, `C:\temp\harmless_tripwire_test.dmp` (the echo tests leave nothing).

**Cleanup command:** `Remove-Item C:\temp\harmless_tripwire_test.dmp -Force`

**Note:** deleting the file is Sysmon event 23 (FileDelete), not event 11, so the cleanup is not expected to raise 101027.

**Checked on win11-workstation, 2026-12-06:** the cleanup above had *not* been run after the 2026-12-05 test; the file
was found and deleted at 02:37 UTC, together with the `ttd_<n>.dmp` file from the time-to-detect run
(`del ... & echo cleanup-ok` → `cleanup-ok`).
