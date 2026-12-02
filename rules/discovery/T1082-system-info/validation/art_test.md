# ART Validation: T1082 — System Information Discovery

## Test Details
- **ART Technique:** T1082
- **Test ID:** Manual (uname, id, whoami, hostname)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000)
- **Date Validated:** 2026-06-21

## Commands Executed

    uname -a && id && whoami && hostname

## Result
- **Auditd event:** Captured for each binary YES
- **Wazuh live alert rule 101014:** Fired at level 5 YES
- **MITRE mapping:** T1082 correctly tagged YES
- **Command and user captured:** hostname by auid=1000 YES

## Alert Sample

    Rule: 101014 (level 5) -> Tripwire [T1082]: System information discovery — hostname executed by 1000
    exe=/usr/bin/hostname key=tripwire_sysinfo
    AUID=u-webserver UID=u-webserver

## Auditd Rules

    -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/uname -F auid>=1000 -F auid!=-1 -k tripwire_sysinfo
    -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/id -F auid>=1000 -F auid!=-1 -k tripwire_sysinfo
    -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/whoami -F auid>=1000 -F auid!=-1 -k tripwire_sysinfo
    -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/hostname -F auid>=1000 -F auid!=-1 -k tripwire_sysinfo

## Notes
- auid>=1000 filter ensures only interactive users trigger the rule
- auid!=-1 filter excludes kernel/system processes
- Multiple commands in quick succession indicates attacker pattern

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101014 (level 5)

**Result:** ✅ Detected. Time-to-detect **~0.1 s**.

| Run (UTC) | Command | Attack finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 | `uname -a && id && whoami && hostname` | 03:21:19.108 | 03:21:19.249 | 0.141 s |

Note: ubuntu-webserver now uses Rust coreutils (`cat` runs as `/usr/lib/cargo/bin/coreutils/cat`).
The `exe=/usr/bin/...` rules still matched.

### How it was measured
Single clock: the attack was launched from ubuntuai (192.168.248.20) over SSH, the finish time was
taken on ubuntuai with `date -u` right after the SSH session closed, and the alert time was read from
`alerts.json` in the Wazuh manager container, which also runs on ubuntuai. Both timestamps therefore
come from the same clock. Caveats: ubuntuai's clock was drifting (chrony reported 67,736 ppm and a
0.56 s backward step was observed), so sub-second figures carry about ±0.6 s of noise, and the finish
time is recorded slightly after the command really finished, which biases the figure upward.
