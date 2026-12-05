# ART Validation: T1070.003 — Clear Command History

## Test Details
- **ART Technique:** T1070.003
- **Test ID:** Manual (truncate .bash_history)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000)
- **Date Validated:** 2026-06-19

## Commands Executed

    history -c
    cat /dev/null > ~/.bash_history

## Result
- **Auditd event:** Captured in /var/log/audit/audit.log YES
- **ausearch:** key=tripwire_clear_history, comm=bash, path=/home/u-webserver/.bash_history YES
- **Wazuh live alert rule 101004:** Fired at level 9 YES
- **MITRE mapping:** T1070.003 correctly tagged YES

## Alert Sample

    Rule: 101004 (level 9) -> Tripwire [T1070.003]: .bash_history modified
    comm="bash" exe="/usr/bin/bash" key="tripwire_clear_history"
    PATH: name="/home/u-webserver/.bash_history"

## Tuning Notes
- Initial auditd rule watched all of /home — caused FP noise from gvfsd-metadata
- Narrowed to watch only .bash_history files specifically
- Wazuh CDB list required: echo tripwire_clear_history:write >> /var/ossec/etc/lists/audit-keys
- Wazuh 4.12 audit.exe bug workaround: use audit.command field for negate filtering

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101004 (level 9)

**Result:** ✅ Detected after repair. Time-to-detect **~0.5 s**. Negative test passed.

**What was broken:** 101004 excluded any event whose `audit.command` matched
`...|bash|sh|vim|nano|cp|mv`. The wipe `cat /dev/null > ~/.bash_history` is performed by bash
(the `>` redirect), so it was filtered out. auditd logged the event (`syscall=257 a2=241 comm="bash"`)
but no alert fired (test at 2026-12-02 03:04:16 UTC). The filter also matched substrings, so `sh`
excluded `zsh`, `dash` and `ssh`, and `cp` excluded `scp`.

**Fix (commit e121c55):** decide by *how* the file is opened, not by which program opens it.
Evidence from the host showed bash appends on exit (`openat a2=401`, O_WRONLY|O_APPEND) and then
chowns the file (`syscall=92`), while the wipe truncates (`a2=241`, O_WRONLY|O_CREAT|O_TRUNC).
`auditctl` rule loads also carry the key. New children of 101003, first match wins:
- 101016 (silent): bash appending or chowning the file
- 101017 (silent): auditctl loading the watch rule
- 101004 (alert): everything else (truncation, deletion, relink, any other writer)

Wazuh's audit decoder does not extract `a0`–`a3`, so 101016 matches the raw log text with pcre2.

| Run (UTC) | Command | Attack finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 (positive) | `cat /dev/null > ~/.bash_history` | 14:52:46.870 | 14:52:47.326 | 0.456 s |

**Negative test:** an interactive `bash` shell was started and exited on ubuntu-webserver around
14:58 UTC. auditd recorded the append (`syscall=257 a2=401 comm="bash"`) and the chown
(`syscall=92 comm="bash"`). No 101004 alert was raised.

**Known false positive:** bash trimming a history file that has grown past `HISTFILESIZE` looks like a truncation.

### How it was measured
Single clock: the attack was launched from ubuntuai (192.168.248.20) over SSH, the finish time was
taken on ubuntuai with `date -u` right after the SSH session closed, and the alert time was read from
`alerts.json` in the Wazuh manager container, which also runs on ubuntuai. Both timestamps therefore
come from the same clock. Caveats: ubuntuai's clock was drifting (chrony reported 67,736 ppm and a
0.56 s backward step was observed), so sub-second figures carry about ±0.6 s of noise, and the finish
time is recorded slightly after the command really finished, which biases the figure slightly downward
(the true time-to-detect is a little longer than the figure shown).

---

## Captured alert (real)

Extracted on 2026-12-04 from the Wazuh manager's alert log (`/var/ossec/logs/alerts/`), trimmed to the
fields a reviewer needs; `full_log` is cut at 240 characters. Earlier "Alert Sample" sections in this record
are hand-written summaries, not captured output.

**Rule 101004**

```json
{
  "timestamp": "2026-12-02T14:52:47.326+0000",
  "rule": {
    "id": "101004",
    "level": 9,
    "description": "Tripwire [T1070.003]: .bash_history modified by bash (syscall 257) — possible anti-forensics",
    "mitre": [
      "T1070.003"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "/var/log/audit/audit.log",
  "srcip": null,
  "full_log": "type=SYSCALL msg=audit(1796223168.145:39470): arch=c000003e syscall=257 success=yes exit=3 a0=ffffffffffffff9c a1=5dbb5020f260 a2=241 a3=1b6 items=1 ppid=15639 pid=15640 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 s"
}
```

---

## Cleanup

**Left behind by the test:** an empty `~/.bash_history` for the test user. Cleared history cannot be restored, so
run this test only on an account whose history you don't need.

**Cleanup command:** none possible or needed.
