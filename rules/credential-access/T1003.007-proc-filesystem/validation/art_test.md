# ART Validation: T1003.007 — /proc Filesystem Credential Access

## Test Details
- **ART Technique:** T1003.007
- **Test ID:** Manual (cat /proc/1/environ)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000) via sudo
- **Date Validated:** 2026-06-19

## Command Executed

    sudo cat /proc/1/environ > /dev/null

## Expected Behavior
Auditd catches the openat() syscall against /proc/1/environ and tags it
with key tripwire_proc_cred. Wazuh ingests the auditd log and matches rule 101001.

## Result
- **Auditd:** Event captured in /var/log/audit/audit.log YES
- **Wazuh logtest:** Rule 101001 fires at level 12 YES
- **Wazuh live alert:** Confirmed in alerts.log YES
- **MITRE mapping:** T1003.007 correctly tagged YES

## Wazuh Logtest Output (Phase 3)

    id: 101001
    level: 12
    description: Tripwire [T1003.007]: /proc filesystem read — possible credential harvesting
    mitre.id: T1003.007
    mitre.tactic: Credential Access
    mitre.technique: Proc Filesystem
    Alert to be generated.

## Tuning Notes
- Wazuh 4.12 has a confirmed bug: audit.exe truncated at hyphen characters
  e.g. /usr/libexec/ptyxis-agent decoded as /usr/libexec/ptyxis
  Bug reference: https://github.com/wazuh/wazuh/issues/18477 (fixed in 4.14)
- ubuntu-webserver runs GNOME desktop generating background /proc reads
- Workaround: use audit.command field (comm= value) for process identification
- Auditd rule scoped to /proc/1/environ to reduce noise from desktop processes
- Wazuh CDB list updated: echo tripwire_proc_cred:write >> /var/ossec/etc/lists/audit-keys

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101001 (level 12)

**Result:** ✅ Detected after repair. Time-to-detect **~0.4 s** (restored rule) and **~1.5 s** (persisted rule).

**What was broken:** the `tripwire_proc_cred` auditd rule was not loaded on ubuntu-webserver. The
`/etc/audit/rules.d/tripwire.rules` file had the T1003.007 heading with no rule under it, so the rule
had been added with `auditctl` only and was lost on reboot. auditd logged nothing, so 101001 could not fire.

**Fix:** restored and persisted the rule, restricted to logged-in users:

    -a always,exit -F arch=b64 -S openat -F path=/proc/1/environ -F auid>=1000 -F auid!=-1 -F key=tripwire_proc_cred

The `auid` filter was added after the unrestricted rule produced a burst of about 23 level-12 alerts
when the Wazuh agent restarted (2026-12-02 03:32:39–41 UTC), most likely from rootcheck reading /proc.

| Run (UTC) | Command | Attack finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 (restored rule, no auid filter) | `sudo cat /proc/1/environ` | 03:01:52.673 | 03:01:53.118 | 0.445 s |
| 2026-12-02 (persisted rule with auid filter) | `sudo cat /proc/1/environ` | 04:06:39.453 | 04:06:40.995 | 1.542 s |

**Still to confirm:** no 101001 burst on the next Wazuh agent restart.

### How it was measured
Single clock: the attack was launched from ubuntuai (192.168.248.20) over SSH, the finish time was
taken on ubuntuai with `date -u` right after the SSH session closed, and the alert time was read from
`alerts.json` in the Wazuh manager container, which also runs on ubuntuai. Both timestamps therefore
come from the same clock. Caveats: ubuntuai's clock was drifting (chrony reported 67,736 ppm and a
0.56 s backward step was observed), so sub-second figures carry about ±0.6 s of noise, and the finish
time is recorded slightly after the command really finished, which biases the figure upward.
