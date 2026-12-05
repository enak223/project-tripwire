# ART Validation: T1136.001 — Local Account Creation

## Test Details
- **ART Technique:** T1136.001
- **Test ID:** Manual (useradd)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000) via sudo
- **Date Validated:** 2026-06-19

## Commands Executed

    sudo useradd tripwire-test
    sudo useradd tripwire-test2
    sudo useradd tripwire-test3
    sudo useradd tripwire-test4

## Result
- **Syslog event:** Captured via journald → Wazuh agent YES
- **Wazuh built-in rule 5902:** Fired at level 8 YES
- **Wazuh Tripwire rule 101002:** Fired at level 10 YES
- **MITRE mapping:** T1136.001 correctly tagged YES

## Alert Sample

    Rule: 101002 (level 10) -> Tripwire [T1136.001]: New local user account created
    User: tripwire-test4
    Jun 19 23:34:46 u-webserver useradd[48510]: new user: name=tripwire-test4, UID=1005

## Notes
- Detection relies on Wazuh built-in syslog/journald parsing (rule 5902)
- No auditd dependency — journald captures useradd natively
- Clean detection with no false positives observed

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101002 (level 10)

**Result:** ✅ Detected. Time-to-detect **~1.2 s**.

| Run (UTC) | Command | Attack finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 | `sudo useradd tripwire-ttd` | 03:03:10.369 | 03:03:11.559 | 1.190 s |

Cleanup: `sudo userdel tripwire-ttd` run immediately after.

**Related cleanup:** the `butter` (GID 0, home `/root`) and `evil_user` accounts described in
`CASE_STUDY_butter.md` match Atomic Red Team T1136.001 tests 3 and 1 default values exactly. Both
accounts (and `art`) no longer exist on ubuntu-webserver as of 2026-12-02.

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

**Rule 101002**

```json
{
  "timestamp": "2026-12-02T17:37:03.679+0000",
  "rule": {
    "id": "101002",
    "level": 10,
    "description": "Tripwire [T1136.001]: New local user account created — possible persistence mechanism",
    "mitre": [
      "T1136.001"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "journald",
  "srcip": null,
  "full_log": "Dec 02 17:37:02 u-webserver useradd[18633]: new user: name=casefile-test, UID=1007, GID=1007, home=/home/casefile-test, shell=/bin/sh, from=/dev/pts/2"
}
```

Captured during CASEFILE testing on 2026-12-02 (user `casefile-test`), the same rule path as the ART test.

---

## Cleanup

**Left behind by the test:** one local account and its private group per run.

**Cleanup command:** `sudo userdel <name>` (add `-r` if the account got a home directory)

**Cleanup gap found 2026-12-04:** three June accounts, `tripwire-test`, `tripwire-test2` and `tripwire-test4`
(UID 1003–1005), still existed. Before removal they were checked: all locked (`passwd -S` → `L` since 2026-06-19),
no extra groups or sudoers entries, no home directory, no owned files or processes, and no logins (`last`).
They were removed with `sudo userdel`.

**Checked on ubuntu-webserver, 2026-12-04:** `getent passwd | grep -E '^(tripwire|butter|evil_user)'` → none; `getent group` with the same pattern →
none.
