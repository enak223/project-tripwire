# ART Validation: T1548.003 — Sudo and Sudo Caching

## Test Details
- **ART Technique:** T1548.003
- **Test ID:** Manual (sudo execution)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000)
- **Date Validated:** 2026-06-21

## Commands Executed

    sudo id
    sudo whoami
    sudo -l

## Result
- **Syslog event:** Captured via journald -> Wazuh agent YES
- **Wazuh rule 5402:** Fired at level 3 YES
- **MITRE mapping:** T1548.003 correctly tagged YES
- **Command captured in alert:** COMMAND=/usr/bin/id YES

## Alert Sample

    Rule: 5402 (level 3) -> Successful sudo to ROOT executed.
    User: root
    Jun 21 13:xx:xx u-webserver sudo[xxxx]: u-webserver : TTY=/dev/pts/0 ;
    PWD=/home/u-webserver ; USER=root ; COMMAND=/usr/bin/id

## Detection Gap — sudo -l
sudo -l does NOT generate a syslog entry on Ubuntu 22.04 because it only
lists permissions without executing a command. Auditd execve watching for
/usr/bin/sudo also does not reliably catch it due to the PAM authentication
pathway used by sudo on Ubuntu 22.04.

Workaround: Monitor for sudo -l via pam_tty_audit if required in production.

## Notes
- Detection relies on Wazuh built-in syslog/journald parsing (rule 5402/5403)
- No custom auditd rule needed for sudo-to-root execution
- T1548.003 MITRE mapping already present in built-in Wazuh rules
- Tripwire rule 101011 restores this detection alongside T1562.001 overwrite

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101011 (level 3)

**Result:** ✅ Detected after repair.

**What was broken:** 101011 was unreachable. Stock rule 5407 ("Successful sudo executed",
`USER=\S+`) sits before it under the same parent (5400), and the broken 5402 overwrite (see T1562.001)
never matched, so 5407 caught every sudo. Confirmed live: `sudo id` at 03:23:38 UTC alerted as
**5407**, not 101011. The June record above shows rule 5402 firing with placeholder values
(`13:xx:xx`, `sudo[xxxx]`), so 101011 had not been observed firing before.

Note: ubuntu-webserver runs **sudo-rs 0.2.13**. Its log line keeps the classic format
(`TTY=/dev/pts/1 ; PWD=... ; USER=root ; COMMAND=...`), so the stock sudo decoder still works.

**Fix (commit b99110d):** 101011 is now a child of stock 5402, after 101015.

| Run (UTC) | Command | Command finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 | `sudo id` | 14:46:28.636 | 14:46:35.035 (101011) | 6.4 s* |
| 2026-12-03 | `sudo /usr/bin/echo ttd-101011-a` | 18:14:06.175 | 18:14:06.606 (101011) | **0.4 s** |

\* Measured within 90 s of a manager restart; both test alerts arrived in one batch. Re-measured on
2026-12-03 with the manager running quietly for about 40 minutes: 0.4 s. The re-measurement was also taken
after removing a duplicate log source on ubuntu-webserver (the agent read both journald and
`/var/log/auth.log`), so it reflects one copy of each event, read from journald.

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

**Rule 101011**

```json
{
  "timestamp": "2026-12-03T18:14:06.606+0000",
  "rule": {
    "id": "101011",
    "level": 3,
    "description": "Tripwire [T1548.003]: Sudo to root executed — /usr/bin/echo ttd-101011-a",
    "mitre": [
      "T1548.003"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "journald",
  "full_log": "Dec 03 18:14:09 u-webserver sudo[8561]: u-webserver : TTY=/dev/pts/1 ; PWD=/home/u-webserver ; USER=root ; COMMAND=/usr/bin/echo ttd-101011-a"
}
```

The time-to-detect test from the re-validation above (`ttd-101011-a`).

---

## Cleanup

**Left behind by the test:** a cached sudo credential for the test user's terminal, which expires on its own (15 minutes by
default).

**Cleanup command:** `sudo -k` drops it right away.
