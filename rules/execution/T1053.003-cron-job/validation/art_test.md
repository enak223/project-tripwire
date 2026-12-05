# ART Validation: T1053.003 — Cron Job Persistence

## Test Details
- **ART Technique:** T1053.003
- **Test ID:** Manual (crontab modification)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000)
- **Date Validated:** 2026-06-19

## Commands Executed

    (crontab -l 2>/dev/null; echo "* * * * * echo tripwire-test") | crontab -
    (crontab -l 2>/dev/null; echo "* * * * * echo tripwire-test2") | crontab -
    (crontab -l 2>/dev/null; echo "* * * * * echo tripwire-test3") | crontab -
    (crontab -l 2>/dev/null; echo "* * * * * echo tripwire-test4") | crontab -

## Result
- **Syslog event:** Captured via journald -> Wazuh agent YES
- **Wazuh built-in rule 2832:** Fired at level 5 YES
- **Wazuh Tripwire rule 101005:** Fired at level 10 YES
- **MITRE mapping:** T1053.003 correctly tagged YES

## Alert Sample

    Rule: 101005 (level 10) -> Tripwire [T1053.003]: Crontab entry modified
    Jun 19 23:34:46 u-webserver crontab[48516]: (u-webserver) REPLACE (u-webserver)

## Notes
- Detection relies on Wazuh built-in syslog/journald parsing (rule 2832)
- No auditd dependency — journald captures crontab activity natively
- Clean detection with no false positives observed
- Auditd rules for /etc/cron.d also in place as secondary coverage

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101005 (level 10)

**Result:** ✅ Detected. Time-to-detect **~0.6 s**.

| Run (UTC) | Command | Attack finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 | `(crontab -l; echo "* * * * * echo tripwire-ttd") \| crontab -` | 03:15:24.241 | 03:15:24.859 | 0.618 s |

Cleanup: the `tripwire-ttd` line was removed immediately after.

**Cleanup gap found:** three of the four June test jobs (`tripwire-test`, `-test2`, `-test4`) were still
in u-webserver's crontab, running every minute since 2026-06-19. Root's crontab also held
`* * * * * /tmp/evil.sh`, installed from `/tmp/persistevil` on 2026-06-14 17:52:42 (Atomic Red Team
T1053.003 test 1, cleanup never run). Because `/tmp` is world-writable, that entry was a working
privilege-escalation path. Both crontabs were saved as evidence and cleaned on 2026-12-02.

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

**Rule 101005**

```json
{
  "timestamp": "2026-12-02T14:32:44.382+0000",
  "rule": {
    "id": "101005",
    "level": 10,
    "description": "Tripwire [T1053.003]: Crontab entry modified — possible scheduled task persistence",
    "mitre": [
      "T1053.003"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "journald",
  "srcip": null,
  "full_log": "Dec 02 14:32:42 u-webserver crontab[15295]: (u-webserver) REPLACE (u-webserver)"
}
```

---

## Cleanup

**Left behind by the test:** one crontab line per run (`tripwire-test` to `tripwire-test4`, `tripwire-ttd`).

**Cleanup command:** `crontab -l | grep -v tripwire | crontab -` (for each user that ran the test)

**Checked on ubuntu-webserver, 2026-12-04:** `sudo crontab -l -u root | grep -i tripwire` and the same for `u-webserver` → none;
`sudo grep -rl -i tripwire /etc/cron* /var/spool/cron` → none; `ls -la /tmp | grep -iE 'tripwire|butter'` → none.
The June leftovers described above were removed on 2026-12-02.
