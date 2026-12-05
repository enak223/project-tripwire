# ART Validation: T1562.001 — Disable or Modify Security Tools

## Test Details
- **ART Technique:** T1562.001
- **Test ID:** Manual (systemctl stop wazuh-agent)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000) via sudo
- **Date Validated:** 2026-06-20

## Commands Executed

    sudo systemctl stop wazuh-agent
    sudo systemctl start wazuh-agent  # cleanup

## Result
- **Wazuh rule 506:** Fired — Agent stopped YES
- **Wazuh Tripwire rule 101010:** Fired at level 14 YES
- **MITRE mapping:** T1562.001 correctly tagged YES
- **Agent disconnection confirmed:** agent_control -l shows Disconnected YES

## Alert Sample

    Rule: 101010 (level 14) -> Tripwire [T1562.001]: Wazuh agent on ubuntu-webserver stopped
    ossec: Agent stopped: ubuntu-webserver->any

## Engineering Notes

### Wazuh Child Rule File Load Order Bug
Custom rules in /var/ossec/etc/rules/ cannot chain from built-in rules
in /var/ossec/ruleset/rules/ as child rules (via if_sid) because Wazuh
processes child rules only for rules in the same file or loaded before.

Confirmed on Wazuh 4.12.0: github.com/wazuh/wazuh/issues/20146
Workaround used: Chain from rule 506 (internal Wazuh message, not syslog)
which works because 506 is in a different rule processing path.

### Layer 2 Detection (sudo disable)
Rule 5402 overwrite="yes" implemented to catch sudo-based security tool
disabling. The overwrite is necessary because the built-in 5402/5403 rules
intercept the event before custom child rules can evaluate it.

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101010 and 101015 (level 14)

**Result:** ✅ Layer 1 detected (≤ ~8 s). ✅ Layer 2 detected after repair.

**Layer 1 (101010, agent stopped):** `sudo systemctl stop wazuh-agent` on ubuntu-webserver.
SSH login at 03:29:36.940 UTC, 101010 at 03:29:44.879 UTC. The exact moment sudo ran was not recorded
(one password retry in between), so time-to-detect is **≤ ~8 s**. The agent itself stopped cleanly in
about 2 s: the systemd journal on ubuntu-webserver shows `Stopping wazuh-agent` at 03:29:41 and `Stopped` at
03:29:43 UTC, with every daemon ending normally (no forced kill).

*Correction (2026-12-04): an earlier version of this record said the agent took about 95 s to stop. The journal
does not support that: this stop took 2 s, and the next two stops (2026-12-03) took 4 s and 2 s. The journal and
the alert come from two different VM clocks, so they are not combined into a tighter time-to-detect.*

**Layer 2 (sudo, previously the 5402 overwrite):** never worked. The deployed override used
`<match>COMMAND=.*systemctl stop.*auditd|...</match>`; `<match>` is a plain string match, so `.*` was
literal. The per-technique version used `<regex>` with `(stop|disable|mask)`, which OS_Regex does not
support. In addition, the sudo log line for stopping the agent was never forwarded: it races the
agent's own shutdown. Layer 1 is the reliable signal for agent tampering.

**Fix (commit b99110d):** removed the 5402 overwrite. New rule 101015 is a child of stock 5402
using `type="pcre2"`, ordered before 101011 (first match wins). Tested offline against 8 commands
(4 that must alert, including `--now disable` and `service ... stop`; 4 that must not, including
`restart` and `stop nginx`).

| Run (UTC) | Command | Command finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 | `sudo systemctl stop auditd-tripwire-test` (non-existent unit, nothing stopped) | 14:46:28.636 | 14:46:35.035 (101015) | 6.4 s* |
| 2026-12-03 | `sudo systemctl stop fail2ban-ttd-101015.service` (non-existent unit, nothing stopped) | 18:15:20.582 | 18:15:22.290 (101015) | **1.7 s** |

\* Measured within 90 s of a manager restart; both test alerts arrived in one batch. Re-measured on
2026-12-03 with the manager running quietly for about 40 minutes: 1.7 s. The re-measurement was also taken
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

**Rule 101010**

```json
{
  "timestamp": "2026-12-03T18:05:31.252+0000",
  "rule": {
    "id": "101010",
    "level": 14,
    "description": "Tripwire [T1562.001]: Wazuh agent on ubuntu-webserver stopped — possible security tool impairment",
    "mitre": [
      "T1562.001"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "wazuh-remoted",
  "srcip": null,
  "full_log": "ossec: Agent stopped: 'ubuntu-webserver->any'."
}
```

**Rule 101015**

```json
{
  "timestamp": "2026-12-03T18:15:22.290+0000",
  "rule": {
    "id": "101015",
    "level": 14,
    "description": "Tripwire [T1562.001]: Security tool stopped or disabled via sudo — /usr/bin/systemctl stop fail2ban-ttd-101015.service",
    "mitre": [
      "T1562.001"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "journald",
  "srcip": null,
  "full_log": "Dec 03 18:15:20 u-webserver sudo[8623]: u-webserver : TTY=/dev/pts/1 ; PWD=/home/u-webserver ; USER=root ; COMMAND=/usr/bin/systemctl stop fail2ban-ttd-101015.service"
}
```

---

## Cleanup

**Left behind by the test:** a stopped Wazuh agent, which means no telemetry from ubuntu-webserver until it is started again.

**Cleanup command:** `sudo systemctl start wazuh-agent`

**Checked on ubuntu-webserver, 2026-12-04:** `systemctl is-active wazuh-agent` → `active`. The 2026-12-02 Layer 2 test used a unit that does not exist
(`auditd-tripwire-test`), so nothing was stopped.
