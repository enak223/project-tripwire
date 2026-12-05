# ART Validation: T1543.002 — Create Systemd Service for Persistence

> **ID correction (2026-12-05):** this rule was mapped to T1543.003, which is ATT&CK's *Windows Service*
> sub-technique. Systemd services are **T1543.002**. The rule, Sigma tag, folder and docs now use T1543.002.
> Test output and captured alerts below are kept exactly as recorded, so they still show the old tag.

## Test Details
- **ART Technique:** T1543.002
- **Test ID:** Manual (tee service file)
- **Executed On:** ubuntu-webserver (192.168.248.139)
- **Executed By:** u-webserver (auid=1000) via sudo
- **Date Validated:** 2026-06-20

## Commands Executed

    sudo tee /etc/systemd/system/tripwire-test.service << EOF
    [Unit]
    Description=Tripwire T1543.003 Test Service
    [Service]
    ExecStart=/bin/bash -c echo tripwire-test
    [Install]
    WantedBy=multi-user.target
    EOF
    sudo systemctl daemon-reload
    sudo rm /etc/systemd/system/tripwire-test.service

## Result
- **Auditd event:** Captured in /var/log/audit/audit.log YES
- **Wazuh live alert rule 101009:** Fired at level 11 YES
- **MITRE mapping:** tagged T1543.003 at the time; that ID is ATT&CK's *Windows Service*. Corrected to T1543.002 (Systemd Service) on 2026-12-05
- **File path captured:** /etc/systemd/system/tripwire-test.service YES

## Alert Samples

    Rule: 101009 (level 11) -> Tripwire [T1543.003]: Systemd service file created or modified by tee
    PATH: name=/etc/systemd/system/tripwire-test.service nametype=CREATE

    Rule: 101009 (level 11) -> Tripwire [T1543.003]: Systemd service file created or modified by rm
    PATH: name=/etc/systemd/system/tripwire-test.service nametype=DELETE

## Notes
- Both CREATE and DELETE operations trigger the rule
- The audit.command field correctly identifies the creating process (tee)
- negate filter excludes known package managers: systemd|snapd|apt|dpkg|snap|update
- Auditd rules added to /etc/audit/rules.d/tripwire.rules on ubuntu-webserver

---

## Re-validation 2026-12-02 — Time-to-Detect

**Rule:** 101009 (level 11)

**Result:** ✅ Detected. Time-to-detect **~0.9 s**.

| Run (UTC) | Command | Attack finished | Alert | Time-to-detect |
|---|---|---|---|---|
| 2026-12-02 | `echo "[Unit]" \| sudo tee /etc/systemd/system/tripwire-ttd.service` | 03:18:36.996 | 03:18:37.922 | 0.926 s |

Cleanup: `sudo rm /etc/systemd/system/tripwire-ttd.service` run immediately after.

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

**Rule 101009**

```json
{
  "timestamp": "2026-12-02T01:16:15.409+0000",
  "rule": {
    "id": "101009",
    "level": 11,
    "description": "Tripwire [T1543.003]: Systemd service file created or modified by systemctl — possible persistence",
    "mitre": [
      "T1543.003"
    ]
  },
  "agent": {
    "id": "003",
    "name": "ubuntu-webserver"
  },
  "location": "/var/log/audit/audit.log",
  "exe": "/usr/bin/systemctl",
  "full_log": "type=SYSCALL msg=audit(1796174177.434:46087): arch=c000003e syscall=88 success=yes exit=0 a0=583f1a87e520 a1=583f1a87ecf0 a2=0 a3=0 items=3 ppid=37914 pid=37915 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts"
}
```

Captured when the test service was enabled (`systemctl`, syscall 88 = symlink). `auid=4294967295` means no
login ID was attached to that session.

---

## Cleanup

**Left behind by the test:** a unit file in `/etc/systemd/system/` per run (`tripwire-test.service`,
`tripwire-ttd.service`).

**Cleanup command:** `sudo rm /etc/systemd/system/<name>.service && sudo systemctl daemon-reload`

**Checked on ubuntu-webserver, 2026-12-04:** `ls /etc/systemd/system/ | grep -i tripwire` → none; `systemctl list-units --all | grep -i tripwire` → none.
