# ART Validation: T1543.003 — Create Systemd Service for Persistence

## Test Details
- **ART Technique:** T1543.003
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
- **MITRE mapping:** T1543.003 correctly tagged YES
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
time is recorded slightly after the command really finished, which biases the figure upward.
