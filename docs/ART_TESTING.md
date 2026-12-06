# Validating a Rule with Atomic Red Team

A rule is not "done" when Wazuh accepts it. It is done when a real attack on a real endpoint produced
the alert, the time-to-detect is measured, the alert is captured, and the test left nothing behind.
The 2026-12-02 re-validation found **five detections that had silently stopped working**, so this is
also how rules are re-checked over time.

## 1. Plan the test

- Use the Atomic Red Team test for the technique when one fits, or a minimal manual equivalent
  (`sudo useradd …`, `sudo cat /proc/1/environ`). Record which.
- Read the ART test's **cleanup** section *before* running it, and write down what it creates. Many ART
  tests use fixed default names (`butter`, `evil_user`, `/tmp/evil.sh`); left behind, those looked exactly
  like a real intrusion months later (see `CASE_STUDY_butter.md`).
- Use names you will recognize later: `tripwire-ttd`, `ttd-101011-a`.
- Expect side effects in the pipeline. Level 9+ alerts reach CASEFILE; a test from Kali may produce a
  block-IP approval email. Don't approve it.

## 2. Run it and measure time-to-detect on one clock

Time-to-detect = alert timestamp − time the attack finished. Both timestamps must come from **the same
clock**: the lab VMs' clocks run ~6.8% fast (VMware ULM mode on Hyper-V) and chrony corrects them, so
comparing two VMs' clocks adds error.

```bash
# Run on: ubuntuai (the attack goes to the target over SSH; the finish time is taken on ubuntuai)
ssh -t u-webserver@192.168.248.139 'sudo useradd tripwire-ttd'; date -u +%H:%M:%S.%3N
# then read the alert time from the manager on the same host
sudo docker exec single-node-wazuh.manager-1 grep '"id":"101002"' /var/ossec/logs/alerts/alerts.json | tail -1
```

- The finish time is taken just after the command returns, so the figure slightly *understates* the true
  time-to-detect. With the clock drift, treat sub-second figures as ±0.6 s.
- When a test must run from another host (Hydra from Kali for T1110.001), say so in the record and label
  the figure as approximate.
- For frequency rules, note which event triggered the alert (101007 fired on the **8th** failed password).
- **Windows targets:** the Windows VM's clock is not synced, so send the test from ubuntuai over SSH and take a
  time **before and after** it. Use key login and a shared connection (an `ssh win11` host entry with
  `ControlMaster auto` / `ControlPersist`) so a password prompt or connection setup doesn't sit inside the window.
  Report *alert − end* to *alert − start*; if the alert arrives before the command returns, report "≤ end − start".
- If the end time comes out **earlier** than the start time, the clock stepped during the test. Discard the run
  and check `vmware-toolbox-cmd timesync status` and `chronyc sources` (see the README's Timekeeping caveat).

## 3. Capture the real alert

Copy the alert as Wazuh wrote it, trimmed to what a reviewer needs (timestamp, rule, agent, data,
location, `full_log`). Hand-written "sample" alerts drift from reality: T1548.003's sample still named
stock rule 5402 after the detection had become rule 101011, and CI now rejects a sample that names a
rule the technique doesn't define.

```bash
# Run on: ubuntuai — print the newest alert for a rule, trimmed
sudo docker exec -i single-node-wazuh.manager-1 /var/ossec/framework/python/bin/python3 - <<'PY'
import json
hit = None
for line in open("/var/ossec/logs/alerts/alerts.json", errors="ignore"):
    try:
        a = json.loads(line)
    except ValueError:
        continue
    if a.get("rule", {}).get("id") == "101002":
        hit = a
keep = {k: hit.get(k) for k in ("timestamp", "agent", "data", "location")}
keep["rule"] = {k: hit["rule"].get(k) for k in ("id", "level", "description", "mitre", "groups")}
keep["full_log"] = hit.get("full_log", "")[:240]
print(json.dumps(keep, indent=2, ensure_ascii=False))
PY
```

Check the captured alert, not just its existence: the `groups` value exposed the missing-comma bug
(`tripwiretripwire`).

## 4. Test the negatives that matter

- **False-negative test**: a variant the rule should catch (T1548.003 records that `sudo -l` is missed).
- **False-positive test** where routine activity looks similar: T1070.003 is proven silent on a normal
  shell exit (bash appending to history), not just loud on a wipe.
- **Pipeline test**: replay real events through `wazuh-logtest` after any tuning change, and include one
  event that must still alert (101001 stayed level 12 for a real `sudo cat` read).

## 5. Clean up, then prove it

Every validation record ends with a **Cleanup** section: what the test left behind, the cleanup command,
and a check that was actually run, with its result.

```bash
# Run on: ubuntu-webserver — examples of checks used in the records
getent passwd | grep -E '^(tripwire|butter|evil_user)' || echo "users: none"
sudo crontab -l -u root 2>/dev/null | grep -i tripwire || echo "root crontab: none"
ls /etc/systemd/system/ | grep -i tripwire || echo "systemd unit files: none"
systemctl is-active wazuh-agent
```

Before deleting a leftover account, check it was never used (locked password, no home, no files, no logins);
that check is part of the record too.

## 6. Write the validation record

`rules/<tactic>/<technique>/validation/art_test.md`:

| Section | Contents |
|---|---|
| Test Details | ART technique and test ID (or "Manual"), target, user, date |
| Commands Executed | exactly what ran |
| Result | which stock and Tripwire rules fired, at which level |
| Re-validation / Time-to-Detect | table of runs, plus a "How it was measured" paragraph |
| Captured alert (real) | the trimmed JSON from step 3 |
| Cleanup | what was left behind, the command, the check and its result |

Keep the record honest: when something is corrected later, add a dated correction note and leave the
original output as recorded (the T1543.002 record keeps its old T1543.003 output for that reason).

## 7. Score the rule

Set the **Confidence** line in RUNBOOK.md (it drives the README table, `coverage/` and the Navigator heatmap):

- 🟢 **High**: real captured alert, measured time-to-detect, no open false-positive issue (or one fixed and re-tested)
- 🟡 **Medium**: detects reliably, but has known noise, a narrow scope, or was only tested against a stand-in
- 🔴 **Low**: not re-tested since its last fix, or misses a variant documented in its own record

## Re-validation

Re-run the whole set after anything that can break the chain: a Wazuh, Suricata or OS upgrade, a
manager or endpoint reboot, or a change to the auditd rules. A Suricata upgrade once reset its capture
interface and left it crash-looping for months while systemd still reported it as active.
