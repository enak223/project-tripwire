# Writing a Tripwire Rule

A Tripwire detection is a chain: **telemetry → Wazuh decoder → stock parent rule → Tripwire rule**.
Most rule bugs found in this repo were not in the matching logic but in the chain around it: the wrong
parent, a parent that never fires, a missing comma, or a log source that silently stopped.

## 1. Pick the technique and the telemetry

- Map to **ATT&CK v18.1** (see the main README for why not v19+). Check the ID on attack.mitre.org *and*
  that the name matches what you detect: T1543.003 is *Windows Service*; systemd is **T1543.002**. CI now
  catches this (`scripts/check_attack_ids.py`), but only after you push.
- Choose the narrowest source that sees the behavior:

| Behavior | Source | Example in the repo |
|---|---|---|
| File reads/writes, specific syscalls | auditd (syscall rule with a `key`) | T1003.007, T1070.003, T1543.002 |
| Account and cron changes | journald/syslog (stock decoders) | T1136.001 (stock 5902), T1053.003 (stock 2832) |
| Authentication failures | sshd via journald | T1110.001 (stock 5712 / 5763) |
| sudo | journald (stock 5402) | T1548.003, T1562.001 |
| Network scans | Suricata eve.json | T1046 |
| Agent health | Wazuh itself (stock 506) | T1562.001 (101010) |

## 2. Write the auditd rule (Linux)

- Use the **syscall form**, not `-w` watches, when you need filters:
  `-a always,exit -F arch=b64 -S openat -F path=/proc/1/environ -F auid>=1000 -F auid!=-1 -F key=tripwire_proc_cred`
- **Filter on `auid`** (the login user). `auid>=1000 -F auid!=-1` keeps reads by people and drops daemons
  with no login session. Without it, the Wazuh agent's own `ps -p` checks produced 750 level-12 alerts in
  one burst.
- Name the key `tripwire_<what>` and add it to `/var/ossec/etc/lists/audit-keys` on the manager (README
  setup step 2).
- Put it in `auditd/audit.rules` and load with `sudo augenrules --load`. Check it **survives a reboot**:
  `sudo auditctl -l | grep -c tripwire` (19 today). The T1003.007 rule was missing after a reboot until the 2026-12-02 re-validation caught it.

## 3. Write the Wazuh rule

```xml
<group name="tripwire,">              <!-- trailing comma: required -->
  <rule id="101001" level="12">
    <if_sid>80700</if_sid>            <!-- stock auditd parent -->
    <field name="audit.key">tripwire_proc_cred</field>
    <description>Tripwire [T1003.007]: /proc/1/environ read — possible credential harvesting</description>
    <mitre><id>T1003.007</id></mitre>
    <group>credential_access,proc_filesystem,</group>
  </rule>
</group>
```

Rules of the road, each learned the hard way:

- **IDs** live in 101000–101999. Overwriting a stock rule (`overwrite="yes"`, like 86601) is the only exception.
- **Group names end with a comma.** Wazuh joins the outer and inner group text. Without the comma every
  alert carried `tripwiretripwire`, and `rule.groups: tripwire` matched nothing.
- **Pick a parent that actually fires.** Look at the parent's own `<if_sid>`/`<if_matched_sid>`. 101007 was
  a child of 5720, which counts only 5716 events; current OpenSSH lines end as 5760, so 5720 never fired.
  The right parent was 5763. Prove it with a live test, not just `wazuh-logtest` on one line.
- **First match wins among siblings.** Wazuh tries a parent's children in load order and stops at the first
  match; stock children load before yours. A child of 5400 never ran because stock 5407 matched every sudo.
  Hang specific rules off the most specific stock parent (5402) and order specific before general
  (101015 before 101011).
- **OS_Regex is not regex.** In `<regex>`, `.` is a literal dot and there is no `(a|b)` alternation. Use
  `<regex type="pcre2">` or `<field ... type="pcre2">` for real regular expressions.
- **Frequency needs a timeframe.** `<if_matched_sid>` + `<same_source_ip/>` only work with
  `frequency`/`timeframe`. To raise a stock frequency rule, use a plain `<if_sid>` child.
- **Base rules at level 0** (`noalert="1"`) let several children share one match (101003, 101008, 101013).

## 4. Tune false positives without blind spots

- Lower noise to **level 3** in a child rule instead of deleting it: it stays searchable but below
  CASEFILE's level-9 forwarding threshold (101018–101020).
- **Never whitelist by program name alone** when the program can be the attack. `ps eww -p 1` *is*
  T1003.007, so 101018 matches `ps` *and* cwd `/var/ossec` *and* no login session.
- Prefer facts about the event over names: `audit.success: no` (nothing was read), `auid` (no login session),
  open flags (101016 silences bash's history *append*, not bash).
- Wazuh 4.12's stock decoder cuts `audit.exe` at the first `-` or `.`; Tripwire ships a patched auditd decoder
  (backported from 4.14). On a manager without it, match `audit.command` instead.
- Extending a stock decoder from your own file does not work: the stock sibling chain never reaches it. Use
  Wazuh's copy-exclude-edit process, and confirm a new field with `wazuh-logtest` before relying on it.

## 5. Test before restarting the manager

```bash
# Run on: ubuntuai
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t   # syntax: restart only if this passes
echo '<raw log line>' | sudo docker exec -i single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

- `wazuh-logtest` with a **real log line** (copy `full_log` from an alert) shows the decoder, the rule ID,
  the level and the groups.
- `tripwire_rules.xml` lives in the manager's `/var/ossec/etc` volume; a plain `docker restart` does not
  re-copy host config files. Edit in place, then `wazuh-control restart` inside the container.
- Avoid restarting the manager right at midnight UTC: it can skip compressing the previous day's alerts.

## 6. Repo layout and generated files

```
rules/<tactic>/<technique-id>-<slug>/
  wazuh_rule.xml      identical copy of the rule(s) in wazuh/tripwire_rules.xml (CI compares them)
  sigma_rule.yml      Sigma companion (see SIGMA_CONVERSION.md)
  RUNBOOK.md          title "# RUNBOOK: <ID> — <ATT&CK name>", plus a **Confidence:** line
  validation/art_test.md, validation/alert_sample.json
```

Then regenerate and check everything locally, the same way CI does:

```bash
python3 scripts/validate_rules.py
python3 scripts/check_attack_ids.py
python3 scripts/compile_sigma.py
python3 scripts/generate_navigator.py && python3 scripts/coverage_report.py
```

## Checklist

- [ ] ATT&CK ID and name verified (v18.1); folder tactic is one of the technique's tactics
- [ ] auditd rule with `auid` filter and `tripwire_` key; key in `audit-keys`; survives reboot
- [ ] Wazuh rule: ID in range, group commas, parent proven to fire, specific-before-general order
- [ ] `wazuh-analysisd -t` passes; `wazuh-logtest` shows the expected rule and groups
- [ ] Live test, captured alert, cleanup (ART_TESTING.md)
- [ ] Sigma rule compiles; runbook has a Confidence line; generated files regenerated; CI green
