# Writing and Compiling the Sigma Companion Rule

Every Tripwire detection has a Sigma rule next to its Wazuh rule, so the same logic can run in other
SIEMs. `scripts/compile_sigma.py` validates every Sigma rule and compiles it to Splunk SPL, Elastic
Lucene and Elastic EQL; CI fails if a rule does not validate or a compiled query is out of date. How the
compiled output and field mappings are organized is in [`sigma/README.md`](../sigma/README.md); this guide
is about writing the rule so it survives that step.

## A rule that passes

```yaml
title: OS Credential Dumping via /proc Filesystem
id: a8e5c3b2-1f4d-4e9a-b7c6-2d8f0e3a5c91     # a real UUID
status: test                                 # "test" until validated against live telemetry
description: >
  Detects reads of /proc/1/environ, which can expose secrets in environment variables.
references:
  - https://attack.mitre.org/techniques/T1003/007/
author: Eliezer Fuentes
date: 2026/06/19
tags:
  - attack.credential-access                 # tactic: hyphens, not underscores
  - attack.t1003.007
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: SYSCALL
    key: tripwire_proc_cred
  condition: selection
falsepositives:
  - Security agents inspecting processes
level: high
```

## The mistakes CI now catches (all found in this repo on 2026-12-05)

| Mistake | What happened | Fix |
|---|---|---|
| `id` is not a UUID | 8 of 10 rules had made-up IDs like `e1f7g5h4-…`; pySigma refuses to load them | Generate a real UUID once, then never change it |
| Pipe aggregation (`\| count() by src_ip > 8`) | Deprecated Sigma syntax that current tools cannot convert | Write a **correlation rule** (below) |
| Detection defined but unused | T1053.003 listed keywords that the condition never referenced | Every selection must appear in `condition` |
| Underscore tactic tags (`attack.credential_access`) | Old style; the current convention is hyphens | `attack.credential-access` |

The eight replacement IDs (and T1110.001's base rule) were derived reproducibly, so they can be
regenerated if ever lost:

```python
import uuid
ns = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/enak223/project-tripwire")
print(uuid.uuid5(ns, "sigma/T1110.001"))
```

## Thresholds: correlation rules

Counting ("8 failures from one IP in 2 minutes") is a Sigma **correlation**: a base rule with a `name`,
plus a correlation document in the same file, separated by `---`. T1110.001:

```yaml
title: SSH Failed Login
id: 31391647-0665-5ed4-a206-1bc976a59659
name: tripwire_ssh_failed_login
logsource:
  product: linux
  service: sshd
detection:
  keywords:
    - 'Failed password'
    - 'Invalid user'
  condition: keywords
level: low
---
title: SSH Brute Force — Password Guessing
id: bc3df5be-139c-527c-94d8-560bfe6e3824
correlation:
  type: event_count
  rules:
    - tripwire_ssh_failed_login
  group-by:
    - src_ip
  timespan: 2m
  condition:
    gte: 8
level: high
```

Match the Wazuh rule's threshold (here stock 5712/5763: 8 events in 120 s) so both formats mean the same thing.
It compiles to `stats count … | search event_count >= 8` in SPL and `sequence by source.ip … with runs=8` in EQL.

## Field names and log sources

- Use the **Sigma taxonomy** log sources (`product: linux` with `service: auditd`, `syslog` or `sshd`;
  `product: suricata`; `product: windows` with a Sysmon category such as `registry_set`). The field
  mappings in `sigma/backends/` are keyed on them.
- Windows rules use **Sysmon's own field names** (`Image`, `TargetObject`), as SigmaHQ rules do, not Wazuh's
  `win.eventdata.*` names. Each backend's own Windows pipeline maps them, and Tripwire's pipeline adds the
  Sysmon channel and event code. A new Sysmon category needs one more `add_condition` entry in each file.
- Use the field names the raw log has (`type`, `key`, `exe`, `comm` for auditd; `program`, `message` for
  syslog). The backends translate them: for example `exe` becomes `process.executable` for Elastic, and
  `program` becomes `process` for Splunk. A field the mapping doesn't know passes through unchanged, so
  check the compiled query.
- Free-text keywords are fine for Splunk, Lucene and EQL, but Elastic's ES|QL backend can't express them,
  which is why ES|QL is not compiled.

## Compile and check

```bash
pip install pyyaml pysigma==2.4.0 pysigma-backend-splunk==3.0.1 pysigma-backend-elasticsearch==2.2.0
python3 scripts/compile_sigma.py           # validate + write sigma/compiled/
python3 scripts/compile_sigma.py --check   # what CI runs
```

- Versions are pinned so the compiled output does not change underneath you; upgrading them is a deliberate
  commit that regenerates `sigma/compiled/`.
- ATT&CK tags are validated against **v18.1**, the version the library maps to. Plain `sigma check` uses the
  newest ATT&CK and will flag T1562.001 and `defense-evasion`, which v19 retired.

## Adding a target

1. Install the backend and add a row to `TARGETS` in `scripts/compile_sigma.py`
   (output folder, file extension, backend class, the backend's built-in Windows pipeline, pipeline file).
2. If the official backend has no pipeline for Linux auditd/syslog, add one in `sigma/backends/`, keyed on
   `logsource` like the existing two.
3. Run the compiler, review a few queries by hand, add the package to the CI `pip install` line, and commit
   the new `sigma/compiled/<target>/` folder.

The compiled queries are validated as syntax, not as detections: they have not been run against a live Splunk
or Elastic stack. The detection behind each one is validated in Wazuh (see ART_TESTING.md).
