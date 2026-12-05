# Sigma → Splunk / Elastic

Every technique folder has a portable Sigma rule (`rules/<tactic>/<technique>/sigma_rule.yml`).
`scripts/compile_sigma.py` validates all of them with pySigma and compiles each one for three targets:

| Folder | Target | Backend | Field mappings |
|---|---|---|---|
| `compiled/splunk/` | Splunk SPL | pySigma-backend-splunk | `backends/splunk_tripwire.yml` |
| `compiled/elastic-lucene/` | Elasticsearch Lucene (Kibana query bar / detection rules) | pySigma-backend-elasticsearch | `backends/elastic_ecs_tripwire.yml` |
| `compiled/elastic-eql/` | Elasticsearch EQL (event correlation) | pySigma-backend-elasticsearch | `backends/elastic_ecs_tripwire.yml` |

The files in `compiled/` are generated: edit the Sigma rule or a backend mapping, then run
`python3 scripts/compile_sigma.py`. CI fails if a compiled query is out of date.

## Why custom mappings (`backends/`)

The official backends ship field mappings (processing pipelines) for Windows, Sysmon, Zeek and a few
cloud sources, but none for **Linux auditd or syslog**, which most of Tripwire's rules use. Without
a mapping the queries would search Sigma's generic field names, which no real index has. Windows rules
use the backend's own pipeline first (`splunk_windows_pipeline` for Splunk, `ecs_windows` for Elastic,
applied by `scripts/compile_sigma.py`); the two pipelines here then add what those leave out. Both are
small and readable:

- **Splunk** (`splunk_tripwire.yml`): adds the sourcetype per log source, assuming the Splunk Add-on for
  Unix and Linux (`linux:audit`, `syslog`, `linux_secure`) and the Suricata TA (`suricata`), and renames
  `program` → `process` and `src_ip` → `src`. For Sysmon registry events it adds
  `source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13` (Splunk Add-on for Sysmon).
- **Elastic** (`elastic_ecs_tripwire.yml`): maps to Elastic Common Schema names as produced by the Filebeat
  auditd, system and suricata modules, e.g. `exe` → `process.executable`, `comm` → `process.name`,
  `key` → `auditd.log.key`, `src_ip` → `source.ip`, `alert.signature` → `rule.name`. For Sysmon registry
  events it adds `winlog.channel` and `event.code: 13`; `ecs_windows` already maps `TargetObject` →
  `registry.path` and `Image` → `process.executable`.

Index names, sourcetypes and ingest pipelines differ between deployments; adjust the mappings, not the
compiled output.

## Notes

- **T1110.001 is a Sigma correlation rule**: a base rule (`SSH Failed Login`) plus an `event_count`
  correlation (8+ failures from one source IP in 2 minutes, the same threshold as Wazuh's stock rules
  5712/5763). It compiles to `stats … | search event_count >= 8` in SPL, a `sequence … with runs=8` in EQL,
  and an aggregation query (JSON) for Lucene.
- **ES|QL is not compiled**: the ES|QL backend cannot express Sigma keyword (full-text) searches, which
  three rules use.
- **Validation** uses pySigma's own validators, with ATT&CK tags checked against ATT&CK v18.1, the version
  the library maps to (the latest ATT&CK has retired some of these IDs; see the main README).
- These queries were generated and validated, but not run against a live Splunk or Elastic stack; the
  detections themselves are validated in Wazuh.
