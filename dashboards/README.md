# 📊 Unified Alert Dashboard — Tripwire + GhostNet

A single Wazuh Dashboard that brings **Tripwire** (host-based ATT&CK detection) and
**[GhostNet](https://github.com/enak223/project-ghostnet)** (passive network anomaly detection) alerts
into one operations + coverage view. Both projects already feed the same Wazuh manager, so this stitches
their signals together for triage.

| | |
|---|---|
| **File** | `tripwire-ghostnet-unified.ndjson` |
| **Unified filter** | `rule.groups:tripwire or rule.groups:ghostnet*` |
| **Tripwire alerts** | `rule.groups: tripwire` (rule IDs 101000–101999) |
| **GhostNet alerts** | `rule.groups: ghostnet*` (rule IDs 100200–100699) |

## Panels

**Operations**
- **Total Alerts** — combined count across both projects (time-range aware).
- **Alerts by Project** — Tripwire vs GhostNet split (donut).
- **Severity (rule.level)** — distribution by Wazuh alert level.
- **Alerts Over Time** — stacked histogram, split Tripwire / GhostNet.
- **Top Agents** — which hosts are generating alerts.
- **Alert Feed** — live table (newest first): agent, level, MITRE ID, description, groups.

**ATT&CK coverage**
- **MITRE Tactics** — tactic frequency across both projects.
- **MITRE Techniques** — technique frequency (top 25).

## Import

1. In the **Wazuh Dashboard**, go to **☰ → Dashboards Management → Saved Objects**.
2. Click **Import**, choose `tripwire-ghostnet-unified.ndjson`, and select
   **"Automatically overwrite conflicts"** (or create new).
3. Open **Dashboard → "GhostNet + Tripwire - Unified Alert Dashboard"**.

> The import creates its own index pattern (`tripwire-ghostnet-unified`, title `wazuh-alerts-*`,
> time field `timestamp`). If the dashboard shows "no results," widen the time picker (top-right) and,
> if prompted, refresh the index-pattern field list under Saved Objects.

## Rebuild / customize

The NDJSON is generated so the JSON stays valid and easy to tweak:

```bash
python3 build_unified_dashboard.py   # -> tripwire-ghostnet-unified.ndjson
```

Edit `build_unified_dashboard.py` to add panels, change the unified filter, or adjust aggregation sizes.
