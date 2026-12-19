# Migrating Tripwire to ATT&CK v19+

Tripwire deliberately maps every rule to **ATT&CK v18.1**, because that is the version
**Wazuh 4.12's built-in MITRE data** uses. ATT&CK **v19** (April 2026) reorganized Defense
Evasion into *Stealth* and *Defense Impairment* and revoked several techniques:

| v18.1 | v19+ | New tactic |
|---|---|---|
| `T1562.001` (Impair Defenses: Disable or Modify Tools) | `T1685` | Defense Impairment |
| `T1070.001` (Indicator Removal: Clear Windows Event Logs) | `T1685.005` | Defense Impairment |

## Why the migration is gated

If the rules' `<mitre><id>` are flipped to the new IDs **before** Wazuh ships v19+ MITRE
data, Wazuh can no longer enrich those alerts — the tactic/technique names disappear and the
MITRE panels on the unified dashboard break. So the library stays on v18.1 **until a Wazuh
release whose built-in MITRE data recognizes the v19+ IDs**.

Until then, the forward path is already maintained:

- `scripts/tripwire_catalog.py` holds `CURRENT_ALIASES` (`T1562.001 → T1685`,
  `T1070.001 → T1685.005`), verified against MITRE's real `revoked-by` relationships by
  `scripts/check_attack_ids.py`.
- `coverage/tripwire_navigator_v20.json` is the current-ATT&CK Navigator layer, generated
  through those aliases — so the public ATT&CK Navigator already shows the new IDs.

## Performing the migration (one command, when Wazuh is ready)

`scripts/migrate_attack_version.py` turns the migration into a single, reviewable step. It is
**dry-run by default** and **idempotent** (it reports "nothing to migrate" once done).

```bash
# 1. Preview the plan — changes nothing
python3 scripts/migrate_attack_version.py

# 2. When Wazuh's MITRE data supports v19+, apply it
python3 scripts/migrate_attack_version.py --apply

# 3. Regenerate the derived artifacts and verify
python3 scripts/coverage_report.py
python3 scripts/generate_navigator.py
python3 scripts/check_attack_ids.py
```

For each aliased technique the script:

1. moves `rules/<tactic>/<old-id>-<slug>/` to `rules/<new-tactic>/<new-id>-<slug>/`
   (the new tactic is read from MITRE's current STIX data, not hardcoded),
2. rewrites every `<mitre><id>` in that rule and in `wazuh/tripwire_rules.xml`,
3. bumps `ATTACK_VERSION` to `CURRENT_ATTACK_VERSION` and drops the migrated `CURRENT_ALIASES`
   entries in `scripts/tripwire_catalog.py`.

Then review the moved folders and the README coverage table, update any RUNBOOK titles that
name the old technique, and commit.
