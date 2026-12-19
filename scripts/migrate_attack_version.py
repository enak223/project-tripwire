#!/usr/bin/env python3
"""
Migrate the Tripwire library from its pinned ATT&CK version to the current one.

WHY THIS IS GATED
-----------------
Tripwire maps every rule to ATT&CK v18.1 because that is what Wazuh 4.12's built-in
MITRE data uses. ATT&CK v19 split Defense Evasion into *Stealth* and *Defense Impairment*
and revoked some techniques (e.g. T1562.001 -> T1685, T1070.001 -> T1685.005). If we flip
the rules' <mitre><id> to the new IDs *before* Wazuh ships v19+ MITRE data, Wazuh can no
longer enrich those alerts (no tactic/technique name, broken MITRE dashboard panels).

So this migration is intentionally NOT run yet. This script is the readiness tool: the
moment Wazuh's MITRE data supports v19+, run it once and the whole library moves over.

WHAT IT DOES (with --apply)
---------------------------
For every rules/<tactic>/<technique>/ folder whose ID is in CURRENT_ALIASES:
  - moves the folder to rules/<new-tactic>/<new-id>-<slug>/   (new tactic read from MITRE)
  - rewrites every <mitre><id> in its wazuh_rule.xml to the new ID
Then:
  - rewrites the matching <mitre><id> ids in wazuh/tripwire_rules.xml
  - bumps ATTACK_VERSION to CURRENT_ATTACK_VERSION and drops the migrated CURRENT_ALIASES
    entries in scripts/tripwire_catalog.py
Finally it prints the follow-up commands (regenerate coverage + navigator, run the checker).

USAGE
-----
  python3 scripts/migrate_attack_version.py              # dry run: print the plan, change nothing
  python3 scripts/migrate_attack_version.py --apply      # perform the migration

Idempotent: if no aliased IDs remain, it reports "nothing to migrate".
"""
import json
import re
import shutil
import sys
import urllib.request
from pathlib import Path

from tripwire_catalog import (ATTACK_VERSION, CURRENT_ALIASES, CURRENT_ATTACK_VERSION,
                              ROOT, load_catalog)

BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/"
APPLY = "--apply" in sys.argv[1:]


def fetch_current_tactics():
    """Return {technique_id: [tactic-phase-name, ...]} for the current ATT&CK version."""
    url = f"{BASE}enterprise-attack-{CURRENT_ATTACK_VERSION}.json"
    print(f"Fetching ATT&CK v{CURRENT_ATTACK_VERSION} from MITRE to resolve new tactics ...")
    with urllib.request.urlopen(url, timeout=180) as r:
        bundle = json.load(r)
    tactics = {}
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern":
            continue
        ext = next((x["external_id"] for x in o.get("external_references", [])
                    if x.get("source_name") == "mitre-attack"), None)
        if ext:
            tactics[ext] = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
    return tactics


def main():
    catalog = load_catalog()
    aliased = [t for t in catalog if t["id"] in CURRENT_ALIASES]
    if not aliased:
        print("Nothing to migrate: no technique folders use an aliased (retired) ATT&CK ID.")
        print(f"The library already maps to ATT&CK v{ATTACK_VERSION}.")
        return 0

    new_tactics = fetch_current_tactics()
    plan = []
    for t in aliased:
        old_id = t["id"]
        new_id = CURRENT_ALIASES[old_id]
        tdir = _folder_for(t)
        slug = tdir.name.split("-", 1)[1] if "-" in tdir.name else ""
        tac_list = new_tactics.get(new_id) or new_tactics.get(new_id.split(".")[0]) or []
        if not tac_list:
            print(f"!! Could not resolve a current tactic for {new_id}; skipping {tdir}")
            continue
        new_tactic = tac_list[0]                       # MITRE phase name, already kebab-case
        new_dir = ROOT / "rules" / new_tactic / (f"{new_id}-{slug}" if slug else new_id)
        plan.append({"old_id": old_id, "new_id": new_id, "old_dir": tdir, "new_dir": new_dir})

    print(f"\nMigration plan ({'APPLY' if APPLY else 'DRY RUN'}) — v{ATTACK_VERSION} -> v{CURRENT_ATTACK_VERSION}:\n")
    for p in plan:
        print(f"  {p['old_id']} -> {p['new_id']}")
        print(f"    move : {p['old_dir'].relative_to(ROOT)}")
        print(f"      -> : {p['new_dir'].relative_to(ROOT)}")
        print(f"    flip : <mitre><id>{p['old_id']}</id> -> <mitre><id>{p['new_id']}</id> in that rule + wazuh/tripwire_rules.xml")
    print(f"\n  catalog: ATTACK_VERSION '{ATTACK_VERSION}' -> '{CURRENT_ATTACK_VERSION}', "
          f"drop CURRENT_ALIASES {[p['old_id'] for p in plan]}")

    if not APPLY:
        print("\nDry run only — no files changed. Re-run with --apply when Wazuh's MITRE data supports v19+.")
        return 0

    # --- apply -------------------------------------------------------------
    consolidated = ROOT / "wazuh" / "tripwire_rules.xml"
    cat_py = ROOT / "scripts" / "tripwire_catalog.py"
    for p in plan:
        new_parent = p["new_dir"].parent
        new_parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(p["old_dir"]), str(p["new_dir"]))
        rx = p["new_dir"] / "wazuh_rule.xml"
        rx.write_text(rx.read_text(encoding="utf-8").replace(
            f"<id>{p['old_id']}</id>", f"<id>{p['new_id']}</id>"), encoding="utf-8")
        # clean up an emptied old tactic dir
        old_parent = p["old_dir"].parent
        if old_parent.is_dir() and not any(old_parent.iterdir()):
            old_parent.rmdir()
    cons = consolidated.read_text(encoding="utf-8")
    for p in plan:
        cons = cons.replace(f"<id>{p['old_id']}</id>", f"<id>{p['new_id']}</id>")
    consolidated.write_text(cons, encoding="utf-8")
    # catalog: bump version, drop migrated aliases
    src = cat_py.read_text(encoding="utf-8")
    src = src.replace(f'ATTACK_VERSION = "{ATTACK_VERSION}"', f'ATTACK_VERSION = "{CURRENT_ATTACK_VERSION}"')
    remaining = {k: v for k, v in CURRENT_ALIASES.items() if k not in {p["old_id"] for p in plan}}
    src = re.sub(r"CURRENT_ALIASES = \{[^}]*\}", f"CURRENT_ALIASES = {json.dumps(remaining)}", src)
    cat_py.write_text(src, encoding="utf-8")

    print("\nApplied. Next:")
    print("  python3 scripts/coverage_report.py")
    print("  python3 scripts/generate_navigator.py")
    print("  python3 scripts/check_attack_ids.py")
    print("  # review the moved folders and updated README coverage table, then commit")
    return 0


def _folder_for(t):
    """Resolve a catalog entry to its rules/<tactic>/<technique> folder path."""
    # the catalog stores folder_tactic and id; the folder name is <id>-<slug>
    tac = ROOT / "rules" / t["folder_tactic"]
    for d in tac.iterdir():
        if d.is_dir() and d.name.split("-", 1)[0] == t["id"]:
            return d
    raise SystemExit(f"could not locate folder for {t['id']} under {tac}")


if __name__ == "__main__":
    sys.exit(main())
