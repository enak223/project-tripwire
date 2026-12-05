#!/usr/bin/env python3
"""Checks every technique folder against MITRE's own ATT&CK data (STIX).

Against ATT&CK v18.1 (the version Tripwire maps to), for each rules/<tactic>/<technique>/ folder:
  - the technique ID exists and is not revoked or deprecated
  - ATT&CK's name for it appears in the RUNBOOK.md title (catches a wrong ID, e.g. T1543.003
    is "Windows Service", not "Systemd Service"; found 2026-12-05)
  - the folder's tactic is one of the technique's ATT&CK tactics
  - every <mitre><id> in its wazuh_rule.xml is that technique ID
Against the current ATT&CK (used by coverage/tripwire_navigator_v20.json):
  - every technique, after CURRENT_ALIASES, exists and is not revoked or deprecated
  - every alias matches MITRE's revoked-by relationship, and no retired ID is missing an alias
Downloads the STIX bundles from github.com/mitre-attack/attack-stix-data (about 50 MB each).

  python3 scripts/check_attack_ids.py [v18.1.json current.json]
"""
import json
import sys
import urllib.request

from tripwire_catalog import ATTACK_VERSION, CURRENT_ALIASES, CURRENT_ATTACK_VERSION, load_catalog

BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/"


def load(version, path=None):
    if path:
        bundle = json.load(open(path, encoding="utf-8"))
    else:
        with urllib.request.urlopen(f"{BASE}enterprise-attack-{version}.json", timeout=180) as r:
            bundle = json.load(r)
    objs = bundle["objects"]
    ext_of = {}
    for o in objs:
        ext = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if ext:
            ext_of[o["id"]] = ext
    revoked_by = {ext_of.get(o["source_ref"]): ext_of.get(o["target_ref"]) for o in objs
                  if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"}
    attack = {}
    for o in objs:
        if o.get("type") == "attack-pattern" and o["id"] in ext_of:
            attack[ext_of[o["id"]]] = {
                "name": o["name"],
                "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
                "retired": bool(o.get("revoked") or o.get("x_mitre_deprecated")),
            }
    return attack, revoked_by


args = sys.argv[1:]
base, _ = load(ATTACK_VERSION, args[0] if len(args) > 0 else None)
cur, cur_revoked_by = load(CURRENT_ATTACK_VERSION, args[1] if len(args) > 1 else None)

problems = []
catalog = load_catalog()
for t in catalog:
    a = base.get(t["id"])
    where = t["path"]
    if a is None:
        problems.append(f"{where}: {t['id']} does not exist in ATT&CK v{ATTACK_VERSION}")
        continue
    if a["retired"]:
        problems.append(f"{where}: {t['id']} ({a['name']}) is revoked or deprecated in ATT&CK v{ATTACK_VERSION}")
    if a["name"].lower() not in t["name"].lower():
        problems.append(f"{where}: ATT&CK calls {t['id']} \"{a['name']}\", but the runbook title says \"{t['name']}\"")
    if t["folder_tactic"] not in a["tactics"]:
        problems.append(f"{where}: folder tactic '{t['folder_tactic']}' is not one of {t['id']}'s tactics {a['tactics']}")
    for r in t["detections"]:
        for m in r["mitre"]:
            if m != t["id"]:
                problems.append(f"{where}: rule {r['id']} is tagged {m}, not {t['id']}")

    # current ATT&CK, for the public-Navigator layer
    now = cur.get(t["id"])
    if t["id"] in CURRENT_ALIASES:
        target = CURRENT_ALIASES[t["id"]]
        if cur_revoked_by.get(t["id"]) != target:
            problems.append(f"{where}: CURRENT_ALIASES maps {t['id']} -> {target}, but MITRE says revoked-by {cur_revoked_by.get(t['id'])}")
        if target not in cur or cur[target]["retired"]:
            problems.append(f"{where}: alias target {target} is missing or retired in ATT&CK v{CURRENT_ATTACK_VERSION}")
    elif now is None or now["retired"]:
        hint = cur_revoked_by.get(t["id"])
        problems.append(f"{where}: {t['id']} is retired in ATT&CK v{CURRENT_ATTACK_VERSION}"
                        + (f"; add CURRENT_ALIASES['{t['id']}'] = '{hint}'" if hint else ""))

print(f"Checked {len(catalog)} techniques against ATT&CK Enterprise v{ATTACK_VERSION} and v{CURRENT_ATTACK_VERSION}.")
if problems:
    print(f"\n{len(problems)} problem(s):")
    for p in problems:
        print(f"  - {p}")
    sys.exit(1)
print("All technique IDs, names and tactics match; the current-version aliases match MITRE's revoked-by data.")
