#!/usr/bin/env python3
"""Checks every technique folder against MITRE's own ATT&CK data (Enterprise v18.1, STIX).

For each rules/<tactic>/<technique>/ folder:
  - the technique ID exists in ATT&CK and is not revoked or deprecated
  - ATT&CK's name for it appears in the RUNBOOK.md title (catches a wrong ID, e.g. T1543.003
    is "Windows Service", not "Systemd Service"; found 2026-12-05)
  - the folder's tactic is one of the technique's ATT&CK tactics
  - every <mitre><id> in its wazuh_rule.xml is that technique ID
Downloads the STIX bundle from github.com/mitre-attack/attack-stix-data (about 50 MB).

  python3 scripts/check_attack_ids.py [path/to/enterprise-attack-18.1.json]
"""
import json
import sys
import urllib.request

from tripwire_catalog import ATTACK_VERSION, load_catalog

URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
       f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json")

if len(sys.argv) > 1:
    bundle = json.load(open(sys.argv[1], encoding="utf-8"))
else:
    with urllib.request.urlopen(URL, timeout=120) as r:
        bundle = json.load(r)

attack = {}
for o in bundle["objects"]:
    if o.get("type") != "attack-pattern":
        continue
    ext = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    if ext:
        attack[ext] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
            "retired": bool(o.get("revoked") or o.get("x_mitre_deprecated")),
        }

problems = []
catalog = load_catalog()
for t in catalog:
    a = attack.get(t["id"])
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

print(f"Checked {len(catalog)} techniques against ATT&CK Enterprise v{ATTACK_VERSION}.")
if problems:
    print(f"\n{len(problems)} problem(s):")
    for p in problems:
        print(f"  - {p}")
    sys.exit(1)
print("All technique IDs, names and tactics match.")
