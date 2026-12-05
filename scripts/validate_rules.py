#!/usr/bin/env python3
"""Static checks for the Tripwire ruleset. Runs in CI and locally: python3 scripts/validate_rules.py

1. Every XML file is well-formed (combined ruleset, per-rule copies, decoders).
2. Rule IDs are unique, and Tripwire IDs stay in the reserved 101000-101999 range
   (the only exception is an overwrite="yes" of a stock rule, such as 86601).
3. The outer <group name="..."> ends with a comma. Without it Wazuh joins it to the
   inner group list, and alerts carry "tripwiretripwire" (found 2026-12-04).
4. Each rules/<tactic>/<technique>/wazuh_rule.xml matches the same rule IDs in
   wazuh/tripwire_rules.xml exactly, so the per-rule copies cannot drift.
5. Each validation/alert_sample.json is valid JSON and names a rule ID that is
   defined in the same technique's wazuh_rule.xml.
6. Each sigma_rule.yml is valid YAML; every document has a title, an id, and a detection
   or correlation block (full Sigma validation is in scripts/compile_sigma.py).
Exits 1 if any check fails, listing every problem found.
"""
import glob
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
COMBINED = ROOT / "wazuh" / "tripwire_rules.xml"
ID_RANGE = range(101000, 102000)
problems = []


def fail(msg):
    problems.append(msg)


def parse(path):
    try:
        return ET.parse(path).getroot()
    except ET.ParseError as e:
        fail(f"{path.relative_to(ROOT)}: not well-formed XML ({e})")
        return None


def canon(elem):
    """Rule element as text, ignoring whitespace-only text and comments."""
    for e in elem.iter():
        if e.text is not None and not e.text.strip():
            e.text = None
        if e.tail is not None and not e.tail.strip():
            e.tail = None
    return ET.tostring(elem, encoding="unicode")


def check_groups(path, root):
    groups = [root] if root.tag == "group" else root.findall("group")
    for g in groups:
        name = g.get("name", "")
        if name and not name.endswith(","):
            fail(f'{path.relative_to(ROOT)}: <group name="{name}"> needs a trailing comma')


# --- 1-3: combined ruleset ---------------------------------------------------
combined_rules = {}
root = parse(COMBINED)
if root is not None:
    check_groups(COMBINED, root)
    for rule in root.iter("rule"):
        rid = rule.get("id", "")
        if not rid.isdigit():
            fail(f"wazuh/tripwire_rules.xml: rule without a numeric id ({rid!r})")
            continue
        if rid in combined_rules:
            fail(f"wazuh/tripwire_rules.xml: duplicate rule id {rid}")
        if int(rid) not in ID_RANGE and rule.get("overwrite") != "yes":
            fail(f"wazuh/tripwire_rules.xml: rule {rid} is outside 101000-101999 and is not an overwrite")
        combined_rules[rid] = canon(rule)

for dec in sorted(glob.glob(str(ROOT / "wazuh" / "decoders" / "*.xml"))):
    p = Path(dec)
    # Wazuh decoder files may have several top-level <decoder> elements; wrap to check them.
    try:
        ET.fromstring("<root>" + re.sub(r"<\?xml[^>]*\?>", "", p.read_text()) + "</root>")
    except ET.ParseError as e:
        fail(f"{p.relative_to(ROOT)}: not well-formed XML ({e})")

# --- 4-6: per-technique folders ----------------------------------------------
techniques = sorted(p.parent for p in ROOT.glob("rules/*/*/wazuh_rule.xml"))
if not techniques:
    fail("no rules/<tactic>/<technique>/wazuh_rule.xml files found")

for tdir in techniques:
    rel = tdir.relative_to(ROOT)
    rpath = tdir / "wazuh_rule.xml"
    rroot = parse(rpath)
    local_ids = set()
    if rroot is not None:
        check_groups(rpath, rroot)
        for rule in rroot.iter("rule"):
            rid = rule.get("id", "")
            local_ids.add(rid)
            if rid not in combined_rules:
                fail(f"{rel}/wazuh_rule.xml: rule {rid} is not in wazuh/tripwire_rules.xml")
            elif canon(rule) != combined_rules[rid]:
                fail(f"{rel}/wazuh_rule.xml: rule {rid} differs from wazuh/tripwire_rules.xml")

    sample = tdir / "validation" / "alert_sample.json"
    if sample.exists():
        try:
            data = json.loads(sample.read_text())
            items = data if isinstance(data, list) else [data]
            for a in items:
                sid = str(a.get("rule", {}).get("id", ""))
                if sid not in local_ids:
                    fail(f"{rel}/validation/alert_sample.json: rule id {sid} is not defined in this technique's wazuh_rule.xml")
        except json.JSONDecodeError as e:
            fail(f"{rel}/validation/alert_sample.json: invalid JSON ({e})")
    else:
        fail(f"{rel}: validation/alert_sample.json is missing")

    sigma = tdir / "sigma_rule.yml"
    if sigma.exists():
        try:
            # one rule, or a base rule plus a correlation rule (multi-document YAML)
            for doc in yaml.safe_load_all(sigma.read_text()):
                if not isinstance(doc, dict):
                    fail(f"{rel}/sigma_rule.yml: a YAML document is not a mapping")
                    continue
                for key in ("title", "id"):
                    if key not in doc:
                        fail(f"{rel}/sigma_rule.yml: missing '{key}'")
                if "detection" not in doc and "correlation" not in doc:
                    fail(f"{rel}/sigma_rule.yml: '{doc.get('title', '?')}' has neither 'detection' nor 'correlation'")
        except yaml.YAMLError as e:
            fail(f"{rel}/sigma_rule.yml: invalid YAML ({e})")
    else:
        fail(f"{rel}: sigma_rule.yml is missing")

# --- result ------------------------------------------------------------------
print(f"Checked {len(combined_rules)} rules in wazuh/tripwire_rules.xml and {len(techniques)} technique folders.")
if problems:
    print(f"\n{len(problems)} problem(s):")
    for p in problems:
        print(f"  - {p}")
    sys.exit(1)
print("All checks passed.")
