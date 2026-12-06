"""Reads the Tripwire rule library into one catalog, used by the coverage generators.

Single source of truth: everything comes from the files in rules/<tactic>/<technique>/.
  - technique ID and folder tactic: the folder path
  - technique name: the RUNBOOK.md title ("# RUNBOOK: T1046 — Network Service Discovery")
  - detection rules: rules in wazuh_rule.xml that carry a <mitre><id> (tuning children
    and level-0 base rules have none, so they are listed separately)
  - confidence: the "**Confidence:**" line in RUNBOOK.md, e.g.
    "🟢 High (101010) / 🟡 Medium (101015). <reason>"
"""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEVELS = {"High": 3, "Medium": 2, "Low": 1}
# Tripwire maps to ATT&CK v18.1: the last release that matches Wazuh 4.12's built-in MITRE
# data. v19 split Defense Evasion into Stealth and Defense Impairment and revoked T1562.001
# and T1070.001 (the latter replaced by T1685.005, Clear Windows Event Logs).
ATTACK_VERSION = "18.1"
# The public ATT&CK Navigator only offers the newest ATT&CK, so a second "view" layer is also
# generated for it. Techniques retired since v18.1 are mapped to their replacement, taken from
# MITRE's revoked-by relationships (scripts/check_attack_ids.py verifies this map in CI).
CURRENT_ATTACK_VERSION = "20.1"
CURRENT_ALIASES = {"T1562.001": "T1685", "T1070.001": "T1685.005"}


def _confidence(runbook_text):
    line = next((l for l in runbook_text.splitlines() if l.startswith("**Confidence:**")), "")
    body = line[len("**Confidence:**"):].strip()
    # "🟢 High (101010) / 🟡 Medium (101015). reason..." -> label part before the first ". "
    label, _, reason = body.partition(". ")
    scores = []
    for m in re.finditer(r"(High|Medium|Low)(?:\s*\(([\d, ]+)\))?", label):
        scores.append({"level": m.group(1), "rules": [r.strip() for r in (m.group(2) or "").split(",") if r.strip()]})
    return scores, reason.strip()


def load_catalog():
    techniques = []
    for rpath in sorted(ROOT.glob("rules/*/*/wazuh_rule.xml")):
        tdir = rpath.parent
        folder_tactic = tdir.parent.name
        tid = tdir.name.split("-", 1)[0]
        runbook = (tdir / "RUNBOOK.md").read_text(encoding="utf-8")
        title = runbook.splitlines()[0]
        name = title.split("—", 1)[1].strip() if "—" in title else tid
        root = ET.parse(rpath).getroot()
        detections, support = [], []
        for rule in root.iter("rule"):
            mitre = [e.text.strip() for e in rule.findall("mitre/id") if e.text]
            entry = {"id": rule.get("id"), "level": int(rule.get("level", "0")), "mitre": mitre}
            (detections if mitre else support).append(entry)
        scores, reason = _confidence(runbook)
        if not scores:
            raise SystemExit(f"{tdir.relative_to(ROOT)}/RUNBOOK.md: no **Confidence:** line")
        best = max(scores, key=lambda s: LEVELS[s["level"]])["level"]
        techniques.append({
            "id": tid,
            "name": name,
            "folder_tactic": folder_tactic,
            "path": tdir.relative_to(ROOT).as_posix(),
            "detections": detections,
            "support": support,
            "scores": scores,
            "confidence": best,
            "reason": reason,
        })
    return techniques
