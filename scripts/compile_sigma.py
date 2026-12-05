#!/usr/bin/env python3
"""Validates every Sigma rule and compiles it to Splunk SPL, Elastic Lucene and Elastic EQL.

  rules/<tactic>/<technique>/sigma_rule.yml      source (one rule, or a rule + correlation)
  sigma/backends/*.yml                           field mappings (pySigma processing pipelines), applied after
                                                 each backend's own Windows pipeline
  sigma/compiled/<target>/<technique>.<ext>      output, generated: do not edit by hand

Validation uses pySigma's own validators, with ATT&CK tags checked against ATT&CK v18.1
(the version Tripwire maps to; see scripts/tripwire_catalog.py). Two validators are left
out: D3FEND tags (none are used) and duplicate filenames (every rule is sigma_rule.yml by design).

  python3 scripts/compile_sigma.py                 # validate and write sigma/compiled/
  python3 scripts/compile_sigma.py --check         # validate; exit 1 if compiled files are out of date (CI)
  python3 scripts/compile_sigma.py --attack-data enterprise-attack-18.1.json   # use a local STIX file
"""
import json
import sys

from sigma.backends.elasticsearch import EqlBackend, LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.processing.pipeline import ProcessingPipeline
from sigma.validation import SigmaValidator
from sigma.validators.core import validators

from tripwire_catalog import ATTACK_VERSION, ROOT

ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json")
BACKENDS = ROOT / "sigma" / "backends"
COMPILED = ROOT / "sigma" / "compiled"
SKIP_VALIDATORS = {"d3_fendtag", "duplicate_filename"}


def pipeline(builtin, name):
    """The backend's own Windows pipeline (Sysmon field names, Windows log sources), then Tripwire's
    file. Both only touch rules whose logsource matches, so Linux rules compile as before."""
    return builtin() + ProcessingPipeline.from_yaml((BACKENDS / name).read_text(encoding="utf-8"))


TARGETS = [
    # (output folder, file extension, backend class, built-in Windows pipeline, Tripwire pipeline file)
    ("splunk", "spl", SplunkBackend, splunk_windows_pipeline, "splunk_tripwire.yml"),
    ("elastic-lucene", "lucene", LuceneBackend, ecs_windows, "elastic_ecs_tripwire.yml"),
    ("elastic-eql", "eql", EqlBackend, ecs_windows, "elastic_ecs_tripwire.yml"),
]

args = sys.argv[1:]
mitre_attack.set_url(args[args.index("--attack-data") + 1] if "--attack-data" in args else ATTACK_URL)

files = sorted(ROOT.glob("rules/*/*/sigma_rule.yml"))
problems = []

# 1. load and validate
collection = SigmaCollection.load_ruleset([str(f) for f in files], collect_errors=True)
for rule in collection:
    for e in rule.errors:
        problems.append(f"{e}")
validator = SigmaValidator([c for k, c in validators.items() if k not in SKIP_VALIDATORS])
for issue in validator.validate_rules(collection):
    where = ", ".join(str(getattr(r.source, "path", "?")) for r in issue.rules if getattr(r, "source", None))
    problems.append(f"{type(issue).__name__}: {issue.description} ({where})")

# 2. compile each technique's file with each backend
expected = {}
if not problems:
    for f in files:
        technique = f.parent.name
        text = f.read_text(encoding="utf-8")
        for folder, ext, backend_cls, builtin, pipe in TARGETS:
            try:
                queries = backend_cls(processing_pipeline=pipeline(builtin, pipe)).convert(SigmaCollection.from_yaml(text))
            except Exception as e:  # report every failing conversion, not just the first
                problems.append(f"{f.relative_to(ROOT)} -> {folder}: {e}")
                continue
            # Correlation rules compile to an Elasticsearch query DSL object for Lucene: write it as JSON.
            text_out = "\n".join(json.dumps(q, indent=2) if isinstance(q, dict) else str(q).rstrip() for q in queries)
            expected[COMPILED / folder / f"{technique}.{ext}"] = text_out + "\n"

if problems:
    print(f"{len(problems)} problem(s):")
    for p in problems:
        print(f"  - {p}")
    sys.exit(1)

existing = set(COMPILED.glob("*/*")) if COMPILED.exists() else set()
if "--check" in args:
    stale = [p for p, text in expected.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    extra = sorted(existing - set(expected))
    for p in stale:
        print(f"{p.relative_to(ROOT)} is out of date")
    for p in extra:
        print(f"{p.relative_to(ROOT)} has no source rule")
    if stale or extra:
        print("Run python3 scripts/compile_sigma.py and commit sigma/compiled/.")
        sys.exit(1)
    print(f"Validated {len(collection.rules)} Sigma rules; {len(expected)} compiled queries are up to date.")
else:
    for p in existing - set(expected):
        p.unlink()
    for p, text in expected.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    print(f"Validated {len(collection.rules)} Sigma rules; wrote {len(expected)} queries to sigma/compiled/.")
