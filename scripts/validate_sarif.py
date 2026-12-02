#!/usr/bin/env python3
"""Validate a Lacan SARIF file against the SARIF 2.1.0 schema and Lacan's own invariants.

usage: validate_sarif.py REPORT.sarif SCHEMA.json

Checks:
- the document validates against the SARIF 2.1.0 JSON schema (needs `jsonschema`);
- every result carries partialFingerprints["lacanFingerprint/v1"], 32 lowercase hex chars;
- every rule carries properties["security-severity"] as a numeric string and the "security" tag.
"""
import json
import re
import sys

FP_KEY = "lacanFingerprint/v1"
HEX32 = re.compile(r"^[0-9a-f]{32}$")


def lacan_errors(doc):
    errs = []
    for run in doc.get("runs", []):
        for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
            props = rule.get("properties", {})
            sev = props.get("security-severity")
            try:
                ok = sev is not None and 0.0 <= float(sev) <= 10.0
            except (TypeError, ValueError):
                ok = False
            if not ok or not isinstance(sev, str):
                errs.append(f"rule {rule.get('id')}: bad security-severity {sev!r}")
            if "security" not in props.get("tags", []):
                errs.append(f"rule {rule.get('id')}: missing security tag")
        for i, res in enumerate(run.get("results", [])):
            fp = res.get("partialFingerprints", {}).get(FP_KEY)
            if not isinstance(fp, str) or not HEX32.match(fp):
                errs.append(f"result {i} ({res.get('ruleId')}): bad {FP_KEY} {fp!r}")
    return errs


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        doc = json.load(f)
    with open(argv[2], encoding="utf-8") as f:
        schema = json.load(f)
    import jsonschema

    jsonschema.validate(doc, schema)
    errs = lacan_errors(doc)
    for e in errs:
        print(e, file=sys.stderr)
    if errs:
        return 1
    n = sum(len(r.get("results", [])) for r in doc.get("runs", []))
    print(f"{argv[1]}: valid SARIF 2.1.0, {n} results fingerprinted")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
