#!/usr/bin/env python3
# End-to-end checks for severity tiers, installer context and report details (12.7.0).
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else root / "target/rust/target/debug/lacan").resolve())


def scan(path, *args):
    with tempfile.TemporaryDirectory(prefix="lacan-v127-") as tmp:
        jp = os.path.join(tmp, "out.json")
        sp = os.path.join(tmp, "out.sarif")
        p = subprocess.run(
            [binary, "scan", path, "--no-config", "--output", "json,sarif",
             "--json-file", jp, "--sarif-file", sp, *args],
            cwd=root, capture_output=True, text=True,
        )
        js = json.loads(Path(jp).read_text())["results"]["failed_checks"]
        sarif = json.loads(Path(sp).read_text())["runs"][0]["results"]
        return p.returncode, js, sarif, p.stderr


def by(findings, suffix):
    return [f for f in findings if f["file"].endswith(suffix)]


rc, js, sarif, err = scan("fixtures/AIS203/fail/tiers", "--rules", "AIS203", "--fail-on", "CRITICAL")
assert rc == 1, rc
remote = by(js, "/remote.py")
assert len(remote) == 1 and remote[0]["start_line"] == 3 and remote[0]["severity"] == "CRITICAL", remote
assert "callers cannot opt out" in remote[0]["message"]
assert "callers cannot opt out" not in by(js, "/docs/example.py")[0]["message"]
assert [f["severity"] for f in by(js, "/other.py")] == ["HIGH", "MEDIUM", "CRITICAL", "MEDIUM", "MEDIUM"]
assert by(js, "/serve.sh")[0]["severity"] == "CRITICAL"
nb = by(js, "/notebook.ipynb")
assert len(nb) == 1 and nb[0]["severity"] == "LOW" and "ignored since datasets 4.0" in nb[0]["message"], nb
rc, js, _, _ = scan("fixtures/AIS203/pass", "--rules", "AIS203", "--fail-on", "LOW")
assert rc == 0 and not js, js

rc, js, _, _ = scan("fixtures/AIS008/fail/runtime", "--rules", "AIS008")
assert rc == 1 and js
runtime = "Runtime code downloads and executes a remote script on the user's machine"
for f in js:
    assert f["severity"] == "HIGH", f
    is_runtime = any(f["file"].endswith(x) for x in ("/runtime.py", "/runtime.js", "/runtime.ts"))
    assert f["message"].startswith(runtime) == is_runtime, f
assert len(js) == 9, js
rc, js, _, _ = scan("fixtures/AIS008/pass/runtime", "--rules", "AIS008", "--fail-on", "LOW")
assert rc == 0 and not js, js

path = "fixtures/reporting-cross-file/fail"
rc, js, sarif, err = scan(path, "--rules", "AIS203,AIS101,AIS103,AIS008", "--fail-on", "HIGH")
assert rc == 1
models = [f for f in js if f["check_id"] == "AIS203"]
assert len(models) == 1, models
assert models[0]["file"].endswith("/a.py")
assert models[0]["message"].endswith("(+1 identical copy)")
loc = models[0]["locations"]
assert len(loc) == 1 and loc[0]["file"].endswith("/b.py") and loc[0]["start_line"] == 3, loc
model_sarif = next(s for s in sarif if s["ruleId"] == "AIS203")
related = model_sarif["relatedLocations"][0]["physicalLocation"]
assert related["artifactLocation"]["uri"] == loc[0]["file"]
assert related["region"]["startLine"] == 3

expected = {
    "AIS101": "U+200B",
    "AIS103": "<|im_start|>, <|im_end|>",
    "AIS008": "| sh from dedup.example.com",
}
for rule, matched in expected.items():
    assert [f["matched_text"] for f in js if f["check_id"] == rule] == [matched], js
    assert [s["properties"]["matched_text"] for s in sarif if s["ruleId"] == rule] == [matched], sarif

raw_rc, raw, raw_sarif, _ = scan(path, "--rules", "AIS203,AIS101,AIS103,AIS008", "--fail-on", "HIGH", "--no-dedup")
assert raw_rc == rc
assert len([f for f in raw if f["check_id"] == "AIS203"]) == 2
assert all("locations" not in f for f in raw)
assert all("relatedLocations" not in s for s in raw_sarif)
raw_model = next(s for s in raw_sarif if s["ruleId"] == "AIS203")
assert raw_model["partialFingerprints"] == model_sarif["partialFingerprints"]
assert re.search(r"^scanned 6 files in \d+\.\ds$", err, re.M), err

rc, js, _, _ = scan("fixtures/reporting-cross-file/pass", "--fail-on", "LOW")
assert rc == 0 and not js, js

rc, _, _, _ = scan("fixtures/AIS002/fail/indirect-env", "--rules", "AIS002", "--fail-on", "LOW")
assert rc == 0, "experimental AIS002 must remain non-blocking"
print("v12.7.0 checks ok")
