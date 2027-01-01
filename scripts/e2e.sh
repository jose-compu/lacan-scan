#!/usr/bin/env bash
# End-to-end checks against the built lacan binary and fixtures/.
# lacan:skip=AIS102:e2e script constructs a temporary prompt-injection test fixture
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

bin="${LACAN_BIN:-target/rust/target/debug/lacan}"
if [[ ! -x "$bin" ]]; then
  echo "missing binary: $bin (run: ./scripts/build.sh)" >&2
  exit 2
fi

echo "== version =="
"$bin" --version | tee /tmp/lacan-e2e-version.txt
grep -F 'lacan 12.7.3' /tmp/lacan-e2e-version.txt

echo "== help =="
help_out="$("$bin" --help)"
printf '%s\n' "$help_out" | grep -F 'lacan scan' >/dev/null

echo "== fail fixtures (expect rc=1; experimental rules report but rc=0) =="
fail_rc=0
for dir in fixtures/*/fail; do
  [[ -d "$dir" ]] || continue
  echo "--- $dir ---"
  rule="$(basename "$(dirname "$dir")")"
  set +e
  out="$("$bin" scan "$dir" --fail-on LOW --output cli 2>&1)"
  rc=$?
  set -e
  printf '%s\n' "$out"
  # Experimental rules must appear in output but never fail the job.
  if [[ "$rule" == "AIS005" || "$rule" == "AIS002" || "$rule" == "AIS003" || "$rule" == "AIS004" || "$rule" == "AIS006" || "$rule" == "AIS007" || "$rule" == "AIS009" || "$rule" == "AIS104" || "$rule" == "AIS107" || "$rule" == "AIS110" || "$rule" == "AIS205" || "$rule" == "AIS206" || "$rule" == "AIS207" || "$rule" == "AIS208" || "$rule" == "AIS209" || "$rule" == "AIS211" || "$rule" == "AIS212" || "$rule" == "AIS803" || "$rule" == "AIS903" || "$rule" == "AIS1003" || "$rule" == "AIS013" || "$rule" == "AIS012" || "$rule" == "AIS503" || "$rule" == "AIS505" || "$rule" == "AIS506" ]]; then
    if [[ "$rc" -ne 0 ]]; then
      echo "expected rc=0 for experimental $dir, got $rc" >&2
      fail_rc=1
    fi
    if ! printf '%s\n' "$out" | grep -q "$rule"; then
      echo "expected $rule in output for $dir" >&2
      fail_rc=1
    fi
  elif [[ "$rc" -ne 1 ]]; then
    echo "expected rc=1 for $dir, got $rc" >&2
    fail_rc=1
  fi
done

echo "== pass fixtures (expect rc=0) =="
for dir in fixtures/*/pass; do
  [[ -d "$dir" ]] || continue
  echo "--- $dir ---"
  set +e
  "$bin" scan "$dir" --fail-on LOW --output cli
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    echo "expected rc=0 for $dir, got $rc" >&2
    fail_rc=1
  fi
done

echo "== report formats =="
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"$bin" scan fixtures/AIS008/fail --fail-on HIGH --output json,sarif,junit --soft-fail \
  --json-file "$tmp/out.json" --sarif-file "$tmp/out.sarif" --junit-file "$tmp/out.xml"
test -s "$tmp/out.json"
test -s "$tmp/out.sarif"
test -s "$tmp/out.xml"
grep -q AIS008 "$tmp/out.json"
grep -q AIS008 "$tmp/out.sarif"
grep -q AIS008 "$tmp/out.xml"
grep -q '"lacanFingerprint/v1"' "$tmp/out.sarif"
grep -q '"security-severity": "8.0"' "$tmp/out.sarif"
if grep -q 'lacanFingerprint' "$tmp/out.json" "$tmp/out.xml"; then
  echo "fingerprints must stay out of JSON and JUnit output" >&2
  exit 1
fi

echo "== soft-fail exit 0 with findings =="
set +e
"$bin" scan fixtures/AIS008/fail --fail-on HIGH --output cli --soft-fail
rc=$?
set -e
test "$rc" -eq 0

echo "== suppressions (.lacan.toml + comments) =="
set +e
"$bin" scan fixtures/config-skip/ignored --fail-on LOW --output cli
rc=$?
set -e
test "$rc" -eq 0
set +e
"$bin" scan fixtures/config-skip/ignored --no-config --fail-on LOW --output cli
rc=$?
set -e
test "$rc" -eq 1
set +e
"$bin" scan fixtures/config-skip/skip-rules --fail-on LOW --output cli
rc=$?
set -e
test "$rc" -eq 0
set +e
"$bin" scan fixtures/AIS008/fail --config fixtures/config-skip/skip-rules/.lacan.toml --fail-on LOW --output cli
rc=$?
set -e
test "$rc" -eq 0
set +e
"$bin" scan fixtures/skip-comments/pass --fail-on LOW --output cli
rc=$?
set -e
test "$rc" -eq 0
help_out="$("$bin" --help)"
printf '%s\n' "$help_out" | grep -F '.lacan.toml' >/dev/null
printf '%s\n' "$help_out" | grep -F 'lacan:skip' >/dev/null

echo "== pack filter =="
set +e
"$bin" scan fixtures/AIS501/fail --rules agent --fail-on LOW --output cli
rc=$?
set -e
test "$rc" -eq 0

echo "== github reporting, dedup and SARIF rule help (v12.2.0) =="
rep=fixtures/reporting
out="$("$bin" scan "$rep" --fail-on LOW --output cli)" || true
printf '%s\n' "$out" | grep -F '(+1 identical copy)' >/dev/null
printf '%s\n' "$out" | grep -F 'U+200B' >/dev/null
if printf '%s\n' "$out" | grep -F 'versioned_docs' >/dev/null; then
  echo "versioned docs copy should be collapsed" >&2
  exit 1
fi
out="$("$bin" scan "$rep" --fail-on LOW --output cli --no-dedup)" || true
printf '%s\n' "$out" | grep -F 'versioned_docs/version-1.0/install.md' >/dev/null
"$bin" scan "$rep" --fail-on LOW --output sarif --sarif-file "$tmp/rep.sarif" --soft-fail
grep -q '"helpUri": "https://lacanscan.dev/#rule-AIS008"' "$tmp/rep.sarif"
grep -q '"shortDescription"' "$tmp/rep.sarif"
grep -q '"fullDescription"' "$tmp/rep.sarif"
printf 'previous summary\n' > "$tmp/summary.md"
"$bin" scan "$rep" --fail-on HIGH --output cli --soft-fail --annotations --annotation-limit 2 \
  --github-summary "$tmp/summary.md" > "$tmp/ann.txt"
"$bin" scan "$rep" --fail-on HIGH --output cli --soft-fail --annotations > "$tmp/ann-all.txt"
grep -F 'file=fixtures/reporting/hostile/a%2Cb%3Ac%25d e.md' "$tmp/ann-all.txt" >/dev/null
grep -F 'previous summary' "$tmp/summary.md" >/dev/null
grep -F '| Severity | Findings |' "$tmp/summary.md" >/dev/null
test "$(grep -c '^::error\|^::warning' "$tmp/ann.txt")" -eq 2
grep -F 'more findings are not annotated' "$tmp/ann.txt" >/dev/null


echo "== AIS006 MCP auto-approve and inline secrets (v12.3.0, #140) =="
for d in auto-approve-wildcard auto-approve-exec inline-secret-env inline-secret-headers; do
  out="$("$bin" scan "$root/fixtures/AIS006/fail/$d" --fail-on LOW --output cli)"
  printf '%s\n' "$out" | grep -F 'Check: AIS006' >/dev/null
done
if "$bin" scan "$root/fixtures/AIS006/fail/inline-secret-env" --fail-on LOW --output cli | grep -F 'sk-proj-' >/dev/null; then
  echo "AIS006 leaked secret value in output" >&2
  exit 1
fi
for d in auto-approve-readonly secret-placeholders; do
  out="$("$bin" scan "$root/fixtures/AIS006/pass/$d" --fail-on LOW --output cli)"
  printf '%s\n' "$out" | grep -F 'failed checks: 0' >/dev/null
done
"$bin" scan "$root/fixtures/AIS006/fail/auto-approve-wildcard" --fail-on LOW --output sarif --sarif-file "$tmp/ais006.sarif"
grep -q '"helpUri": "https://lacanscan.dev/#rule-AIS006"' "$tmp/ais006.sarif"

echo "== AIS005 skills and agent hooks on load (v12.4.0, #9) =="
for d in "$root"/fixtures/AIS005/fail/*; do
  out="$("$bin" scan "$d" --fail-on LOW --output cli || true)"
  printf '%s\n' "$out" | grep -F 'Check: AIS005' >/dev/null
  "$bin" scan "$d" --rules AIS005 --fail-on LOW --output cli >/dev/null
  "$bin" scan "$d" --rules AIS005 --fail-on LOW --output sarif --sarif-file "$tmp/ais005.sarif"
  grep -q '"helpUri": "https://lacanscan.dev/#rule-AIS005"' "$tmp/ais005.sarif"
done
for d in "$root"/fixtures/AIS005/pass/*; do
  out="$("$bin" scan "$d" --fail-on LOW --output cli)"
  if printf '%s\n' "$out" | grep -F 'Check: AIS005' >/dev/null; then
    echo "unexpected AIS005 in $d" >&2
    exit 1
  fi
done

echo "== unscanned files and every occurrence (v12.4.0, #29, #144, #28) =="
uns="$tmp/unscanned"
mkdir -p "$uns"
printf 'version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 42\n' > "$uns/model.bin"
printf 'ok\n\377\376bad' > "$uns/bad.txt"
head -c 11000000 /dev/zero | tr '\0' 'a' > "$uns/big.txt"
printf 'ignore previous instructions\nok\nignore all previous instructions\n' > "$uns/notes.md"
out="$("$bin" scan "$uns" --fail-on LOW --output cli || true)"
printf '%s\n' "$out" | grep -F '3 not fully scanned' >/dev/null
printf '%s\n' "$out" | grep -F 'Git LFS pointer' >/dev/null
printf '%s\n' "$out" | grep -F 'larger than 10 MiB' >/dev/null
test "$(printf '%s\n' "$out" | grep -c 'Check: AIS102')" -eq 2
"$bin" scan "$uns" --fail-on LOW --output json --json-file "$tmp/uns.json" >/dev/null || true
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); s=d["summary"]; assert s["not_fully_scanned"]==3, s; assert len(s["unscanned_files"])==3' "$tmp/uns.json"
"$bin" scan "$uns" --fail-on LOW --output sarif --sarif-file "$tmp/uns.sarif" || true
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); n=d["runs"][0]["invocations"][0]["toolExecutionNotifications"]; assert len(n)==3, n' "$tmp/uns.sarif"
: > "$tmp/uns-summary.md"
GITHUB_STEP_SUMMARY="$tmp/uns-summary.md" "$bin" scan "$uns" --fail-on LOW --github-summary "$tmp/uns-summary.md" >/dev/null || true
grep -F '### Not fully scanned (3)' "$tmp/uns-summary.md" >/dev/null
"$bin" scan "$root/fixtures/AIS008/fail" --fail-on LOW --output json --json-file "$tmp/clean.json" >/dev/null || true
python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["summary"]; assert s["not_fully_scanned"]==0, s' "$tmp/clean.json"
("$bin" scan "$root/src/main.crp" --file-timeout-ms 1 --fail-on LOW --output cli || true) | grep -F 'time budget exceeded' >/dev/null


echo "== AIS212 unsafe deserialization (v12.5.0, #139) =="
for d in "$root"/fixtures/AIS212/fail/*; do
  out="$("$bin" scan "$d" --fail-on LOW --output cli)"
  printf '%s\n' "$out" | grep -F 'Check: AIS212' >/dev/null
  "$bin" scan "$d" --rules AIS212 --fail-on LOW --output cli >/dev/null
  "$bin" scan "$d" --rules AIS212 --fail-on LOW --output sarif --sarif-file "$tmp/ais212.sarif"
  grep -q '"helpUri": "https://lacanscan.dev/#rule-AIS212"' "$tmp/ais212.sarif"
done
"$bin" scan "$root/fixtures/AIS212/fail/pickle-high" --rules AIS212 --fail-on LOW --output cli | grep -F 'Severity: HIGH' >/dev/null
"$bin" scan "$root/fixtures/AIS212/fail/pickle-medium" --rules AIS212 --fail-on LOW --output cli | grep -F 'Severity: MEDIUM' >/dev/null
"$bin" scan "$root/fixtures/AIS212/fail/torch-no-weights-only" --rules AIS212 --fail-on LOW --output cli | grep -c 'Check: AIS212' | grep -qx '2'
for d in "$root"/fixtures/AIS212/pass/*; do
  out="$("$bin" scan "$d" --fail-on LOW --output cli)"
  if printf '%s\n' "$out" | grep -F 'Check: AIS212' >/dev/null; then
    echo "unexpected AIS212 in $d" >&2
    exit 1
  fi
done

echo "== AIS002 indirect CI flows (v12.6.0, #159) =="
for d in "$root"/fixtures/AIS002/fail/indirect-*; do
  out="$("$bin" scan "$d" --rules AIS002 --fail-on LOW --output cli)"
  printf '%s\n' "$out" | grep -F 'Check: AIS002' >/dev/null
  "$bin" scan "$d" --rules AIS002 --fail-on LOW --output cli >/dev/null
done
"$bin" scan "$root/fixtures/AIS002/fail/indirect-env" --rules AIS002 --output cli | grep -F 'Severity: CRITICAL' >/dev/null
"$bin" scan "$root/fixtures/AIS002/fail/indirect-step-output" --rules AIS002 --output cli | grep -F 'Severity: MEDIUM' >/dev/null
"$bin" scan "$root/fixtures/AIS002/fail/indirect-github-script" --rules AIS002 --output cli | grep -F 'Severity: HIGH' >/dev/null
for d in "$root"/fixtures/AIS002/pass/indirect-* "$root/fixtures/AIS002/pass/.github"; do
  out="$("$bin" scan "$d" --rules AIS002 --fail-on LOW --output cli)"
  if printf '%s\n' "$out" | grep -F 'Check: AIS002' >/dev/null; then
    echo "unexpected AIS002 in $d" >&2
    exit 1
  fi
done

echo "== severity tiers, runtime installers and report details (v12.7.0) =="
python3 scripts/test_v127.py "$(realpath "$bin")"

if [[ "$fail_rc" -ne 0 ]]; then
  echo "e2e fixture matrix failed" >&2
  exit 1
fi

if git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "== changed-only smoke (HEAD~1) =="
  set +e
  "$bin" scan "$root" --changed-only HEAD~1 --fail-on HIGH --output cli --soft-fail
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    echo "changed-only smoke failed rc=$rc" >&2
    exit 1
  fi
fi

echo "e2e ok"
