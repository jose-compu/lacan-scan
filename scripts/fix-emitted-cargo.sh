#!/usr/bin/env bash
# After `crisp emit`, rewrite target/rust/Cargo.toml:
# - package name lacan-scan and [[bin]] name lacan already come from crisp.toml
#   (name = "lacan", cargo_name = "lacan-scan", Crisp 1.12+)
# - optional publish metadata + versioned lacan_shim dep
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
manifest="${root}/target/rust/Cargo.toml"
for_publish=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --for-publish) for_publish=1; shift ;;
    -h|--help)
      echo "usage: $0 [--for-publish]" >&2
      exit 0
      ;;
    *)
      echo "unknown arg: $1" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "$manifest" ]]; then
  echo "missing $manifest (run: crisp emit .)" >&2
  exit 2
fi

version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$root/crisp.toml" | head -1)"
if [[ -z "$version" ]]; then
  echo "could not read version from crisp.toml" >&2
  exit 2
fi

python3 - "$manifest" "$version" "$for_publish" <<'PY'
import pathlib, re, sys

path = pathlib.Path(sys.argv[1])
version = sys.argv[2]
for_publish = sys.argv[3] == "1"
text = path.read_text()

meta = f'''description = "Static AI-safety scanner for Git repositories (CLI: lacan)"
license = "Apache-2.0"
repository = "https://github.com/jose-compu/lacan-scan"
homepage = "https://jose-compu.github.io/lacan-scan/"
documentation = "https://docs.rs/lacan-scan"
readme = "README.md"
keywords = ["security", "ai", "scanner", "sarif", "sast"]
categories = ["command-line-utilities", "development-tools"]
'''

if "description =" not in text:
    text = text.replace(
        f'version = "{version}"\nedition = "2021"\n',
        f'version = "{version}"\nedition = "2021"\n{meta}',
        1,
    )

# Path for local builds; version is required for `cargo package` / publish.
text = re.sub(
    r'lacan_shim = \{[^}]+\}',
    f'lacan_shim = {{ version = "{version}", path = "../../crates/lacan_shim" }}',
    text,
    count=1,
)

if for_publish:
    if "include =" not in text:
        text = text.replace(
            "[workspace]\n",
            'include = ["src/**/*", "README.md", "LICENSE"]\n\n[workspace]\n',
            1,
        )

path.write_text(text)
print(f"fixed {path} (bin=lacan, version={version}, for_publish={for_publish})")
PY

# Crisp 1.15.0 workarounds for `catch` on fallible std fs calls (read_to_string,
# fs_write), used by the Crisp read_text and write_file:
# - submodules name `CrispError` without importing it, so import it from the
#   crate root where it is used;
# - a function that catches is emitted as returning Result, and its callers get
#   `?`, while the test harness calls functions without `?`. Every catch here
#   handles its error, so unwrap those Result signatures, drop the matching `?`,
#   and qualify bare read_text/write_file calls emitted in test modules.
# Harmless once the compiler emits this correctly.
src_dir="${root}/target/rust/src"
if [[ -d "$src_dir" ]]; then
python3 - "$src_dir" <<'PY'
import pathlib, re, sys
src = pathlib.Path(sys.argv[1])
FUNCS = ["read_text", "write_file", "collapse_findings", "resolve_config_text",
         "scan_path", "scan_path_with_stats", "emit_reports", "emit_github",
         "unscanned_reason", "read_bytes_probe",
         "cf_resolve", "cf_steps", "cf_analyze_job", "cf_analyze", "cf_call",
         "ais002_indirect", "scan_ci", "run_detectors"]

def match_paren(s, i):
    # s[i] == '(' ; return index of matching ')' skipping string/char literals
    depth = 0; j = i; n = len(s)
    while j < n:
        c = s[j]
        if c == '"':
            j += 1
            while s[j] != '"':
                if s[j] == '\\': j += 1
                j += 1
        elif c == "'":
            # char literal or lifetime
            m = re.match(r"'(\\.|[^\\'])'", s[j:])
            if m: j += len(m.group(0)) - 1
        elif c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0: return j
        j += 1
    raise ValueError("unbalanced")

def unwrap_ok(s, fname):
    sig = re.compile(r"fn " + fname + r"\b[^{]*?-> Result<(.*), CrispError> \{")
    m = sig.search(s)
    if not m: return s
    ret = m.group(1).strip()
    new_sig = m.group(0)[:-1].replace("-> Result<%s, CrispError>" % m.group(1), "" if ret == "()" else "-> " + ret)
    # find body end
    start = m.end() - 1
    # fix script may have inserted imports before, fine
    depth = 0; j = start
    while True:
        c = s[j]
        if c == '"':
            j += 1
            while s[j] != '"':
                if s[j] == '\\': j += 1
                j += 1
        elif c == '{': depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0: break
        j += 1
    body = s[start:j+1]
    k = -1
    for mm in re.finditer(r"Ok\(", body):
        if body[match_paren(body, mm.end() - 1) + 1:].lstrip().startswith("=>"):
            continue
        k = mm.start()
    if k < 0: raise SystemExit("no Ok wrapper in " + fname)
    close = match_paren(body, k + 2)
    body = body[:k] + body[k+3:close] + body[close+1:]
    # New indirect-flow functions also wrap early returns in Ok(...).
    if fname.startswith("cf_") or fname in ("ais002_indirect", "scan_ci", "run_detectors"):
        while True:
            mm = re.search(r"return Ok\(", body)
            if not mm: break
            a = mm.end() - 3
            close = match_paren(body, mm.end() - 1)
            body = body[:a] + body[a+3:close] + body[close+1:]
    return s[:m.start()] + new_sig + body + s[j+1:]

def strip_q(s):
    for f in FUNCS:
        out = []; i = 0
        pat = re.compile(r"(?<![A-Za-z0-9_])" + f + r"\(")
        while True:
            m = pat.search(s, i)
            if not m: out.append(s[i:]); break
            close = match_paren(s, m.end() - 1)
            out.append(s[i:close+1])
            i = close + 1
            if i < len(s) and s[i] == '?': i += 1
        s = "".join(out)
    return s

for p in sorted(src.rglob("*.rs")):
    s = p.read_text()
    orig = s
    if p == src / "main.rs":
        s = s.replace("pub fn main() -> Result<(), CrispError> {", "pub fn main() {")
        s = s.replace("#![allow(dead_code, unused_variables, clippy::all)]", "#![allow(dead_code, unused_variables, unused_parens, clippy::all)]")
        s = s.replace("Ok(crate::text::process_exit(0))", "crate::text::process_exit(0)")
    for f in FUNCS:
        s = unwrap_ok(s, f)
    s = strip_q(s)
    # qualify bare calls emitted by the test harness
    if p != src / "text.rs":
        s = re.sub(r"(?<![A-Za-z0-9_:.])(read_text|write_file)\(", r"crate::text::\1(", s)
    else:
        # inside text.rs bare calls resolve locally, except nothing to do
        pass
    s = re.sub(r"crate::text::char_slice\((?!&)([A-Za-z_]\w*),", r"crate::text::char_slice(&\1,", s)
    s = s.replace("use crate::CrispError;\n", "")
    if p != src / "main.rs" and "CrispError" in s:
        s = "use crate::CrispError;\n" + s
    if p == src / "detect" / "ci_flow.rs":
        s = s.replace("pub fr_found: Vec<Finding>", "pub fr_found: Vec<crate::finding::Finding>")
    if s != orig:
        p.write_text(s)

PY
  if grep -rn 'CrispError' "$src_dir" --include='*.rs' | grep -v "^$src_dir/main.rs" | grep -q .; then
    python3 - "$src_dir/main.rs" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace("\nenum CrispError {", "\npub enum CrispError {", 1))
PYEOF
  fi
fi
