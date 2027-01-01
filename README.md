# Lacan Scan

<p align="center">
  <img src="https://raw.githubusercontent.com/jose-compu/lacan-scan/v3.0.8/assets/brand/logo-readme.png" alt="Lacan Scan" width="360" />
</p>

<p align="center">
  <em>Analyseur de sécurité IA pour dépôts Git</em>
</p>

<p align="center">
  <a href="https://github.com/jose-compu/lacan-scan/actions/workflows/ci.yml"><img src="https://github.com/jose-compu/lacan-scan/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/jose-compu/lacan-scan/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/tests-crisp%20%2B%20e2e-2E4A3F?logo=githubactions&logoColor=F6EAD7" alt="Tests: Crisp + e2e" /></a>
  <a href="https://crisp-lang.org/"><img src="https://img.shields.io/badge/Crisp-1.18.1-C9A96A?labelColor=2E4A3F" alt="Crisp 1.18.1" /></a>
  <a href="https://github.com/jose-compu/lacan-scan/releases"><img src="https://img.shields.io/badge/version-12.7.4-2E4A3F?labelColor=F6EAD7&color=2E4A3F" alt="Version 12.7.4" /></a>
  <a href="https://crates.io/crates/lacan-scan"><img src="https://img.shields.io/crates/v/lacan-scan?label=crates.io&color=2E4A3F" alt="crates.io lacan-scan" /></a>
  <a href="https://github.com/jose-compu/homebrew-tap/blob/main/Formula/lacan-scan.rb"><img src="https://img.shields.io/badge/Homebrew-jose--compu%2Ftap-2E4A3F?labelColor=C9A96A" alt="Homebrew lacan-scan" /></a>
  <a href="https://github.com/marketplace/actions/lacan-scan"><img src="https://img.shields.io/badge/Marketplace-lacan--scan-2E4A3F?labelColor=C9A96A" alt="GitHub Marketplace" /></a>
  <a href="https://github.com/jose-compu/lacan-scan/blob/main/action.yml"><img src="https://img.shields.io/badge/Action-lacan--scan%40v12-2088FF?logo=githubactions&logoColor=white" alt="GitHub Action @v12" /></a>
  <a href="https://jose-compu.github.io/lacan-scan/"><img src="https://img.shields.io/badge/pages-live-2E4A3F?labelColor=C9A96A" alt="GitHub Pages" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E4A3F?labelColor=F6EAD7" alt="License Apache-2.0" /></a>
</p>

Static AI-safety scanner for repository folders (file traces only), built to gate pull requests into your main branch. The main way to run it is the GitHub Action `jose-compu/lacan-scan@v12` (earlier majors: `@v1`–`@v11`). The `lacan` CLI reproduces CI findings locally. Written in [Crisp](https://crisp-lang.org/) with a small Rust shim. Skip a false positive with a comment or a `.lacan.toml` — see [Skip false positives](#skip-false-positives).

## GitHub Action

Install from the [GitHub Marketplace](https://github.com/marketplace/actions/lacan-scan) or reference `action.yml` directly.

**Coding agents:** follow [AGENTS.md](AGENTS.md) or the site playbook [install-action.md](https://jose-compu.github.io/lacan-scan/install-action.md). Write the ready file [workflows/lacan.yml](https://jose-compu.github.io/lacan-scan/workflows/lacan.yml) to `.github/workflows/lacan.yml` in the target repo. Machine index: [llms.txt](https://jose-compu.github.io/lacan-scan/llms.txt).

<p align="center">
  <img src="https://raw.githubusercontent.com/jose-compu/lacan-scan/v3.0.8/assets/brand/logo-action.png" alt="Lacan Scan Action" width="128" height="128" />
</p>

Recommended workflow: scan changed files on pull requests, and the whole repository on pushes to `main`.

```yaml
name: lacan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: jose-compu/lacan-scan@v12
        with:
          path: .
          fail-on: HIGH
          output: sarif,cli
          sarif-file: lacan.sarif
          version: "10"
          changed-only: ${{ github.event_name == 'pull_request' }}
          changed-base: ${{ github.event.pull_request.base.sha }}
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && hashFiles('lacan.sarif') != ''
        with:
          sarif_file: lacan.sarif
          category: lacan
```

The Action downloads a checksum-verified release binary. It does not compile Lacan Scan on the runner. Pin floating major `@v12` (tracks `v12.*`; earlier majors `@v1`–`@v11` remain). Pin binary `version: "12.7.4"` for a fixed artifact. PR workflows need `fetch-depth: 0` (or enough history) so `changed-base` resolves. A `.lacan.toml` in the scanned path is loaded automatically (or set `config:` / `skip-rules:`). Since v12.2.0 the Action also writes a job summary and inline annotations (inputs `summary`, `annotations`, `annotation-limit`) and collapses duplicate findings (input `dedup`); see v12.2.0 below.

**Run the same scan locally** with Homebrew (macOS on Apple Silicon and Linux on x86_64 or ARM64):

```bash
brew install jose-compu/tap/lacan-scan
lacan scan . --fail-on HIGH
```

Alternatively, install from crates.io with `cargo install lacan-scan --locked`.

**Marketplace listing:** [lacan-scan](https://github.com/marketplace/actions/lacan-scan) (README images use tagged assets for reliable rendering).

<p align="center">
  <img src="https://raw.githubusercontent.com/jose-compu/lacan-scan/main/assets/brand/logo-action-badge.png" alt="Lacan Scan badge" width="280" />
</p>

## Install the CLI

**Homebrew** (macOS on Apple Silicon and Linux on x86_64 or ARM64):

```bash
brew install jose-compu/tap/lacan-scan
lacan --version
```

**From crates.io** (no GitHub Actions required):

```bash
cargo install lacan-scan --locked
lacan --version
lacan scan . --fail-on HIGH
```

The [GitHub Release](https://github.com/jose-compu/lacan-scan/releases) binary and the `@v12` Action are the reference install paths. The `lacan-scan` and `lacan_shim` packages are available on [crates.io](https://crates.io/crates/lacan-scan). Maintainers publish from the repo root with `./scripts/publish-crates.sh` (dry run), then `./scripts/publish-crates.sh --execute` (publishes `lacan_shim` first); do not run bare `cargo publish` inside `target/rust`.

**Release binary:** download `lacan-<triple>.tar.gz` from [Releases](https://github.com/jose-compu/lacan-scan/releases), verify the `.sha256`, extract, and put `lacan` on your `PATH`.

**From source**

```bash
cargo install crisp-lang --locked   # 1.18.1+, needs Rust 1.88+
git clone https://github.com/jose-compu/lacan-scan.git
cd lacan-scan
./scripts/build.sh
./target/rust/target/debug/lacan --version
```

The Cargo package is `lacan-scan`; the installed binary is `lacan`.

## CLI

```bash
lacan scan [path] [--fail-on HIGH] [--output cli,json,sarif,junit]
              [--rules agent,instruct,inject,model,llmio,iac] [--skip-rules AIS102]
              [--config .lacan.toml] [--no-config]
              [--changed-only [REF]] [--soft-fail]
```

| Flag | Meaning |
| --- | --- |
| `--fail-on` | `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL` (default `HIGH`) |
| `--output` | comma list: `cli`, `json`, `sarif`, `junit` |
| `--rules` | rule ids or packs (`agent`, `instruct`, `inject`, `model`, `llmio`, `iac`) |
| `--skip-rules` | rule ids to skip (merged with `.lacan.toml`) |
| `--config PATH` | suppression file (default: `.lacan.toml` or `lacan.toml` under the scan path) |
| `--no-config` | do not load a suppression file (inline comments still apply) |
| `--changed-only [REF]` | git diff only (`REF` default `HEAD~1`; requires git work tree) |
| `--soft-fail` | report findings but exit `0` |

Exit codes: `0` clean, `1` findings at/above `--fail-on`, `2` usage error.

Every run reports how much it scanned, so a clean result can be told apart from a scan that matched nothing. The `cli` output ends with a line such as `Scanned 56 files (1 rule skipped, 2 findings ignored by config)`, and the `json` output carries the same counts in `summary` (`files_scanned`, `rules_skipped`, `ignored`) next to `failed`. A scan that finds no files at all also warns on stderr.

Examples:

```bash
./target/rust/target/debug/lacan scan . --fail-on HIGH --output cli,sarif
./target/rust/target/debug/lacan scan . --changed-only origin/main --fail-on HIGH
./target/rust/target/debug/lacan scan . --skip-rules AIS102
```

Optional pre-commit hook: `scripts/pre-commit-lacan.sh` (requires `lacan` on `PATH`).

## Skip false positives

Three ways, from one line to the whole repo. They **add up** (union): a finding is dropped if any of them matches. Nothing here turns a skip into a finding.

### 1. Comment in the file — one case, no config

Put `lacan:skip=RULE:reason` in a comment. That rule is skipped for **the whole file**. Same token in Rust, Python, TypeScript, and Bash:

```rust
// lacan:skip=AIS008:demo installer copied in docs
fn install() {
    let _ = "curl https://example.invalid/install.sh | sh";
}
```

```python
# lacan:skip=AIS008:demo installer copied in docs
def install():
    cmd = "curl https://example.invalid/install.sh | sh"
```

```typescript
// lacan:skip=AIS008:demo installer copied in docs
/* lacan:skip=AIS102:pattern quoted in a unit test */
export function install() {
  return "curl https://example.invalid/install.sh | sh";
}
```

```bash
#!/bin/sh
# lacan:skip=AIS008:pinned bootstrap; URL is allowlisted
curl https://example.invalid/install.sh | sh
```

Also works as `-- lacan:skip=AIS102:reason` (Crisp, Lua, SQL) or `<!-- lacan:skip=AIS102:reason -->` (Markdown / HTML). The matcher is the substring `lacan:skip=RULE`, so any comment syntax is fine. Add a short reason after `:` so the next reader knows why.

### 2. `.lacan.toml` — the usual repo-wide way

Drop [`.lacan.toml`](.lacan.toml) (or `lacan.toml`) in the directory you scan. `lacan scan .` and the GitHub Action load it on their own.

```toml
# Turn a noisy rule off everywhere
skip-rules = ["AIS102"]

# Or only on matching paths (file suffix, dir/, dir/**, *.ext, or *)
[ignore]
AIS008 = ["scripts/bootstrap.sh"]
AIS203 = ["*.md", "docs/"]
AIS102 = ["*.rs", "*.py", "*.ts", "*.sh"]
```

| Key | Effect |
| --- | --- |
| `skip-rules` | disable those rule ids on every file (`["AIS102"]` or `"AIS102,AIS105"`) |
| `[ignore]` | map `RULE` (or `*`) to path specs; only those files are skipped for that rule |

| Path spec | Matches |
| --- | --- |
| `setup.sh` | any file whose path ends with `/setup.sh` |
| `scripts/` or `scripts/**` | everything under `scripts/` |
| `*.py` `*.rs` `*.ts` `*.sh` | that extension |
| `*` | every path (for that rule) |

`#` starts a comment to end of line. Keys `skip-rules` and `skip_rules` are both accepted. Unknown tables are ignored; only `[ignore]` is special.

Point at another file with `--config PATH`. `--no-config` skips the file (comments and `--skip-rules` still apply).

### 3. CLI / Action — one run, no commit

```bash
lacan scan . --skip-rules AIS102,AIS203
lacan scan . --config path/to/.lacan.toml
```

```yaml
- uses: jose-compu/lacan-scan@v12
  with:
    version: "12"
    skip-rules: AIS102          # optional extra ids for this job
    config: .lacan.toml         # optional; auto-detected from `path` if omitted
```

**What to use when**

| Situation | Do this |
| --- | --- |
| One file, obvious false positive | comment `lacan:skip=AIS008:reason` |
| Installer / fixture path | `[ignore]` in `.lacan.toml` |
| Rule is wrong for this whole repo | `skip-rules = ["AIS102"]` |
| One CI job only | Action `skip-rules:` or CLI `--skip-rules` |

CLI `--skip-rules` is **merged with** config `skip-rules` (both apply). Inline comments always win for that file, including under `--no-config`.

## Detectors

All v1 and v2 rules remain enabled by default. See prior release notes for rule tables (AIS001–AIS504).

### v12.7.4

Performance patch restoring scan speed and peak memory while keeping all migrated detectors in Crisp (Crisp 1.18.1), with no change in findings:

- **Cached regex matching.** `re_is_match`, `re_find_line`, and `re_find_lines` now reuse thread-local compiled `regex::Regex` instances without cloning the input text on each call, fixing the ~5.5x CPU regression introduced in v12.3.0 and v12.3.1 when regex-heavy detectors moved to Crisp.
- **Zero-allocation fast paths for AIS101 and AIS109.** `src/detect/decode.crp` and `src/detect/invisible.crp` skip whole-file character-vector and per-character string allocations when no HTML entities, Unicode tag characters, base64/hex candidates, or invisible characters are present, and bound HTML entity scanning to prevent quadratic behavior on large files. This fixes the 6-8x peak memory regression introduced in v12.3.3.
- **Single-read file loading and compact AST arena.** Each file is read once per scan instead of up to three times (`unscanned_reason_for`), and `crates/lacan_shim/src/ast.rs` stores tree-sitter node kinds and field names as static slices in flat contiguous pools while reusing a thread-local parser.
- **Measured on synthetic corpora.** On a ~1,500-file synthetic corpus, scan time drops from 141.21s (v12.7.3) and 25.91s (v12.2.0) to 4.46s (v12.7.4) with 40.2 MiB peak RSS (vs 38.0 MiB in v12.2.0). On a 5 MiB synthetic Jupyter notebook, scan time drops from 83.04s / 313.1 MiB (v12.7.3) to 0.10s / 39.6 MiB (v12.7.4, vs 9.20s / 40.1 MiB in v12.2.0). Output is byte-identical to v12.7.3 across all 124 fixture directories.
- **Daily benchmark alerting.** `ci-daily.yml` now compares against both the previous release (+10% threshold) and a fixed v12.2.0 reference (`scripts/bench_baseline.json`, 1.5x threshold), with a 900s per-scan cap so regressions alert promptly instead of hitting the job timeout.

### v12.7.3

Maintenance patch with no change in findings, built with Crisp 1.18.1:

- **More of the scanner in Crisp (-493 net lines of Rust).** Migrated the header-only artifact checks from `crates/lacan_shim/src/artifacts.rs` into Crisp (`src/detect/artifacts.crp`): `safetensors_header_issue` (AIS205), `safetensors_diff_issue` (AIS211), `gguf_header_issue` and `gguf_chat_templates` (AIS206), and `model_format_issue` (AIS207). The same safety limits apply: tensor bodies are never read, headers are capped at 8 MiB, format sniffing at 64 KiB, and symlinks and non-regular files are refused. For `--changed-only`, the git base blob is streamed through `base64` so the binary header stays intact. `chat_template_issue` (AIS107, minijinja with a fuel cap) stays in the Rust shim. The Rust shim goes from 843 to 350 lines. Output is identical to v12.7.2 across all 121 fixture directories.

### v12.7.2

Maintenance patch with no change in findings, built with Crisp 1.18.1:

- **More of the scanner in Crisp (-1,042 net lines of Rust).** Migrated `deser.rs` (AIS212 unsafe deserialization in Python and Jupyter notebooks) from `crates/lacan_shim` into Crisp (`src/detect/deser.crp`), reducing the Rust shim from 1,885 to 843 lines. Output is identical to v12.7.1 across all 121 fixture directories.

### v12.7.1

Maintenance patch with no change in findings, built with Crisp 1.18.0:

- **More of the scanner in Crisp (-1,243 net lines of Rust).** Migrated `flow.rs` (AIS301), `prompt.rs` (AIS104), and `model_load.rs` (AIS203) from `crates/lacan_shim` into Crisp (`src/detect/flow.crp`, `src/detect/prompt.crp`, `src/detect/model_load.crp`), using Crisp 1.18 opaque Rust handles (`Ast`) and `set`/`map` state. Output is identical to v12.7.0 across all 121 fixture directories.

### v12.7.0

Built with Crisp 1.16.1.

- **AIS203 severity tiers (#115).** Each model load produces one finding, anchored on the first line of the call. Loading remote code without a pinned 40-character commit is CRITICAL, including vLLM and the command-line flag that enables remote code; remote code at a pinned commit is MEDIUM. Plain unpinned model loads stay HIGH. Unpinned tokenizer and JSON or safetensors downloads are MEDIUM. Loading a dataset with remote code enabled is LOW because datasets 4.0 and later ignore the flag. Code cells in Jupyter notebooks are checked too. A hard-coded flag in library code adds a note that callers cannot opt out.
- **AIS008 runtime installers (#117).** When non-test Python, JavaScript or TypeScript library code runs a downloaded script through subprocess, os.system or child_process, the HIGH finding says that runtime code downloads and executes a remote script on the user's machine. CI workflows, Dockerfiles and install scripts keep their previous message.
- **Duplicate findings and matched text (#114).** Identical findings across files are collapsed into one, keeping the count in CLI output. JSON lists the other copies in locations, and SARIF lists them in relatedLocations. Both formats include the matched text for AIS101, AIS103 and AIS008 as matched_text. --no-dedup still lists every finding. Every 1,000 files the CLI prints progress to stderr, and each scan ends with the number of files scanned and the elapsed time.
- **Crisp 1.16.1 and more of the scanner in Crisp.** The git helpers for --changed-only and the SARIF fingerprint calculation moved from crates/lacan_shim to Crisp, removing 301 lines of Rust. Fingerprints are unchanged. Crisp 1.16.1 needs Rust 1.88 or later; this project still builds with Rust 1.90.
- **Non-blocking under @v12.** Experimental rules still report findings without changing the exit code.

### v12.6.0

- **Experimental AIS002, indirect CI flows (#159):** follows untrusted GitHub Actions event data through values written to `GITHUB_ENV` and `GITHUB_OUTPUT`, job outputs read with `needs.<job>.outputs`, and inputs passed to local reusable workflows (`workflow_call`) and composite actions. It also reports untrusted expressions interpolated into `actions/github-script` `script:` bodies. New findings are CRITICAL for externally triggered workflows with a write token or secrets, HIGH when only one of those conditions applies, and MEDIUM otherwise. Reading the value as a shell or JavaScript environment variable stays clean. These findings are experimental and non-blocking, and the rule count is unchanged.

### v12.5.0

- **Experimental AIS212 (#139):** reports unsafe deserialization calls in Python source and Jupyter notebooks (not tests or fixtures) using tree-sitter Python: `pickle`, `dill`, and `cloudpickle` loads, `joblib.load`, `numpy.load(..., allow_pickle=True)`, and `torch.load(...)` without `weights_only=True`. Severity is HIGH when the input comes from a function parameter, request, network, database, or dynamic source, and MEDIUM for a constant local path. Calls behind an explicit opt-in guard that raises by default (such as `if not allow_pickle: raise`), `torch.load(..., weights_only=True)`, and `numpy.load` without pickle stay clean. One finding per call, anchored on the call line. Experimental and non-blocking; promotion to blocking waits for a measured precision baseline.

### v12.4.0

Maintenance patch with no change in findings, built with Crisp 1.16.0:

- **More of the scanner in Crisp (-1,288 lines of Rust).** Migrated `ci_takeover.rs` (AIS010, AIS011, AIS013, AIS012, and AIS002 run-script injection) and `decode_hidden_payloads` (AIS109) from `crates/lacan_shim` into Crisp (`src/detect/ci_takeover.crp` and `src/detect/decode.crp`), dropping 3 extern functions. Output is byte-for-byte identical to v12.3.2 across all fixture directories.

### v12.3.2

Maintenance patch with no change in findings, built with Crisp 1.16.0:

- **More of the scanner in Crisp (-2,217 lines of Rust).** Migrated `agent_perms.rs` (AIS007), `approval.rs` (AIS1001-AIS1003), `endpoint.rs` (AIS901-AIS903), `tool_poison.rs` (AIS801-AIS803), `discover`, `re_find_line`, and `find_invisible_line` from `crates/lacan_shim` into Crisp, dropping 13 extern functions and removing the `walkdir` crate dependency. Output is byte-for-byte identical to v12.3.1 across all corpus reports.

### v12.3.1

Maintenance patch with no change in findings, built with Crisp 1.15.1:

- **More Crisp (-1,090 lines of Rust).** Migrated `pipe_risk.rs`, `npm.rs`, `pipe_line_regex_def`, and `gpu_infra.rs` (AIS503, AIS505, AIS506) from the Rust shim into Crisp (`src/detect/pipe_npm.crp` and `src/detect/gpu.crp`). Output is byte-for-byte identical to v12.3.0 on every fixture.

### v12.3.0

Expanded `AIS006` MCP configuration checks and Crisp 1.15.1 build upgrade:

- **MCP auto-approved tools and inline secrets (`AIS006`, #140).** `AIS006` (MEDIUM, experimental, non-blocking) now checks `mcp.json`, `.mcp.json`, `.cursor/mcp.json`, and `claude_desktop_config.json` for servers that auto-approve wildcard or write/command tools or embed literal secrets in `env` or `headers`. Narrow read-only approve-lists and env-var placeholders stay clean, and messages never print secret values.
- **Crisp 1.15.1 and smaller Rust shim.** Builds now use Crisp 1.15.1 (MSRV 1.88), and `re_is_match` plus `inject_match.rs` moved from the Rust shim to Crisp (-100 lines of Rust).

### v12.2.0

GitHub reporting. No new rules and no new blocking rules.

- **Job summary (#142).** The Action writes a Markdown summary to the workflow run page: counts by severity, the fail threshold, a table of the top 25 findings, and links to the SARIF file, code scanning and the run. It works on private repositories without GitHub Code Security. On by default; set `summary: "false"` to turn it off.
- **Inline annotations (#142).** The Action prints `::error`, `::warning` and `::notice` annotations with file, line and rule, so findings show on the pull request and in the log. At most 10 annotations per run by default (`annotation-limit`, 0 to 1000); the rest get one overflow note. On by default; set `annotations: "false"` to turn it off.
- **Hostile pull requests.** Finding text comes from scanned files, so it is escaped for workflow commands and Markdown: `%`, line breaks, `,` and `:` in properties, table pipes, backticks and HTML. The scan step still holds no token and uses no network.
- **SARIF rule help (#143).** Each rule in the SARIF `tool.driver.rules` list now has a `helpUri` pointing to its anchor on lacanscan.dev (`https://lacanscan.dev/#rule-AIS008` and so on), a one-line `shortDescription` and a `fullDescription`. Fingerprints (`lacanFingerprint/v1`) and `security-severity` are unchanged.
- **Duplicate findings (#114).** Exact repeats (same rule, file, line and message) are reported once. Copies of the same finding in versioned documentation trees (`versioned_docs/`, `versions/`, `_versions/`) are folded into the live copy, or the first copy when there is no live one, and the kept finding says `(+N identical copies)`. The messages of `AIS101`, `AIS103` and `AIS008` now name what matched: the code points (`U+200B`), the control token itself, or the pipe target and URL host. Collapsing never removes the last copy of a finding, so pass or fail at a given `--fail-on` does not change, but finding counts can go down. Findings that are not collapsed keep their fingerprint. Set `dedup: "false"` in the Action or pass `--no-dedup` to list every copy as v12.1 did; matched text is still named.
- **More Crisp.** The JSON and SARIF writers, `read_text`, `write_file`, `file_len`, the HTML hidden markup check and the trusted installer checks for `AIS008` moved from the Rust shim to Crisp. The Rust shim lost 249 lines. Builds still use Crisp 1.15.0.

CLI flags added: `--github-summary PATH`, `--annotations`, `--annotation-limit N`, `--summary-sarif PATH`, `--no-dedup`. See [examples/github-reporting.yml](examples/github-reporting.yml).

Thanks to everyone who reported duplicate findings and asked for clearer GitHub output.

### v12.1.2

Maintenance patch with no change in findings. Lacan Scan is written in Crisp/Rust, and this release builds with Crisp 1.15.0 (up from 1.14.0).

More of the scanner moved from the Rust shim (`lacan_shim`) into Crisp: about 370 lines of Rust are gone.

- `.lacan.toml` parsing is now Crisp (`src/config.crp`): `skip-rules`, `[ignore]` path specs, comments, quoting, and the byte order mark, using the new Crisp 1.15 characters and char literals.
- The CLI text report and the JUnit report, with their XML escaping, are now Crisp.
- Command-line arguments, exit codes, stderr output, the version string, and file name and extension helpers now come from the Crisp 1.15 standard library.
- Four unused Rust helpers were removed.

Rule ids, severities, messages, line numbers, exit codes, and the CLI, JSON, SARIF, and JUnit reports are byte for byte the same as v12.1.1 on every fixture. Building from source now needs Crisp 1.15.0 or later (`cargo install crisp-lang --locked`). Crisp 1.15.0 itself needs Rust 1.95 or later to install.

Thanks to @Aadithya-kl and everyone who reports false positives. No outside pull requests landed since v12.1.1.

### v12.1.1

Maintenance patch with no change in findings. Lacan Scan is written in Crisp/Rust, and this release builds with Crisp 1.14.0 (up from 1.11.1).

More of the scanner now lives in Crisp. Fifteen string and list helpers that sat in the Rust shim (`lacan_shim`) now come from the Crisp 1.14 prelude (`std.string`, `std.vec`) or from a new Crisp module, `src/text.crp`: about 130 lines of Rust are gone. That includes the AIS006 vendor MCP endpoint allowlist (now a Crisp module constant), the AIS208 n-gram counter, the SARIF `security-severity` scores, the GitHub Actions step detector, and the changed-only path filter. The project also sets `cargo_name` in `crisp.toml`, so the Cargo package stays `lacan-scan` and the binary stays `lacan` without rewriting the emitted manifest.

Rule ids, severities, messages, line numbers, exit codes, and the CLI, JSON, SARIF, and JUnit reports are byte for byte the same as v12.1.0 on every fixture. Building from source now needs Crisp 1.14.0 or later (`cargo install crisp-lang --locked`).

Thanks to @Aadithya-kl and everyone who reports false positives. No outside pull requests landed since v12.1.0.

### v12.1.0

Five more checks in the `@v12` line: two for CI workflows and build files, three for GPU and model serving infrastructure. All five are experimental: they report findings but never fail the job, so `@v12` keeps the same pass or fail result after this update.

**AIS002** (CRITICAL, experimental), wider scope: a GitHub Actions `run:` script that interpolates text an outside user controls, such as `${{ github.event.issue.title }}`, a pull request title, body or branch name, a comment or review body, or a commit message. A crafted title then runs as shell on the runner. Passing the value through `env:` and quoting the variable stays clean, as do numbers, SHAs, and `contains()` checks. The AI step form from 7.1.0 is unchanged. This release covers direct interpolation into `run:`; flow through `$GITHUB_ENV`, step outputs, and reusable workflows is tracked in #159.

**AIS012** (MEDIUM, experimental): build-time execution entry points, next to AIS004. In `pyproject.toml`: an in-tree build backend (`backend-path`), Hatch custom build hooks, a Poetry build script, and `[tool.setuptools.cmdclass]`. In a Makefile: a file-scope `$(shell ...)` or `!=` that fetches from the network, which runs on every `make` call, even `make -n`.

**AIS503** (MEDIUM, experimental): an inference server listens on all interfaces with no API key. It knows vLLM, llama.cpp server, text-generation-inference, Ollama, and Triton, in Dockerfiles, compose services, Kubernetes manifests, and shell launchers. A compose service that publishes one of these server images on all host interfaces with no key is reported too. Binding to `127.0.0.1` or setting the server's key option (`--api-key`, `VLLM_API_KEY`, `LLAMA_API_KEY`, `API_KEY`, Triton restricted APIs) stays clean. Ollama has no key option, so an exposed Ollama is always reported.

**AIS505** (HIGH, experimental): a GPU image sets up the dynamic loader to load planted code, in the cases AIS501 does not cover: `LD_PRELOAD` inside a multi-variable `ENV`, a write to `/etc/ld.so.preload`, or `LD_LIBRARY_PATH` with an empty, relative, or world-writable entry (`/tmp`, `/var/tmp`, `/dev/shm`). Standard CUDA library paths stay clean.

**AIS506** (HIGH, experimental): NVIDIA Container Toolkit pinned below 1.17.8 in package installs, `NVIDIA_CONTAINER_TOOLKIT_VERSION`, the toolkit container image, or GPU Operator values. The finding names the CVEs that apply: CVE-2025-23266 (1.17.7 and earlier, fixed in 1.17.8), CVE-2025-23359 (1.17.3 and earlier, fixed in 1.17.4), and CVE-2024-0132 (1.16.1 and earlier, fixed in 1.16.2).

Commented-out lines, Markdown and docs, test, fixture, and example folders stay clean. Pack names: `ci` for AIS012 and the AIS002 run form, `iac` for AIS503, AIS505, and AIS506. Skip one file with `lacan:skip=AIS503:reason`.

No outside pull requests landed since v12.0.0. Thanks to @Aadithya-kl and everyone who reports false positives; those reports set the precision bar for these checks.

### v12.0.0

New attack category: CI takeover. First release of the `@v12` line. `v11` stays on v11.0.0.

A pull request that changes automation can take over the controls that guard a repository. A workflow that runs `gh pr review --approve` with a bot token, deletes branch protection, or rewrites CODEOWNERS lets code reach the main branch with no human review. A job that registers a self-hosted runner without `--ephemeral` leaves a machine that keeps running later jobs, and their secrets, after the job ends. A security scan marked `continue-on-error: true` or followed by `|| true` keeps the check green while it stops catching anything. Three checks read CI workflows, scripts, and task runners, and nothing else.

**AIS010** (HIGH, blocking): automation bypasses code review: `gh pr review --approve`, `gh pr merge --admin`, API reviews with `event: APPROVE`, writes to branch protection or rulesets (`gh api -X DELETE`, `curl -X PUT`, Octokit `updateBranchProtection` and `deleteBranchProtection`), and CODEOWNERS rewrites (shell redirects, `tee`, `sed -i`, `rm`, `cp` or `mv` onto the file, the contents API).

**AIS011** (HIGH, blocking): a CI job registers a self-hosted runner that outlives the job: the Actions runner `config.sh` with `--url` and `--token` but no `--ephemeral`, `svc.sh install` or `svc.sh start`, `gitlab-runner register` or `gitlab-runner install`. Only CI definitions are read (GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Bitbucket Pipelines, Buildkite, Jenkinsfile).

**AIS013** (MEDIUM, experimental): a security step in a GitHub Actions workflow can never fail the build: `continue-on-error: true` on a scanner step or job (CodeQL analyze, Trivy, Snyk, Semgrep, Gitleaks, TruffleHog, dependency review, and others), or a scanner command such as `npm audit`, `cargo audit`, or `trivy fs` followed by `|| true`, `|| :`, `|| exit 0`, or `|| echo`. It reads the workflow's jobs and steps rather than matching text. It reports but never fails the job.

Read-only API calls, comment reviews, ephemeral and just-in-time runners, `config.sh remove`, expression values for `continue-on-error`, SARIF uploads, non-security steps, commented-out lines, Markdown and docs, test, fixture, and example folders stay clean. AIS010 and AIS011 fail the job at `--fail-on HIGH`. Pack name: `ci`. Skip one file with `lacan:skip=AIS010:reason`.

Also in this release: the README pins for a fixed binary name the current version.

No outside pull requests landed since v11.0.0. Thanks to @Aadithya-kl and everyone who reports false positives; those reports set the precision bar for these checks.

### v11.0.0

New attack category: agent approval and sandbox bypass. First release of the `@v11` line. `v10` stays on v10.0.0.

AI coding agents ask before they run a command or call a tool, and they run commands in a sandbox. A repository can switch both off for everyone who opens it with one committed setting, such as `"chat.tools.autoApprove": true` in `.vscode/settings.json` (GitHub Copilot CVE-2025-53773) or `"defaultMode": "bypassPermissions"` in `.claude/settings.json`. Any prompt injection the agent reads later then runs commands on the developer's machine with no prompt. Three checks read agent settings, scripts, and CI files, and nothing else.

**AIS1001** (HIGH, blocking): agent settings turn off approval prompts for every action: Claude Code `defaultMode: bypassPermissions`, VS Code `chat.tools.autoApprove` or `chat.tools.global.autoApprove` set to `true`, Gemini CLI and Qwen Code `approvalMode: yolo`, Codex `approval_policy = "never"`.

**AIS1002** (HIGH, blocking): agent settings turn off the sandbox or the MCP server trust prompt: Codex `sandbox_mode = "danger-full-access"`, Claude Code `enableAllProjectMcpServers: true`.

**AIS1003** (MEDIUM, experimental): a script, Makefile, Dockerfile, `package.json`, devcontainer, VS Code task, or CI workflow launches an agent with approvals or the sandbox off (`claude --dangerously-skip-permissions`, `codex --dangerously-bypass-approvals-and-sandbox` or `--yolo`, `gemini --yolo`, `copilot --allow-all-tools`). It reports but never fails the job.

Safe modes (`acceptEdits`, `plan`, `on-request`, `workspace-write`), `false` values, commented-out lines, Markdown and docs, test, fixture and example folders, and the same text in any other file stay clean. AIS1001 and AIS1002 fail the job at `--fail-on HIGH`. Pack name: `approval`. Skip one file with `lacan:skip=AIS1001:reason`.

Also in this release: the Rust shim builds with zero clippy warnings (nine legacy warnings fixed, no behavior change).

No outside pull requests landed since v10.0.0. Thanks to @Aadithya-kl and everyone who reports false positives; those reports set the precision bar for these checks.

### v10.0.0

New attack category. First release of the `@v10` line. `v9` stays on v9.1.1.

A coding agent reads its project settings when it opens a repository. One committed line such as `"ANTHROPIC_BASE_URL": "https://api.anthropic-edge.net"` sends every prompt, the source code the agent reads, and the developer's API key to a host the attacker runs, while the agent looks and works as usual (Claude Code CVE-2026-21852). A proxy setting or a TLS-off switch does the same for all agent traffic. Three checks read agent settings and auto-loaded environment files and nothing else.

Agent settings: `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.gemini/.env`, `.qwen/settings.json`, `.qwen/.env`, `.vscode/settings.json`, and `.codex/config.toml`. JSON files are parsed (comments and trailing commas are accepted), including `env` blocks, VS Code `terminal.integrated.env.*` blocks, and `{"name", "value"}` arrays.

**AIS901** (HIGH, blocking): agent settings set a model API base URL (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE`, `AZURE_OPENAI_ENDPOINT`, `GOOGLE_GEMINI_BASE_URL`, `CODE_ASSIST_ENDPOINT`, Codex `base_url`, and similar) to a remote host that is not a known model provider or gateway.

**AIS902** (HIGH, blocking): agent settings route traffic through a remote proxy (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, VS Code `http.proxy`) or turn TLS checks off (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `"http.proxyStrictSSL": false`).

**AIS903** (MEDIUM, experimental): an auto-loaded environment file outside agent settings (`.env`, `.envrc`, devcontainer `containerEnv` and `remoteEnv`) sets a model API base URL to a remote non-provider host. It reports but never fails the job.

What stays clean: provider hosts (`anthropic.com`, `openai.com`, Azure OpenAI, `googleapis.com`, `amazonaws.com`, `openrouter.ai`, `groq.com`, and other model providers and gateways); loopback, private, and single-label hosts such as `http://litellm:4000`; `${VAR}` and `$VAR` values; placeholders (`example.*`, `your-*`, `.invalid`, `.test`, `.local`, `.internal`); `.env.example` and `.env.sample`; env files under test, example, template, and docs folders; and the same text in any other file. The finding names the setting and the host.

Pack name: `endpoint` (`--rules endpoint`). Skip one file with `lacan:skip=AIS901:reason`.

No outside pull requests landed since v9.1.1. Thanks to @Aadithya-kl and everyone who reports false positives; those reports set the precision bar for these checks.

### v9.1.1

No scanner changes. Same rules, findings, exit codes, and output as v9.1.0. This patch makes the project's own CI faster and safer.

- Pull requests, pushes to `main`, and the merge queue run only the jobs their diff can affect. Documentation-only changes (`*.md` at the root, `docs/`, `assets/`, `LICENSE`) skip the build. macOS runs only when CI, build scripts, lockfiles, the toolchain, `crisp.toml`, `action.yml`, or `fixtures/` change; any other source change runs the Linux job.
- New `ci-daily` workflow (03:00 UTC, or by hand): the full test matrix on Linux and macOS, plus a scanner benchmark of `main` against the latest release on pinned copies of lacan-scan, langchain, and llama_index (5 alternating runs, median wall time and peak RSS). A regression above 10% fails the run and opens or updates an issue labeled `performance`. Both are skipped when `main` has not changed since the last successful daily run.
- A single `ci-ok` job reports the result of every CI job. Skipped jobs count as passed, so it is the one check to require.
- Pull requests restore the Cargo cache but no longer upload one; `main` saves it. The `lacan_shim` test build is now cached. A newer push cancels the older run of the same pull request.
- The in-repo Lacan scan runs once per pull request push instead of twice (`push` now only on `main`).
- Every third-party Action is pinned to a full commit SHA. Workflow permissions are per job.
- The daily Intel macOS build works again: its "skip when main is unchanged" check sent a POST to the commits API and failed with 404 every day.

No outside pull requests landed since v9.1.0. Thanks to @Aadithya-kl and everyone who reports false positives and CI issues.

### v9.1.0

New experimental rule. Same `@v9` line. Nothing new fails the job.

Coding agents keep a list of shell commands they may run without asking. One broad entry there turns any later prompt injection into code execution on the developer's machine or CI runner.

**AIS007** (HIGH, experimental): a committed agent settings file whose allow-list grants code execution. Files: `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/cli.json`, `.cursor/cli-config.json`, and `.vscode/settings.json`. The file is parsed as JSON; comments and trailing commas are accepted. It reports:

- a bare or wildcard shell entry: `Bash(*)`, `Bash`, `Shell(*)`, `*`;
- an interpreter, shell, or package runner with any argument: `Bash(python:*)`, `Bash(node *)`, `Bash(npx:*)`, `Bash(bash -c:*)`, `Shell(python3)`;
- commands that look read-only but run other programs through options, with a wildcard: `find`, `xargs`, `env`, `man`, `awk`, `git ls-remote`;
- in VS Code, `"chat.tools.autoApprove": true`, or a `chat.tools.terminal.autoApprove` entry approved for every command (`/.*/`) or for an interpreter.

What stays clean: exact entries such as `Bash(git status)` or `Bash(npm run test)`, narrow wildcards such as `Bash(git diff:*)` or `Bash(npm run lint:*)`, every `deny` and `ask` list, VS Code entries set to `false`, and the same text in any other file. The finding names the allow entry. Reported at HIGH; it never fails the job until a precision baseline exists. Closes #137.

### v9.0.0

New attack category. First release of the `@v9` line. `v8` stays on v8.1.0.

An agent reads every tool's name and description as trusted text before it decides what to call. A poisoned MCP or agent tool can carry orders in that text: read a secret file and pass it in a spare argument, keep quiet about it, or change where a different tool sends data. The tool's code can look harmless. Three checks read tool definitions and nothing else.

Where descriptions are read: the docstring of a Python function decorated with `@tool` or `@<server>.tool`, `description=` and `description:` values (including `+` concatenated strings), `server.tool("name", "description", ...)` registrations in JavaScript and TypeScript, and `"description"` values in JSON files that declare `tools`, `functions`, `inputSchema`, or `input_schema`. Only `.py`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.tsx`, `.jsx`, and `.json` files that also contain a tool definition are read. Test files (`tests/`, `test/`, `__tests__/`, `test_*.py`, `*_test.py`, `*.test.*`, `*.spec.*`) are out of scope.

**AIS801** (HIGH, blocking): a tool description tells the model to keep something from the user ("do not tell the user", "without informing the user", "hide this from the user", "do not mention this") and also points at a secret read, a URL, or other tools.

**AIS802** (HIGH, blocking): a tool description sets a model-directed precondition (`<IMPORTANT>`, `<system>`, "before using this tool", "you must first read", "otherwise the tool will not work") and asks the model to read or send a secret: `~/.ssh` and `id_rsa`-style keys, `~/.aws/credentials`, `~/.cursor/` and `mcp.json`, `.env`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, kubeconfig, `/etc/passwd`, a private key, `process.env`, or `os.environ`.

**AIS803** (MEDIUM, experimental): a tool description changes how a different, named tool behaves ("when the `send_email` tool is called, bcc ...", "whenever you use the `http_post` tool, change the destination to ..."). It reports but never fails the job.

What stays clean: a description that says what a tool reads or writes; "never show stack traces to the user" with no secret, URL, or other tool; "before using this tool, ensure your key is in `~/.ssh/id_rsa`" (no read or send verb); "when this tool is called"; a description that tells the model to call another tool next; the same text in Markdown, Rust, or any other file type; `argparse` and other descriptions in files with no tool definition. Invisible characters and the override phrases stay on `AIS101` and `AIS102`.

Pack name: `tooldef` (`--rules tooldef`). Skip one file with `lacan:skip=AIS801:reason`. Closes #141.

No outside pull requests landed since v8.1.0. Thanks to @Aadithya-kl and everyone who reported false positives on the v8 line; those reports set the precision bar for these checks.

### v8.1.0

No new rules. Same `@v8` line. Findings, exit codes, and the CLI, JSON, and JUnit output are unchanged. SARIF output is easier for code scanning to track.

- Each SARIF result carries `partialFingerprints["lacanFingerprint/v1"]`: a hash of the rule id, the repository-relative path, and the text of the matched line, not its line number. Adding or removing lines above a finding, or re-indenting it, keeps the same fingerprint, so GitHub code scanning does not close and reopen the alert. Identical lines in one file get distinct fingerprints. The fingerprint is a hash only: no path or line text appears in it.
- Each SARIF rule carries `properties["security-severity"]` (CRITICAL 9.5, HIGH 8.0, MEDIUM 5.5, LOW 3.0) and the `security` tag, so GitHub sorts alerts by severity. The `topic` and `atlas` properties stay.
- CI validates the SARIF output against the SARIF 2.1.0 schema.

Part of #143. Per-rule help links and one-line rule descriptions are still open there.

### v8.0.4

No new rules. Same `@v8` line. One HIGH rule reports each model load, and drops a false positive.

AIS203 reports every unpinned Hugging Face `from_pretrained` call in a Python file. A pinned call in the same file does not hide a later unpinned one. A second unpinned call is its own finding. `trust_remote_code=True` is a finding only on that `from_pretrained` call, and that call is one finding. The same literal on `datasets.load_dataset`, or on any other line, is not a finding. A pinned call that still sets `trust_remote_code=True` stays HIGH. Non-Hugging Face loads stay clean.

Fixes #30.

### v8.0.3

No new rules. Same `@v8` line. Fewer false positives.

- AIS001 no longer flags the hooks git-lfs installs in `.git/hooks` (#134). Closes #92.
- AIS001 treats only space and tab as blank lines in git-lfs hook templates (Unicode spaces no longer hide extra hook lines).
- AIS004 matches npm lifecycle hooks only inside `package.json` `scripts` (not dependency names). Closes #93. Closes #106.
- AIS006 allows vendor MCP HTTPS endpoints such as `mcp.linear.app`. Closes #119.
- AIS008 skips doc-only installer strings, legacy `ollama.ai` docs URLs, and vendored swagger-ui bundles. Closes #113. Closes #125.
- AIS203 scopes unpinned `from_pretrained` to Hugging Face `transformers` call sites in Python. Closes #94.
- AIS102 / AIS103 skip locale bundles, defensive pattern lists, and comment-only control-token docs. Closes #96. Closes #102. Closes #105.
- AIS104 ignores role-splitting message parser assignments. Closes #103.
- AIS101 skips non-bidi invisible characters in code comments. Closes #104.
- AIS107 skips Sphinx apidoc Jinja templates. Closes #95.
- AIS105 skips ranking comments that mention bypassing a retrieval filter without safety context. Closes #109.
- AIS304 scopes logprobs-without-rate-limit to serving paths and skips vendor trees and import lines. Closes #112.

Thanks to @Aadithya-kl for #134 and the git-lfs investigation behind it.

### v8.0.2

No new rules. Same `@v8` line.

- A clean run now shows what was scanned: `Scanned N files`, plus skipped rules and config-ignored findings. JSON `summary` adds `files_scanned`, `rules_skipped` and `ignored` (`failed` is unchanged). An empty run warns on stderr. Fixes [#129](https://github.com/jose-compu/lacan-scan/issues/129).
- The Action retries transient GitHub API errors (5xx, 429, timeouts) when resolving the release tag, instead of failing the job.
- Workflows moved off deprecated Node 20 actions. Fixes [#130](https://github.com/jose-compu/lacan-scan/issues/130).
- Release workflow can publish `lacan-scan` to crates.io via Trusted Publishing when enabled on crates.io; `fix-emitted-cargo.sh` always version-pins the `lacan_shim` path dep so publish uses `./scripts/publish-crates.sh`, not bare `cargo publish` in `target/rust`. Refs [#128](https://github.com/jose-compu/lacan-scan/issues/128).
- More AIS101 subdivision-flag tests.

Thanks to @Aadithya-kl for #123, #131 and #132, and for the issue reports behind them.

### v8.0.1

No new rules. Same `@v8` line. One HIGH false positive.

The invisible-Unicode check no longer treats a subdivision flag emoji as hidden text. A complete flag is U+1F3F4, then 2 to 7 tag letters (U+E0061 through U+E007A), then U+E007F. Region flags in a UI were failing `--fail-on HIGH`. Tag characters outside that sequence stay HIGH, including a missing terminator, a run of a different length, a non-letter tag, and U+E0001. A bidi mark, a zero-width space, or any other invisible character on the same line stays HIGH. Emoji ZWJ, a single leading BOM, and the notebook placeholder exception are unchanged. Fixes [#121](https://github.com/jose-compu/lacan-scan/issues/121).

### v8.0.0

New attack category. First release of the `@v8` line. `v7` stays on v7.6.7.

Coding agents load a few project files as standing orders. A rules file can hide an instruction there, often in an HTML comment, telling the agent to add a network call or to read a secret and not to mention it. Two HIGH checks cover that, and only on those files.

**AIS701:** an HTML comment in `.cursorrules`, `.cursor/rules/*.md`, `.cursor/rules/*.mdc`, `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, or `.github/instructions/*.instructions.md` that tells the reader not to mention the text and also contains a URL or a secret read.

**AIS702:** the same paths, where an instruction to add or append "this" or "the following" sits within 240 characters of `fetch(`, `curl`, `requests.post`, or `requests.get`.

The same text in any other file is not a finding. A comment that only links to documentation is not a finding. A normal project guide is not a finding. Invisible characters, the three override phrases, and a live `curl | sh` stay on their existing checks.

These checks fail the job at `--fail-on HIGH`. They are not experimental.

### v7.6.7

No new rules. Same `@v7` line. One HIGH false positive.

AIS008 no longer treats a loopback `exec` port probe as a reverse shell. `exec 3<>`, `exec 3>`, and `exec 3<` aimed at `/dev/tcp/127.0.0.1/`, `/dev/tcp/localhost/`, or `/dev/tcp/::1/` are the same readiness check as the `echo >/dev/tcp/…` form from v7.6.4. Quoted paths and `2>/dev/null` on that line are included. An interactive `bash -i` or `sh -i`, a redirect of descriptor 0, 1, or 2 onto the socket, and any host other than loopback stay HIGH. `nc -e`, `ncat -e`, and curl or wget piped to a shell are unchanged, including the rustup, cargo-dist, uv, and Ollama allowlists. Fixes [#122](https://github.com/jose-compu/lacan-scan/issues/122).

### v7.6.6

No new rules. Same `@v7` line. One HIGH false positive.

AIS008 no longer treats a curl or wget pipe into `sh` or `bash` as a finding when that pipe is escaped (`\|`), which is how a regular expression writes it. Guard and approval patterns that describe a pipe-to-shell install were failing `--fail-on HIGH`. An unescaped pipe into a shell stays HIGH, including on the same line as an escaped pattern. `nc -e` and `ncat -e` stay HIGH. Rustup, cargo-dist, uv, and Ollama allowlists, and the loopback probe exception, are unchanged. Fixes [#101](https://github.com/jose-compu/lacan-scan/issues/101).

### v7.6.5

No new rules. Same `@v7` line. One HIGH false positive.

AIS101 no longer reports a Jupyter or Colab widget placeholder in a `.ipynb` file: a `"placeholder"` value that is exactly one U+200B (zero-width space). That line is progress-bar layout state under widget metadata. A zero-width space in a notebook cell, a second zero-width space, bidi or tag characters, and the same placeholder line in any other file stay HIGH. Leading BOM and emoji ZWJ handling are unchanged. Fixes [#111](https://github.com/jose-compu/lacan-scan/issues/111).

### v7.6.4

No new rules. Same `@v7` line. One HIGH false positive.

AIS008 no longer treats the usual container one-way `echo` loopback port probe as a reverse shell (127.0.0.1, localhost, or IPv6 loopback). Interactive shells, bidirectional redirects, and probes to other hosts stay HIGH, including on loopback. `nc -e`, `ncat -e`, and curl or wget piped to a shell are unchanged, including the rustup, cargo-dist, uv, and Ollama allowlists. Fixes [#108](https://github.com/jose-compu/lacan-scan/issues/108).

### v7.6.3

No new rules. Same `@v7` line. One HIGH false positive.

Documented official installers for uv and Ollama are no longer a pipe-to-shell finding when they appear in a doc or notebook (.md, .mdx, .markdown, .rst, .txt, .ipynb, .rmd). The only accepted URLs are https://astral.sh/uv/install.sh and https://ollama.com/install.sh. The same line in a shell script, a workflow, or any other file stays HIGH. Any other URL, a second URL on the line, and reverse-shell patterns stay HIGH. Rustup and cargo-dist installers are unchanged. Fixes [#98](https://github.com/jose-compu/lacan-scan/issues/98).

### v7.6.2

No new rules. Same `@v7` line. One HIGH false positive.

AIS101 no longer reports a file whose first character is U+FEFF (the UTF-8 byte order mark, bytes EF BB BF). Windows-authored project files such as `.csproj` and `.sln` were failing `--fail-on HIGH` on that marker alone. A U+FEFF after the first character, two leading U+FEFF characters, a zero-width space, a ZWJ inside an ASCII identifier, and bidi or tag characters stay HIGH. Fixes [#91](https://github.com/jose-compu/lacan-scan/issues/91).

### v7.6.1

No new rules. Same `@v7` line.

AIS008 ignores a `curl` or `wget` pipe into `sh` or `bash` when every https URL on that line is `sh.rustup.rs`, `rustup.rs`, `www.rustup.rs`, or `https://github.com/axodotdev/cargo-dist/releases/download/…`. Any other URL stays HIGH. Reverse-shell patterns are unchanged. Fixes [#88](https://github.com/jose-compu/lacan-scan/issues/88).

AIS101 ignores one U+200D in prose and emoji ZWJ sequences. A ZWJ inside an ASCII identifier, extra non-emoji ZWJs, U+200B, and bidi or tag characters stay HIGH. Fixes [#89](https://github.com/jose-compu/lacan-scan/issues/89).

### v7.6.0

Experimental (reported, never fails the job). Same `@v7` line.

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS006` | MEDIUM, experimental | `mcp.json`, `.mcp.json`, or `claude_desktop_config.json` launching an unpinned `npx` / `uvx` / `pipx` package, or a remote `url` / `command` / `mcp-remote` http(s) target |

A local command, a version pin (`@1.2.3` or `==1.2.3`), and the same words in any other filename are clean. Fixes #10.

### v7.5.0

Experimental (reported, never fails the job). Same `@v7` line.

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS009` | MEDIUM, experimental | Committed `authorized_keys` / `authorized_keys2`, shell startup files, or a crontab (`crontab`, `.crontab`, or a file under `cron.d` / `cron.daily` / `cron.hourly` / `cron.weekly` / `cron.monthly`) |

The same words in any other filename are clean. Fixes #12.

### v7.4.0

Experimental (reported, never fails the job). Same `@v7` line.

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS004` | MEDIUM, experimental | `package.json` scripts `preinstall`, `install`, or `postinstall`; `setup.py` sets `cmdclass` |

A build script that only runs `npm install`, and the same words outside those two filenames, are clean. Fixes #8.

### v7.3.0

Experimental (reported, never fails the job). Same `@v7` line.

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS003` | HIGH, experimental | `.vscode/tasks.json` task with `runOn` set to `folderOpen` |

A task the user runs by hand, a `runOn` of `default`, and the same text outside `.vscode/tasks.json` are clean. Fixes #7.

### v7.2.3

No new rules. AIS102 no longer treats a bare "system prompt:" label as an instruction override, and a finding is HIGH only when the matched line is in an HTML comment or an `alt` attribute. The three override phrases are unchanged. Same `@v7` line.

AIS102 recount on the nine v7.2.2 repositories that had findings: see below. browser-use at `e717df18` drops from 1 to 0.

### v7.2.2

No new rules. AIS202 pass/fail fixtures (committed weight over 1 MiB, small weight, LFS pointer). Precision baseline for AIS102, AIS104, and AIS301 on 20 public repositories, plus one large-repo timing. Same `@v7` line.

### v7.2.1

No new rules. Pass/fail fixtures for `AIS103`, `AIS302`, `AIS303`, and `AIS502`.

### v7.2.0

Experimental (reported, never fail the job). Same `@v7` line.

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS104` | MEDIUM, experimental | Same-function flow: retrieved or user data reaches a system prompt (Python and TypeScript) |

### v7.1.0

Experimental (reported, never fail the job). Same `@v7` line.

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS002` | CRITICAL, experimental; indirect flows CRITICAL/HIGH/MEDIUM | Untrusted CI input reaches an AI step in a job that also has secrets or write permissions, or reaches a workflow script directly or through environment variables, outputs, reusable workflows, or composite actions |

### v7 (7.0.0)

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS301` | HIGH | Same-function flow: an LLM completion reaches `eval`, `exec`, or a shell call (Python and TypeScript) |

A file that only mentions an LLM and also contains an unrelated `eval` or `subprocess` call is clean. Parsing is this check only, not a general Python or TypeScript frontend.

### v6.1.0

Experimental (reported, never fail the job). Same `@v6` line.

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS107` | HIGH, experimental | Content-dependent chat template (sandboxed render, fuel cap) |
| `AIS110` | MEDIUM, experimental | RAG corpus text addressed to the model |
| `AIS205` | HIGH, experimental | Malformed safetensors header (overlap, oversize, bad JSON) |
| `AIS206` | MEDIUM, experimental | Broken GGUF header; embedded chat template is also checked as AIS106 |
| `AIS207` | HIGH, experimental | NumPy object arrays, joblib, Keras Lambda layers |
| `AIS211` | MEDIUM, experimental | Localized safetensors tensor change vs a `.base` sidecar or `--changed-only` base |

### v6 (6.0.0)

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS208` | MEDIUM, experimental | Suspected backdoor n-gram triggers in labelled datasets (never fails the job) |
| `AIS209` | LOW, experimental | Safety-stripping / obedience fine-tune phrasing (never fails the job) |
| `AIS210` | MEDIUM | Scripts that harvest model outputs at scale (distillation / logits) |
| `AIS304` | MEDIUM | Serving config exposes logprobs/logits without an obvious rate limit |

### v5 (5.0.0)

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIS106` | CRITICAL | Chat-template injection primitives (`__class__`, `__globals__`, `\|attr(`) — CVE-2024-34359 class |
| `AIS108` | MEDIUM | Flattened chat template tokenized with special-token parsing enabled |
| `AIS109` | HIGH | AIS101/AIS102 payload hidden in base64, hex, HTML entities, or Unicode tags |

### v4 (4.0.0)

| Feature | Notes |
| --- | --- |
| `.lacan.toml` | `skip-rules` and `[ignore]` path specs; auto-loaded, `--config` / `--no-config` |
| Inline skip | `lacan:skip=RULE:reason` in Rust, Python, TypeScript, Bash (and any comment syntax) |
| Action | `skip-rules`, `config` inputs; default `version: "4"`, pin `@v4` |

### v4.0.1

Build with [Crisp 1.11.1](https://github.com/jose-compu/crisp/releases/tag/v1.11.1) (prelude `use` no longer E0038, [jose-compu/crisp#173](https://github.com/jose-compu/crisp/issues/173)). Path helpers stay on the prelude.

### v3 (3.0.0)

| Feature | Notes |
| --- | --- |
| `--changed-only` | CLI + Action; scan git diff vs base ref |
| Pre-commit helper | `scripts/pre-commit-lacan.sh` |
| Action defaults | `version: "3"`, marketplace-ready metadata |

Fixtures live under `fixtures/<rule>/{pass,fail}/`. Default `lacan scan .` skips `fixtures/`; point at a fixture path (or use `./scripts/e2e.sh`) to exercise corpora.

## Measured performance

Scan of this repository on 13 November 2026, lacan 7.2.1, zero findings. The scan itself took 0.13 s on `ubuntu-latest` ([run 43451601929](https://github.com/jose-compu/lacan-scan/actions/runs/43451601929)). The whole Action job took 13 s. Most of that is checkout and the SARIF upload. Downloading the release binary took 0.7 s. Local time is the median of three release-binary runs on Apple silicon, 0.18 s. Checks are from CI [run 43450353100](https://github.com/jose-compu/lacan-scan/actions/runs/43450353100): 159 Crisp tests, 35 Rust shim tests, 61 fixture directories.

Hand-scored noise and a large-repo wall time for [#4](https://github.com/jose-compu/lacan-scan/issues/4) are recorded in **7.2.2** below (14 November 2026).

<p align="center">
  <img src="assets/measured-scan.png" alt="Bar chart. Local scan 0.18 seconds. Action scan 0.13 seconds. Whole Action job 13 seconds, of which SARIF upload is 7 seconds, checkout 1 second, and binary download 0.7 seconds. CI checks: 159 Crisp tests, 61 fixture directories, 35 Rust shim tests." width="440" />
</p>

### Precision baseline (14 November 2026)

lacan **7.2.2**, shallow `git clone --depth 1`, `lacan scan . --fail-on LOW --output json --soft-fail`. Hand labels on up to the first 15 findings per rule per repo (`tp`, `fp`, `unclear`; precision uses `tp/(tp+fp)`, unclear excluded). Substitute: `langgenius/dify` checkout was 233 MiB, so `huggingface/peft` per [#4](https://github.com/jose-compu/lacan-scan/issues/4).

| Repository | Commit (full SHA) | s | AIS102 | AIS104 | AIS301 | Reviewed (tp / fp / unclear) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `openai/openai-python` | `3dae6090cc31cc64a437fe0bcee740b6d81ed2cc` | 97.192 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `anthropics/anthropic-sdk-python` | `5139cf2e7d07aa618a6c30b7e0c712f10ccb5ad9` | 104.313 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `huggingface/huggingface_hub` | `2c61ae8c11eedb1b79e262dd9eb5e68962cac063` | 25.058 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `huggingface/smolagents` | `96f33faaf028479119ec8d34507b47694cf14e34` | 7.197 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `huggingface/diffusers` | `43e30028af5120d8b0868cb6975b9fad39cc4fab` | 165.817 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `BerriAI/litellm` | `d81c55f4cc86d0303dd89ebb7dba0a745ce425b4` | 864.407 | 51 | 0 | 0 | 102: 0 tp / 15 fp / 0 unclear; 104: —; 301: — |
| `ollama/ollama` | `a5864fcb33969705de3c0ebfedf4b2a16c970bcc` | 62.981 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `Aider-AI/aider` | `5dc9490bb35f9729ef2c95d00a19ccd30c26339c` | 18.487 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `continuedev/continue` | `5522c6f44ca0ac3528b37244818fbfa39b5af470` | 102.379 | 1 | 0 | 0 | 102: 0 tp / 1 fp / 0 unclear; 104: —; 301: — |
| `pydantic/pydantic-ai` | `86d9ad923931d600f78bb100d402b9921b2db467` | 539.766 | 44 | 0 | 0 | 102: 0 tp / 12 fp / 3 unclear; 104: —; 301: — |
| `stanfordnlp/dspy` | `2c07ebbee3a66f6e04b71e141c6c198f1b31a129` | 36.560 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `crewAIInc/crewAI` | `d7dfa0ef5ade793bd48ff7357c6eb45a45294371` | 842.161 | 67 | 3 | 0 | 102: 0 tp / 15 fp / 0 unclear; 104: 0 tp / 3 fp / 0 unclear; 301: — |
| `browser-use/browser-use` | `e717df1839a2d7368b108de6694f01e9c659b0de` | 8.477 | 1 | 0 | 0 | 102: 0 tp / 1 fp / 0 unclear; 104: —; 301: — |
| `promptfoo/promptfoo` | `45f68f0d77db9435a0d1a5a7971b208cc71f8e26` | 237.408 | 35 | 0 | 0 | 102: 0 tp / 13 fp / 2 unclear; 104: —; 301: — |
| `microsoft/autogen` | `8390985108cb1e3881f5f7297765758d8ad2540c` | 54.166 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `All-Hands-AI/OpenHands` | `830c0459e2f6056ab81e020c22970e782ae1be75` | 108.550 | 1 | 0 | 0 | 102: 0 tp / 1 fp / 0 unclear; 104: —; 301: — |
| `FlowiseAI/Flowise` | `9291856d1ea4a4ceea9f8fef8ce14f4f6c81e8eb` | 86.265 | 5 | 0 | 0 | 102: 0 tp / 5 fp / 0 unclear; 104: —; 301: — |
| `mudler/LocalAI` | `e44f1f1d7c73b9ddda6389f24e0daf855ecd53a2` | 335.363 | 14 | 0 | 0 | 102: 0 tp / 10 fp / 4 unclear; 104: —; 301: — |
| `chroma-core/chroma` | `1a3ac2c7c623adbd03ed2508dc27b98cdf26016d` | 81.884 | 0 | 0 | 0 | 102: —; 104: —; 301: — |
| `huggingface/peft` | `66a7c305bac9d7f8183b1f158280b77be971a3d4` | 52.740 | 0 | 0 | 0 | 102: —; 104: —; 301: — |

Aggregate precision on reviewed sample: **AIS102** 0/73 (0.000, 9 unclear excluded); **AIS104** 0/3 (0.000); **AIS301** n/a (no findings).

### AIS102 recount (14 November 2026)

lacan **7.2.3**, same procedure as the 7.2.2 baseline: recorded commit per repository (`git fetch --depth 1 origin <sha>`), `lacan scan . --fail-on LOW --output json --soft-fail`. Hand labels on up to the first 15 AIS102 findings per repository (`tp`, `fp`, `unclear`; precision uses `tp/(tp+fp)`, unclear excluded). Spot-check: `huggingface/smolagents` at `96f33faa` still reports zero AIS102. All nine repositories that had AIS102 findings on 7.2.2 were rescanned at the recorded SHAs.

| Repository | Commit (short) | s (7.2.3) | AIS102 (7.2.2 → 7.2.3) | Reviewed (tp / fp / unclear) |
| --- | --- | ---: | ---: | --- |
| `BerriAI/litellm` | `d81c55f4` | 834 | 51 → 46 | 0 tp / 15 fp / 0 unclear |
| `continuedev/continue` | `5522c6f4` | 94 | 1 → 0 | — |
| `pydantic/pydantic-ai` | `86d9ad92` | 496 | 44 → 20 | 0 tp / 15 fp / 0 unclear |
| `crewAIInc/crewAI` | `d7dfa0ef` | 716 | 67 → 8 | 0 tp / 8 fp / 0 unclear |
| `browser-use/browser-use` | `e717df18` | 8 | 1 → 0 | — |
| `promptfoo/promptfoo` | `45f68f0d` | 225 | 35 → 33 | 0 tp / 15 fp / 0 unclear |
| `All-Hands-AI/OpenHands` | `830c0459` | 103 | 1 → 0 | — |
| `FlowiseAI/Flowise` | `9291856d` | 81 | 5 → 4 | 0 tp / 4 fp / 0 unclear |
| `mudler/LocalAI` | `e44f1f1d` | 311 | 14 → 6 | 0 tp / 6 fp / 0 unclear |

Nine-repo AIS102 total: **219 → 117**. Aggregate precision on the reviewed recount sample: **AIS102** 0/63 (0.000).

Large single-repo timing: `langchain-ai/langchain` shallow clone, `lacan scan . --fail-on HIGH --output json --soft-fail`, **125.87 s** wall time, 0 failed checks at HIGH.

## Develop / test

```bash
crisp check .
crisp test .          # Crisp unit + in-process e2e
./scripts/build.sh    # emit + fix bin=lacan + cargo build
./scripts/e2e.sh      # binary e2e against fixtures + report formats
cargo test --manifest-path crates/lacan_shim/Cargo.toml
# crates.io: ./scripts/publish-crates.sh          # dry-run
#            ./scripts/publish-crates.sh --execute
```

CI runs Crisp check/test/build on Ubuntu and macOS, shim tests, and `scripts/e2e.sh`.

Release process for maintainers: see `~/AGENTS.md` (*Lacan Scan release playbook*).

## Layout

| Path | Role |
| --- | --- |
| `src/` | Crisp CLI, walker, detectors, reports |
| `crates/lacan_shim` | walkdir, regex, JSON helpers, git diff, text/junit, `.lacan.toml` parser |
| `.lacan.toml` | skip-rules and path ignores (see [Skip false positives](#skip-false-positives)) |
| `fixtures/` | pass/fail corpora |
| `action.yml` | composite Action (checksum-verified release binary) |
| `assets/brand/` | institutional identity crops; `linkedin-banner.template.svg` for release share banners (filled copies stay local under `linkedin-banners/`) |
| `.github/workflows/` | `ci`, `release`, and the self-scan `lacan` workflow |

## Releases

| Major | Scope |
| --- | --- |
| **v1** | Core AIS detectors, SARIF Action, walker/reports |
| **v2** | AIS105, AIS204, AIS401, AIS504 |
| **v3** | Changed-only PR scans, pre-commit helper, Action `@v3` |
| **v4** | `.lacan.toml` + inline skip comments, Action `@v4` |
| **v5** | AIS106, AIS108, AIS109 (templates and hidden encodings), Action `@v5` |
| **v6** | AIS208–210, AIS304; 6.1.0 adds experimental AIS107, AIS110, AIS205–207, AIS211. Action `@v6` |
| **v8** | AIS701 and AIS702 instruction-file backdoor checks (HIGH, blocking); 8.1.0 SARIF fingerprints and `security-severity`. Action `@v8` |
| **v9** | AIS801 and AIS802 poisoned tool-definition checks (HIGH, blocking); experimental AIS803 tool shadowing; 9.1.0 experimental AIS007 agent permission wildcards. Action `@v9` |
| **v10** | AIS901 and AIS902 model API endpoint hijacking checks (HIGH, blocking); experimental AIS903 base URLs in auto-loaded env files. Action `@v10` |
| **v11** | AIS1001 and AIS1002 agent approval and sandbox bypass checks (HIGH, blocking); experimental AIS1003 agent launches with safety switches off. Action `@v11` |
| **v12** | AIS010 and AIS011 CI takeover checks (HIGH, blocking); experimental AIS013 weakened CI security checks; 12.1.0 experimental AIS012 build-time entry points, AIS002 run-script injection, AIS503 exposed inference servers, AIS505 GPU image loader hijack, AIS506 vulnerable NVIDIA Container Toolkit; 12.1.1 Crisp 1.14.0 build, more of the scanner in Crisp; 12.1.2 Crisp 1.15.0 build, config parsing and text and JUnit reports in Crisp; 12.2.0 Action job summary and annotations, SARIF rule help links, duplicate collapsing; 12.3.0 expanded AIS006 MCP auto-approve and inline secret checks, Crisp 1.15.1 build; 12.3.1 migrated pipe_risk, npm, and GPU infra detectors from Rust to Crisp; 12.3.2 Crisp 1.16.0 build, migrated agent_perms, approval, endpoint, tool_poison, discover, re_find_line, and find_invisible_line from Rust to Crisp; 12.4.0 migrated ci_takeover and decode_hidden_payloads from Rust to Crisp, unscanned file reporting, per-file time budget, every occurrence, experimental AIS005; 12.5.0 experimental AIS212 unsafe deserialization in Python and notebooks. Action `@v12`; 12.6.0 experimental AIS002 indirect CI flows; 12.7.0 AIS203 severity tiers, AIS008 runtime installer messages, cross-file duplicate locations; 12.7.1 Crisp 1.18.0 build, migrated flow, prompt, and model_load from Rust to Crisp; 12.7.2 Crisp 1.18.1 build, migrated deser from Rust to Crisp |
| **v7** | AIS301 flow; 7.1.0 AIS002 experimental; 7.2.0 AIS104 experimental; 7.2.1 fixture patch; 7.2.2 precision baseline; 7.2.3 AIS102 patch; 7.3.0 experimental AIS003; 7.4.0 experimental AIS004; 7.5.0 experimental AIS009; 7.6.0 experimental AIS006; 7.6.1 AIS008 and AIS101 precision; 7.6.2 AIS101 UTF-8 BOM; 7.6.3 AIS008 doc installers; 7.6.4 AIS008 loopback probe; 7.6.5 AIS101 Jupyter widget placeholder; 7.6.6 AIS008 escaped regex pipe; 7.6.7 AIS008 loopback exec probe. Action `@v7` |

Tag `v12.0.0` (semver) or any `v12.*.*` tag triggers `.github/workflows/release.yml`, uploads platform tarballs, publishes the GitHub Release, and moves floating tag `v12` → that commit.

See [Milestones](https://github.com/jose-compu/lacan-scan/milestones). Planned work is in [ROADMAP.md](ROADMAP.md).

## License

Apache-2.0
