# Lacan Scan roadmap

Last updated 14 December 2026, after v12.0.0. This page lists what ships today and what is planned. The issue tracker is the source of truth for scope: every planned item links its issue, and an item with no issue is not planned. Open work is at [open issues](https://github.com/jose-compu/lacan-scan/issues?q=is%3Aissue+is%3Aopen).

## Versioning rule

| Bump | Meaning | Example |
| --- | --- | --- |
| **MAJOR** | A new attack type or category | v12.0.0 added CI takeover checks (`AIS010`, `AIS011`, experimental `AIS013`); v11.0.0 added agent approval and sandbox bypass checks (`AIS1001`, `AIS1002`, experimental `AIS1003`) |
| **MINOR** | New cases for an existing attack type, or new output and Action features | v9.1.0 added experimental `AIS007`; v8.1.0 added SARIF fingerprints and `security-severity` |
| **PATCH** | A false-positive or bug fix. False-positive fixes are bundled into one patch | v8.0.3 closed 15 false-positive reports; v8.0.4 made `AIS203` judge each model load on its own |

New blocking rules arrive only in a major version, so `@v12` never starts failing a mainline after a minor or patch update. Experimental rules report findings but never fail the job. Each issue below names its expected bump.

## Where we are: v12.0.0

50 rule ids ship. 31 are blocking at `--fail-on HIGH` or lower; 19 are experimental. Implementation is Crisp plus a Rust shim (regex, tree-sitter for Python and TypeScript, a sandboxed template renderer, binary readers for model files).

| Area | Rules | Notes |
| --- | --- | --- |
| Agent and repository execution | `AIS001` git hooks and `core.hooksPath`; `AIS008` reverse-shell and pipe-to-shell primitives; experimental `AIS002` untrusted CI input into an AI step with secrets or write access, `AIS003` VS Code tasks that run on folder open, `AIS004` install-time scripts, `AIS006` unpinned or remote MCP servers, `AIS007` agent permission allow-lists that grant code execution, `AIS009` committed `authorized_keys`, shell startup files, crontabs | `AIS002` and `AIS006` are shipped in a narrow form; the wider cases are in [#6](https://github.com/jose-compu/lacan-scan/issues/6) and [#140](https://github.com/jose-compu/lacan-scan/issues/140) |
| Prompt and instruction injection | `AIS101` invisible and bidirectional Unicode; `AIS102` override phrases; `AIS103` chat control tokens; `AIS105` text aimed at safety reviewers; `AIS106` chat-template injection primitives; `AIS108` special-token tokenization; `AIS109` payloads hidden in encodings; experimental `AIS104` data reaching a system prompt, `AIS107` content-dependent chat templates, `AIS110` RAG text addressed to the model | `AIS104` is same-function only |
| Instruction-file backdoors (v8) | `AIS701` concealed comment in an agent rules file; `AIS702` instruction to add a network call | Blocking; only on agent instruction files |
| Poisoned tool definitions (v9) | `AIS801` tool description hides an action from the user; `AIS802` tool description makes the model read a secret file or the environment; experimental `AIS803` tool description changes how another tool sends data | Only on tool definitions in Python, JavaScript, TypeScript and JSON; test files are out of scope |
| Model API endpoint hijacking (v10) | `AIS901` agent settings send model API traffic to a non-provider host; `AIS902` agent settings route traffic through a remote proxy or turn TLS checks off; experimental `AIS903` auto-loaded env files set a non-provider model API base URL | Only on agent settings files (`.claude/`, `.gemini/`, `.qwen/`, `.vscode/settings.json`, `.codex/config.toml`) and `.env`, `.envrc`, devcontainer files |
| Agent approval and sandbox bypass (v11) | `AIS1001` agent settings turn off approval prompts for every action; `AIS1002` agent settings turn off the sandbox or the MCP server trust prompt; experimental `AIS1003` scripts and CI launch an agent with approvals or the sandbox off | Only on agent settings files (`.claude/`, `.gemini/`, `.qwen/`, `.vscode/settings.json`, `.codex/config.toml`) and on scripts, task runners, containers and CI workflows |
| CI takeover (v12) | `AIS010` workflows and scripts approve pull requests, edit branch protection or rulesets, or rewrite CODEOWNERS; `AIS011` CI jobs register a self-hosted runner that outlives the job; experimental `AIS013` security steps marked `continue-on-error` or followed by `\|\| true` | `AIS010` reads CI workflows, scripts and task runners; `AIS011` reads CI definitions only; `AIS013` reads the jobs and steps of GitHub Actions workflows |
| Model and data supply chain | `AIS202` committed weight files; `AIS203` Hugging Face loads that are unpinned or run remote code; `AIS204` backdoor markers in fine-tune data; `AIS210` output harvesting; experimental `AIS205` malformed safetensors, `AIS206` GGUF anomalies, `AIS207` code-carrying model formats, `AIS208` suspected dataset triggers, `AIS209` safety-stripping data, `AIS211` localized weight changes | `AIS201` (pickle opcode walk) is not implemented: [#14](https://github.com/jose-compu/lacan-scan/issues/14) |
| LLM input and output | `AIS301` model output reaching `eval` or a shell; `AIS302` keyword-only guardrails; `AIS303` and `AIS304` exposed logprobs | `AIS301` is same-function only |
| Transcripts and infrastructure | `AIS401` secrets in agent transcripts; `AIS501`, `AIS502` preload variables in container and GPU workloads; `AIS504` public model storage buckets | |

Delivery: the GitHub Action (`@v12`, Linux and macOS) and the CLI, with `.lacan.toml` and inline `lacan:skip` suppressions, `--changed-only` for pull requests, JSON, SARIF and JUnit output, and a scan summary on every run (since 8.0.2). SARIF results carry a stable fingerprint that survives code moving, and rules carry a `security-severity` score (since 8.1.0). The README has a precision baseline for `AIS102`, `AIS104`, and `AIS301` on 20 public repositories (7.2.2, 7.2.3).

Known gaps: no job summary or annotations in the Action, no Windows support, no baseline file, only the first match per pattern is reported, and oversized files and LFS pointers are skipped silently. All are planned below.

## What counts as shipped

A feature is shipped only when it meets all of these:

- **Reachable from the Action:** on by default or available as an input. CLI-only does not count.
- **Visible without extra setup:** findings appear in the job output, because code scanning on private repositories needs GitHub Advanced Security ([#142](https://github.com/jose-compu/lacan-scan/issues/142)).
- **Safe on a hostile PR:** files in a PR are attacker-controlled. The scan step holds no token and uses no network, and a malformed file is reported rather than crashing or hanging the job ([#144](https://github.com/jose-compu/lacan-scan/issues/144)).
- **Within the runner budget:** scan time and memory do not regress by more than 10% against the previous release on large public repositories.
- **Predictable as a gate:** see the versioning rule.

## Now: scan quality and output (next minor)

These make existing findings easier to trust and act on. None adds a blocking rule.

| Item | Issue | Bump |
| --- | --- | --- |
| Report every occurrence of a pattern, not only the first | [#28](https://github.com/jose-compu/lacan-scan/issues/28) | MINOR |
| Report files that were not scanned (oversized, LFS pointers) | [#29](https://github.com/jose-compu/lacan-scan/issues/29) | MINOR |
| Collapse duplicate findings, such as versioned docs copies, and name the matched text | [#114](https://github.com/jose-compu/lacan-scan/issues/114) | MINOR |
| `AIS203` severity tiers: remote code without a pinned revision above plain unpinned loads. One finding per call shipped in 8.0.4 | [#115](https://github.com/jose-compu/lacan-scan/issues/115) | MINOR |
| `AIS008` context-specific message for installers in library code | [#117](https://github.com/jose-compu/lacan-scan/issues/117) | MINOR |
| Action job summary and inline annotations | [#142](https://github.com/jose-compu/lacan-scan/issues/142) | MINOR |
| SARIF per-rule help links and one-line rule descriptions. Fingerprints and `security-severity` shipped in 8.1.0 | [#143](https://github.com/jose-compu/lacan-scan/issues/143) | MINOR |
| Per-file time budget and reporting for malformed files | [#144](https://github.com/jose-compu/lacan-scan/issues/144) | MINOR |

**Patches** are cut from false-positive reports as they arrive. There are no open false-positive issues today. Publishing 8.x to crates.io is a maintainer task, not a code change: [#128](https://github.com/jose-compu/lacan-scan/issues/128).

## Next: new cases, one experimental rule per minor

Each rule ships experimental first, with pass and fail fixtures and a precision check, and one rule per minor so a regression is easy to find.

| Item | Issue | Bump |
| --- | --- | --- |
| `AIS503` inference server exposed without an API key (replaces #15, closed before a rule shipped) | [#138](https://github.com/jose-compu/lacan-scan/issues/138) | MINOR |
| Unsafe deserialization calls in source code (replaces #116, closed before a rule shipped) | [#139](https://github.com/jose-compu/lacan-scan/issues/139) | MINOR |
| `AIS006`: MCP auto-approved tools and inline secrets | [#140](https://github.com/jose-compu/lacan-scan/issues/140) | MINOR |
| `AIS005`: skills and agent hooks that run commands when loaded, including dynamic context injection in skill files | [#9](https://github.com/jose-compu/lacan-scan/issues/9) | MINOR |
| `AIS002`: untrusted CI input reaching any `run:` step, not only an AI step | [#6](https://github.com/jose-compu/lacan-scan/issues/6) | MINOR |
| `AIS104`: other prompt concatenation beyond same-function flow | [#13](https://github.com/jose-compu/lacan-scan/issues/13) | MINOR |
| Windows runner support for the Action and release binaries | [#145](https://github.com/jose-compu/lacan-scan/issues/145) | MINOR |

## Later

| Item | Issue | Notes |
| --- | --- | --- |
| Binary-safe read API in the shim | [#26](https://github.com/jose-compu/lacan-scan/issues/26) | Prerequisite for `AIS201`. Model-file rules already read bytes in their own code; `read_text` still returns an empty string for non-UTF-8 files |
| `AIS201`: walk pickle opcodes against an import allowlist, never unpickling | [#14](https://github.com/jose-compu/lacan-scan/issues/14) | Needs a real corpus of benign checkpoints before it can gate; see research notes |
| Parse JSON/JSONC, YAML, and TOML in the shim | [#27](https://github.com/jose-compu/lacan-scan/issues/27) | Today config rules use regex and plain JSON |
| `--baseline` file | [#61](https://github.com/jose-compu/lacan-scan/issues/61) | The gate before any experimental rule becomes blocking in a major |
| `AIS012` build-time execution entry points | [#33](https://github.com/jose-compu/lacan-scan/issues/33) | |
| `AIS505` preload variables in GPU images | [#35](https://github.com/jose-compu/lacan-scan/issues/35) | `AIS501` and `AIS502` already cover most of this; confirm what is left before scheduling |
| `AIS506` NVIDIA Container Toolkit at a vulnerable version | [#36](https://github.com/jose-compu/lacan-scan/issues/36) | |
| `AIS402` credential read to network use in a transcript | [#51](https://github.com/jose-compu/lacan-scan/issues/51) | Deterministic only |
| `AIS403` agent edits its own hooks, settings, or monitor prompts | [#52](https://github.com/jose-compu/lacan-scan/issues/52) | |
| `AIS601` effective agent authority report | [#59](https://github.com/jose-compu/lacan-scan/issues/59) | Needs `AIS005`, `AIS007`, and `AIS006` first |
| `AIS602` attack-chain findings | [#60](https://github.com/jose-compu/lacan-scan/issues/60) | Needs cross-file data flow |
| GitHub Marketplace listing polish | [#22](https://github.com/jose-compu/lacan-scan/issues/22) | The Action is listed; this tracks what remains |

**Next major.** A major needs a new attack type, or the promotion of experimental rules to blocking with a recorded precision baseline. No major is scheduled. Candidates come from #61 plus a measured baseline for the experimental rules, and from new categories reported in the tracker.

**Live probing** ([#62](https://github.com/jose-compu/lacan-scan/issues/62), undecided). An optional `lacan probe --target URL` could test what files cannot show, such as whether an endpoint returns logprobs. It would call a live system, which breaks the file-trace promise, so it needs a decision first. If it goes ahead it should be opt-in, limited to a target the user is authorized to test, capped by a request budget, unavailable in the default Action, and possibly a separate binary.

## Tracker housekeeping

- The epics [#25](https://github.com/jose-compu/lacan-scan/issues/25), [#37](https://github.com/jose-compu/lacan-scan/issues/37), [#46](https://github.com/jose-compu/lacan-scan/issues/46), [#54](https://github.com/jose-compu/lacan-scan/issues/54), and [#62](https://github.com/jose-compu/lacan-scan/issues/62) carry old release names (v4 to v8). They group backlog items; they are not release commitments, and this page replaces their schedule.
- [#3](https://github.com/jose-compu/lacan-scan/issues/3) is the original v1 checklist. Most of its rules have shipped or are tracked above.
- Several issues still read "Implement Crisp detector" with no examples. Before scheduling one, rewrite it with what to flag, what stays clean, and acceptance criteria, as the new issues do.

## Research notes

Short results from throwaway prototypes that shaped the plan. They are not performance claims.

- **Pickle walking works.** A symbolic opcode walk that never unpickles, checked against an import allowlist, caught payloads that a byte regex missed: a runtime-computed module name, a payload inside a deflated torch zip, and a second pickle after the first stop opcode. Three real small checkpoints used only five distinct globals, and one was missing from the first allowlist, so the allowlist needs a real corpus before it can gate.
- **Template rendering works, with limits.** A sandboxed render caught a backdoored chat template that branched on a message string, with no false positives on 8 real templates. Probes alone missed a rare trigger; replaying literals taken from the template's own conditions caught it. A fuel cap limits template execution.
- **Dataset poison detection is advisory.** The n-gram method found rare triggers on opposite-label rows, but missed clean-label poison and common phrases, and it produced natural-sentiment false positives on large sets. That is why `AIS208` is experimental and should stay so.
- **Control tokens are not a useful per-template signal.** The risk depends on how the serving code tokenizes, which is why `AIS108` inspects code.

## Not planned

These leave no reliable file trace or need model execution:

- AI-control protocols
- Jailbreak effectiveness
- Adversarial optimization and watermarking (checking prompts for gibberish suffixes is possible but likely noisy, so it stays a candidate only)
- Hardware side channels
- GPU RowHammer

## Open decisions

1. Should experimental rules move to blocking in the next major, and what precision bar do they need? This needs #61 and a baseline refresh first.
2. Live probing stays unscheduled ([#62](https://github.com/jose-compu/lacan-scan/issues/62)).
3. Should the deferred transcript rules (`AIS402`, `AIS403`) stay deterministic when scheduled, or may they use model assistance? They stay parked either way.
