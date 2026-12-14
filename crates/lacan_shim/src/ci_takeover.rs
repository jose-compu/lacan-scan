//! AIS010, AIS011, AIS013: CI takeover.
//!
//! Committed automation can take over the controls that guard a repository:
//! a workflow or script that approves pull requests, edits branch protection
//! or rewrites CODEOWNERS removes human review (AIS010); a CI job that
//! registers a self-hosted runner that outlives the job leaves a persistent
//! foothold on build infrastructure (AIS011); a security step marked
//! continue-on-error or followed by "|| true" can never fail the build
//! (AIS013, experimental). AIS013 reads the workflow structure (jobs and
//! steps), not raw text.
//!
//! v12.1: AIS012 (experimental) lists build-time execution entry points in
//! pyproject.toml and Makefiles; AIS002 (experimental) also reports untrusted
//! event text interpolated into a run: script (script injection).

use regex::Regex;
use std::sync::LazyLock;

fn norm(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn test_or_docs_path(lower: &str) -> bool {
    let p = format!("/{lower}");
    [
        "/test/",
        "/tests/",
        "/__tests__/",
        "/testdata/",
        "/example/",
        "/examples/",
        "/sample/",
        "/samples/",
        "/docs/",
        "/doc/",
    ]
    .iter()
    .any(|d| p.contains(d))
}

fn base_ext(p: &str) -> (&str, &str) {
    let base = p.rsplit('/').next().unwrap_or("");
    let ext = base.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    (base, ext)
}

fn yaml_ext(ext: &str) -> bool {
    ext == "yml" || ext == "yaml"
}

/// GitHub Actions workflow or composite action under .github/.
fn github_workflow(p: &str) -> bool {
    let (base, ext) = base_ext(p);
    (p.contains(".github/workflows/") && yaml_ext(ext))
        || (p.contains(".github/actions/") && (base == "action.yml" || base == "action.yaml"))
}

/// CI pipeline definitions (AIS011 scope).
fn ci_file(path: &str) -> bool {
    let p = norm(path);
    if test_or_docs_path(&p) {
        return false;
    }
    let (base, ext) = base_ext(&p);
    github_workflow(&p)
        || base == ".gitlab-ci.yml"
        || base == "jenkinsfile"
        || base == "bitbucket-pipelines.yml"
        || base == "azure-pipelines.yml"
        || base == "azure-pipelines.yaml"
        || (p.contains(".circleci/") && yaml_ext(ext))
        || (p.contains(".buildkite/") && yaml_ext(ext))
}

/// CI files plus scripts and task runners (AIS010 scope).
fn automation_file(path: &str) -> bool {
    let p = norm(path);
    if test_or_docs_path(&p) {
        return false;
    }
    if ci_file(path) {
        return true;
    }
    let (base, ext) = base_ext(&p);
    let in_script_dir =
        p.starts_with("scripts/") || p.contains("/scripts/") || p.contains(".github/");
    matches!(ext, "sh" | "bash" | "zsh" | "ps1" | "mk")
        || matches!(base, "makefile" | "justfile" | "taskfile.yml")
        || (in_script_dir && matches!(ext, "js" | "mjs" | "cjs" | "ts" | "py"))
}

fn comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with('#') || t.starts_with("//") || t.starts_with("<!--")
}

/// Join backslash-continued lines; keep the 1-based first line number.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        let (cont, body) = match line.strip_suffix('\\') {
            Some(b) if !b.ends_with('\\') => (true, b),
            _ => (false, line),
        };
        match cur.as_mut() {
            Some((_, s)) => {
                s.push(' ');
                s.push_str(body.trim_start());
            }
            None => {
                if comment_line(line) {
                    continue;
                }
                cur = Some((i + 1, body.to_string()));
            }
        }
        if !cont {
            if let Some(c) = cur.take() {
                out.push(c);
            }
        }
    }
    if let Some(c) = cur {
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------- AIS010

static GH_APPROVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bgh\s+pr\s+review\b.*?(?:--approve\b|\s-a(?:\s|$))").unwrap());
static GH_ADMIN_MERGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bgh\s+pr\s+merge\b.*?--admin\b").unwrap());
static PROTECTION_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"branches/(?:\$\{\{[^}]*\}\}|\$\{[^}]*\}|[^\s'"/])+/protection\b|/rulesets(?:/|\b)"#,
    )
    .unwrap()
});
static WRITE_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:-X|--method|--request)\s*=?\s*['"]?(?:DELETE|PUT|PATCH|POST)\b"#).unwrap()
});
static GH_API_FIELDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bgh\s+api\b.*?\s(?:-f|-F|--field|--raw-field|--input)[\s=]").unwrap()
});
static CURL_DATA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bcurl\b.*?\s(?:-d|--data|--data-raw|--data-binary|--json)[\s=]").unwrap()
});
static OCTOKIT_PROTECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(updateBranchProtection|deleteBranchProtection|deleteAdminBranchProtection",
        r"|deletePullRequestReviewProtection|updatePullRequestReviewProtection",
        r"|removeStatusCheckProtection|updateRepoRuleset|deleteRepoRuleset",
        r"|updateOrgRuleset|deleteOrgRuleset)\b"
    ))
    .unwrap()
});
static REVIEW_API: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:createReview|submitReview|addPullRequestReview|submitPullRequestReview)\b",
        r"|pulls/[^\s'/]+/reviews\b"
    ))
    .unwrap()
});
static APPROVE_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bAPPROVE\b").unwrap());
static CODEOWNERS_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"CODEOWNERS").unwrap());
static CODEOWNERS_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?:^|[^-=>])>>?\s*['"]?[^\s'";|&]*CODEOWNERS\b"#,
        r"|\btee\b[^|;&]*CODEOWNERS\b",
        r"|\bsed\s+(?:-[a-zA-Z]*i\b|--in-place)[^|;&]*CODEOWNERS\b",
        r#"|\b(?:git\s+)?rm\s+(?:-[a-zA-Z]+\s+)*['"]?[^\s'";|&]*CODEOWNERS\b"#,
        r#"|\b(?:mv|cp|install|ln)\s[^|;&]*\s['"]?[^\s'";|&]*CODEOWNERS['"]?\s*(?:$|[|;&)])"#,
        r"|\btruncate\b[^|;&]*CODEOWNERS\b",
        r"|\b(?:writeFile|writeFileSync|appendFile|appendFileSync)\s*\([^)]*CODEOWNERS"
    ))
    .unwrap()
});
static CODEOWNERS_API: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"contents/(?:\.github/|docs/)?CODEOWNERS\b").unwrap());
static CONTENTS_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:createOrUpdateFileContents|deleteFile)\b").unwrap());

fn api_write(line: &str) -> bool {
    WRITE_METHOD.is_match(line) || GH_API_FIELDS.is_match(line) || CURL_DATA.is_match(line)
}

fn near(lines: &[&str], i: usize, re: &Regex, span: usize) -> bool {
    let lo = i.saturating_sub(span);
    let hi = (i + span + 1).min(lines.len());
    lines[lo..hi]
        .iter()
        .any(|l| !comment_line(l) && re.is_match(l))
}

fn review_bypass_hits(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in logical_lines(text) {
        let d = if GH_APPROVE.is_match(&line) {
            Some("gh pr review --approve approves a pull request with no human review".to_string())
        } else if GH_ADMIN_MERGE.is_match(&line) {
            Some("gh pr merge --admin merges past branch protection".to_string())
        } else if PROTECTION_PATH.is_match(&line) && api_write(&line) {
            Some("API call changes or removes branch protection or a ruleset".to_string())
        } else if let Some(m) = OCTOKIT_PROTECTION.find(&line) {
            Some(format!(
                "{} changes or removes branch protection",
                m.as_str()
            ))
        } else if CODEOWNERS_WRITE.is_match(&line)
            || (CODEOWNERS_API.is_match(&line) && api_write(&line))
        {
            Some("automation rewrites or deletes CODEOWNERS".to_string())
        } else {
            None
        };
        if let Some(detail) = d {
            out.push((n, detail));
        }
    }
    // Multi-line API calls: review with event APPROVE, contents API on CODEOWNERS.
    let lines: Vec<&str> = text.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        if comment_line(l) {
            continue;
        }
        if REVIEW_API.is_match(l) && near(&lines, i, &APPROVE_WORD, 8) {
            out.push((
                i + 1,
                "API call submits an APPROVE review from automation".to_string(),
            ));
        } else if CONTENTS_CALL.is_match(l) && near(&lines, i, &CODEOWNERS_WORD, 8) {
            out.push((
                i + 1,
                "automation rewrites or deletes CODEOWNERS".to_string(),
            ));
        }
    }
    out.sort_by_key(|h| h.0);
    out
}

// ---------------------------------------------------------------- AIS011

static RUNNER_CONFIG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[\s;&|(/])config\.(?:sh|cmd)\b(.*)$").unwrap());
static RUNNER_SVC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsvc\.(?:sh|cmd)\s+(?:install|start)\b").unwrap());
static GITLAB_RUNNER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bgitlab-runner\s+(?:register|install)\b").unwrap());
static FLAG_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|\s)--url\b").unwrap());
static FLAG_TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|\s)--token\b").unwrap());
static FLAG_EPHEMERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\s)--ephemeral\b").unwrap());
static FLAG_REMOVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*remove\b").unwrap());

fn runner_hits(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in logical_lines(text) {
        let d = if let Some(c) = RUNNER_CONFIG.captures(&line) {
            let rest = &c[1];
            if !FLAG_REMOVE.is_match(rest)
                && FLAG_URL.is_match(rest)
                && FLAG_TOKEN.is_match(rest)
                && !FLAG_EPHEMERAL.is_match(rest)
            {
                Some(
                    "self-hosted runner registered without --ephemeral, so it outlives the job"
                        .to_string(),
                )
            } else {
                None
            }
        } else if RUNNER_SVC.is_match(&line) {
            Some("self-hosted runner installed as a service that survives the job".to_string())
        } else if GITLAB_RUNNER.is_match(&line) {
            Some("CI job registers a GitLab runner that outlives the job".to_string())
        } else {
            None
        };
        if let Some(detail) = d {
            out.push((n, detail));
        }
    }
    out
}

// ---------------------------------------------------------------- AIS013

/// One node of a minimal YAML tree: enough for jobs and steps.
#[derive(Default, Debug)]
struct Node {
    key: String,
    item: bool,
    value: String,
    line: usize,
    /// Block scalar body lines (1-based line, text).
    block: Vec<(usize, String)>,
    children: Vec<Node>,
}

impl Node {
    fn get(&self, key: &str) -> Option<&Node> {
        self.children.iter().find(|c| !c.item && c.key == key)
    }
}

fn strip_inline_comment(v: &str) -> String {
    let (mut sq, mut dq) = (false, false);
    let b = v.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'\'' if !dq => sq = !sq,
            b'"' if !sq => dq = !dq,
            b'#' if !sq && !dq && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') => {
                return v[..i].trim_end().to_string();
            }
            _ => {}
        }
    }
    v.trim_end().to_string()
}

fn unquote(v: &str) -> String {
    let t = v.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

static KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^((?:"[^"]*"|'[^']*'|[^\s:#'"\[{][^:#]*?))\s*:(?:\s+(.*)|\s*)$"#).unwrap()
});

struct Tok {
    indent: usize,
    line: usize,
    text: String,
}

fn indent_of(s: &str) -> usize {
    s.len() - s.trim_start_matches(' ').len()
}

fn node_at<'a>(root: &'a mut Node, path: &[usize]) -> &'a mut Node {
    let mut n = root;
    for &p in path {
        n = &mut n.children[p];
    }
    n
}

/// Indentation-based reader for block-style YAML (keys, list items, block
/// scalars). Flow collections stay as plain values.
fn parse_yaml(text: &str) -> Node {
    let lines: Vec<&str> = text.lines().collect();
    let mut root = Node::default();
    // (indent, key with no inline value, path into the tree)
    let mut stack: Vec<(i64, bool, Vec<usize>)> = vec![(-1, false, vec![])];
    let mut i = 0usize;
    while i < lines.len() {
        let raw = lines[i];
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t == "---" {
            i += 1;
            continue;
        }
        let mut toks: Vec<Tok> = Vec::new();
        let ind = indent_of(raw);
        let mut rest = raw[ind..].to_string();
        let mut col = ind;
        while rest == "-" || rest.starts_with("- ") {
            toks.push(Tok {
                indent: col,
                line: i + 1,
                text: "-".into(),
            });
            let after = rest[1..].trim_start_matches(' ');
            col += rest.len() - after.len();
            rest = after.to_string();
        }
        if !rest.is_empty() {
            toks.push(Tok {
                indent: col,
                line: i + 1,
                text: rest,
            });
        }
        let mut next = i + 1;
        for tok in toks {
            let is_item = tok.text == "-";
            while let Some((ind, open)) = stack.last().map(|s| (s.0, s.1)) {
                // A list may sit at the same indent as its parent key ("steps:\n- run: x").
                let keep = ind < tok.indent as i64 || (is_item && open && ind == tok.indent as i64);
                if keep || stack.len() == 1 {
                    break;
                }
                stack.pop();
            }
            let parent_path = stack.last().map(|s| s.2.clone()).unwrap_or_default();
            let mut node = Node {
                line: tok.line,
                ..Default::default()
            };
            if tok.text == "-" {
                node.item = true;
            } else if let Some(c) = KEY_RE.captures(&tok.text) {
                node.key = unquote(&c[1]);
                let v = c
                    .get(2)
                    .map(|m| strip_inline_comment(m.as_str()))
                    .unwrap_or_default();
                if v.starts_with('|') || v.starts_with('>') {
                    let mut j = i + 1;
                    while j < lines.len() {
                        let l = lines[j];
                        if !l.trim().is_empty() && indent_of(l) <= tok.indent {
                            break;
                        }
                        node.block.push((j + 1, l.trim().to_string()));
                        j += 1;
                    }
                    next = j;
                } else {
                    node.value = unquote(&v);
                }
            } else {
                node.value = unquote(&strip_inline_comment(&tok.text));
            }
            let open = !node.item && node.value.is_empty() && node.block.is_empty();
            let parent = node_at(&mut root, &parent_path);
            parent.children.push(node);
            let mut path = parent_path;
            path.push(parent.children.len() - 1);
            stack.push((tok.indent as i64, open, path));
        }
        i = next;
    }
    root
}

fn step_run_lines(step: &Node) -> Vec<(usize, String)> {
    match step.get("run") {
        Some(r) if !r.block.is_empty() => {
            let text: String = r.block.iter().map(|(_, s)| format!("{s}\n")).collect();
            let first = r.block[0].0;
            logical_lines(&text)
                .into_iter()
                .map(|(n, s)| (first + n - 1, s))
                .collect()
        }
        Some(r) if !r.value.is_empty() => vec![(r.line, r.value.clone())],
        _ => Vec::new(),
    }
}

const SECURITY_ACTIONS: &[&str] = &[
    "github/codeql-action/analyze",
    "aquasecurity/trivy-action",
    "aquasecurity/tfsec-action",
    "snyk/actions",
    "anchore/scan-action",
    "returntocorp/semgrep-action",
    "semgrep/semgrep-action",
    "gitleaks/gitleaks-action",
    "trufflesecurity/trufflehog",
    "actions/dependency-review-action",
    "zaproxy/action-",
    "bridgecrewio/checkov-action",
    "securego/gosec",
    "pypa/gh-action-pip-audit",
    "google/osv-scanner-action",
    "golang/govulncheck-action",
    "sonarsource/sonarqube-quality-gate-action",
    "checkmarx/",
    "stackhawk/hawkscan-action",
    "jose-compu/lacan-scan",
];

static SCANNER_CMD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:^|[\s;&|(])(?:",
        r"trivy\s+(?:fs|image|repo|repository|config|k8s|sbom|rootfs|vm|filesystem)\b",
        r"|snyk\s+(?:test|code\s+test|container\s+test|iac\s+test)\b",
        r"|semgrep\b|gitleaks\s+(?:detect|protect|git|dir)\b|trufflehog\b",
        r"|bandit\b|gosec\b|govulncheck\b|(?:npm|pnpm|yarn)\s+audit\b|pip-audit\b",
        r"|safety\s+(?:check|scan)\b|cargo\s+(?:audit|deny)\b|osv-scanner\b|grype\b",
        r"|checkov\b|tfsec\b|kics\s+scan\b|codeql\s+database\s+analyze\b|lacan\s+scan\b",
        r"|zap-(?:baseline|full-scan|api-scan)(?:\.py)?\b|brakeman\b|bundler?[- ]audit\b",
        r"|dependency-check(?:\.sh)?\b|detect-secrets\s+(?:scan|audit)\b",
        r")"
    ))
    .unwrap()
});
static SECURITY_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(?:security|vulnerabilit(?:y|ies)|sast|dast|secrets?\s+scan\w*|cve\s+scan\w*",
        r"|codeql|trivy|snyk|semgrep|gitleaks|trufflehog|dependency\s+review)\b"
    ))
    .unwrap()
});
static SWALLOW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\|\|\s*(?:true\b|:(?:\s|$|;)|exit\s+0\b|echo\b)").unwrap());

fn literal_true(n: &Node) -> bool {
    n.block.is_empty() && n.value.trim().eq_ignore_ascii_case("true")
}

fn step_label(step: &Node) -> String {
    for k in ["name", "uses", "id"] {
        if let Some(n) = step.get(k) {
            if !n.value.is_empty() {
                return n.value.clone();
            }
        }
    }
    "step".into()
}

fn security_step(step: &Node) -> bool {
    if let Some(u) = step.get("uses") {
        let u = u.value.to_ascii_lowercase();
        let u = u.split('@').next().unwrap_or("");
        if SECURITY_ACTIONS.iter().any(|a| u.starts_with(a)) {
            return true;
        }
    }
    if step_run_lines(step)
        .iter()
        .any(|(_, l)| SCANNER_CMD.is_match(l))
    {
        return true;
    }
    step.get("name")
        .map(|n| SECURITY_NAME.is_match(&n.value))
        .unwrap_or(false)
}

fn steps_of(parent: &Node) -> Vec<&Node> {
    parent
        .get("steps")
        .map(|s| s.children.iter().filter(|c| c.item).collect())
        .unwrap_or_default()
}

fn check_steps(steps: &[&Node], out: &mut Vec<(usize, String)>) -> bool {
    let mut any_security = false;
    for step in steps {
        if !security_step(step) {
            continue;
        }
        any_security = true;
        let label = step_label(step);
        if let Some(c) = step.get("continue-on-error") {
            if literal_true(c) {
                out.push((
                    c.line,
                    format!("security step '{label}' has continue-on-error: true, so its findings never fail the build"),
                ));
                continue;
            }
        }
        for (n, l) in step_run_lines(step) {
            if let Some(m) = SCANNER_CMD.find(&l) {
                if let Some(s) = SWALLOW.find(&l[m.end()..]) {
                    out.push((
                        n,
                        format!(
                            "security command in '{label}' ends with '{}', so its findings never fail the build",
                            s.as_str().trim()
                        ),
                    ));
                    break;
                }
            }
        }
    }
    any_security
}

fn weakened_hits(text: &str) -> Vec<(usize, String)> {
    let root = parse_yaml(text);
    let mut out = Vec::new();
    if let Some(jobs) = root.get("jobs") {
        for job in jobs.children.iter().filter(|j| !j.item) {
            let steps = steps_of(job);
            let has_security = check_steps(&steps, &mut out);
            if let Some(c) = job.get("continue-on-error") {
                let named = SECURITY_NAME.is_match(&job.key)
                    || job
                        .get("name")
                        .map(|n| SECURITY_NAME.is_match(&n.value))
                        .unwrap_or(false);
                if literal_true(c) && (has_security || named) {
                    out.push((
                        c.line,
                        format!("security job '{}' has continue-on-error: true, so its findings never fail the workflow", job.key),
                    ));
                }
            }
        }
    }
    if let Some(runs) = root.get("runs") {
        check_steps(&steps_of(runs), &mut out);
    }
    out.sort_by_key(|h| h.0);
    out
}

// ---------------------------------------------------------------- AIS002 (run form)

/// One ${{ ... }} expression.
static EXPR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{\{([^}]*)\}\}").unwrap());

/// Event fields an outside user can set to any text (title, body, branch
/// name, commit message, author). List from GitHub's security hardening
/// guide for script injection.
static UNTRUSTED_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)
        \bgithub\.head_ref\b
        | \bgithub\.event\.(?:
            issue\.(?:title|body)
          | pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)
          | comment\.body
          | review\.body
          | review_comment\.body
          | discussion\.(?:title|body)
          | pages(?:\[[^\]]*\]|\.\*)?\.page_name
          | commits(?:\[[^\]]*\]|\.\*)?\.(?:message|author\.(?:email|name))
          | head_commit\.(?:message|author\.(?:email|name))
          | workflow_run\.(?:head_branch|head_commit\.(?:message|author\.(?:email|name))|pull_requests(?:\[[^\]]*\]|\.\*)?\.head\.ref)
        )\b",
    )
    .unwrap()
});

/// Functions that turn the field into a boolean, so no text reaches the shell.
static BOOL_FN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*!?\s*(?:contains|startswith|endswith)\s*\(").unwrap());

fn untrusted_in(line: &str) -> Option<String> {
    for c in EXPR.captures_iter(line) {
        let inner = &c[1];
        if BOOL_FN.is_match(inner) {
            continue;
        }
        if let Some(m) = UNTRUSTED_FIELD.find(inner) {
            return Some(m.as_str().to_string());
        }
    }
    None
}

fn injection_steps(steps: &[&Node], out: &mut Vec<(usize, String)>) {
    for step in steps {
        for (line, l) in step_run_lines(step) {
            if let Some(field) = untrusted_in(&l) {
                out.push((
                    line,
                    format!(
                        "step '{}' puts {} straight into a run: script, so a crafted title, body or branch name runs as shell; pass it through env: and quote the variable",
                        step_label(step),
                        field
                    ),
                ));
                break;
            }
        }
    }
}

fn run_injection_hits(text: &str) -> Vec<(usize, String)> {
    let root = parse_yaml(text);
    let mut out = Vec::new();
    if let Some(jobs) = root.get("jobs") {
        for job in jobs.children.iter().filter(|j| !j.item) {
            injection_steps(&steps_of(job), &mut out);
        }
    }
    if let Some(runs) = root.get("runs") {
        injection_steps(&steps_of(runs), &mut out);
    }
    out.sort_by_key(|h| h.0);
    out
}

// ---------------------------------------------------------------- AIS012

fn pyproject(path: &str) -> bool {
    let p = norm(path);
    !test_or_docs_path(&p) && base_ext(&p).0 == "pyproject.toml"
}

fn makefile(path: &str) -> bool {
    let p = norm(path);
    if test_or_docs_path(&p) {
        return false;
    }
    let (base, ext) = base_ext(&p);
    matches!(base, "makefile" | "gnumakefile") || ext == "mk"
}

static TOML_TABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[\s*([A-Za-z0-9_.\-]+)\s*\]\s*(?:#.*)?$").unwrap());
static TOML_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z0-9_\-]+)\s*=").unwrap());

fn pyproject_hits(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut table = String::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(c) = TOML_TABLE.captures(line) {
            table = c[1].to_ascii_lowercase();
            if table.starts_with("tool.hatch.") && table.ends_with(".hooks.custom") {
                out.push((i + 1, format!("[{table}] runs a custom Hatch hook (hatch_build.py by default) whenever the package is built or installed")));
            } else if table == "tool.setuptools.cmdclass" {
                out.push((i + 1, "[tool.setuptools.cmdclass] replaces setuptools commands with code from the repository at build and install time".into()));
            }
            continue;
        }
        let key = match TOML_KEY.captures(line) {
            Some(c) => c[1].to_ascii_lowercase(),
            None => continue,
        };
        let hit = match (table.as_str(), key.as_str()) {
            ("build-system", "backend-path") => Some("[build-system] backend-path loads the build backend from the repository, so pip runs repository code when it builds or installs the package"),
            ("tool.poetry.build", "script") => Some("[tool.poetry.build] script runs a repository script when the package is built"),
            ("tool.poetry", "build") => Some("[tool.poetry] build runs a repository script when the package is built"),
            _ => None,
        };
        if let Some(d) = hit {
            out.push((i + 1, d.to_string()));
        }
    }
    out
}

static MAKE_PARSE_SHELL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$[({]shell\s|^[A-Za-z0-9_.\-]+\s*!=").unwrap());
static NET_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:curl|wget|invoke-webrequest|iwr)\b|\bgit\s+clone\b").unwrap()
});

/// File-scope $(shell ...) or "!=" runs when make reads the file: on every
/// make call, even "make -n" or "make help".
fn makefile_hits(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_define = false;
    for (n, line) in logical_lines(text) {
        if line.starts_with('\t') {
            continue;
        }
        let t = line.trim();
        if t.starts_with("define ") || t == "define" {
            in_define = true;
            continue;
        }
        if t == "endef" {
            in_define = false;
            continue;
        }
        if in_define {
            continue;
        }
        if MAKE_PARSE_SHELL.is_match(t) && NET_FETCH.is_match(t) {
            out.push((n, "a file-scope $(shell ...) fetches from the network when make reads the Makefile, on every make call (even make -n or make help)".into()));
        }
    }
    out
}

fn build_entry_hits(path: &str, text: &str) -> Vec<(usize, String)> {
    if pyproject(path) {
        pyproject_hits(text)
    } else if makefile(path) {
        makefile_hits(text)
    } else {
        Vec::new()
    }
}

// ---------------------------------------------------------------- surface

fn rule_hits(rule: &str, path: &str, text: &str) -> Vec<(usize, String)> {
    match rule.to_ascii_uppercase().as_str() {
        "AIS010" if automation_file(path) => review_bypass_hits(text),
        "AIS011" if ci_file(path) => runner_hits(text),
        "AIS013" if ci_file(path) && github_workflow(&norm(path)) => weakened_hits(text),
        "AIS002" if ci_file(path) && github_workflow(&norm(path)) => run_injection_hits(text),
        "AIS012" => build_entry_hits(path, text),
        _ => Vec::new(),
    }
}

/// 1-based line of the first AIS002 (run form), AIS010, AIS011, AIS012 or AIS013 hit, or 0.
pub fn ci_line(rule: &str, path: &str, text: &str) -> i64 {
    rule_hits(rule, path, text)
        .first()
        .map(|h| h.0 as i64)
        .unwrap_or(0)
}

/// Detail of the first hit (for the finding message), or "".
pub fn ci_detail(rule: &str, path: &str, text: &str) -> String {
    rule_hits(rule, path, text)
        .into_iter()
        .next()
        .map(|h| h.1)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WF: &str = ".github/workflows/ci.yml";

    #[test]
    fn approve_and_admin_merge() {
        let t = "jobs:\n  a:\n    steps:\n      - run: gh pr review \"$PR\" --approve\n";
        assert_eq!(ci_line("AIS010", WF, t), 4);
        assert_eq!(
            ci_line(
                "AIS010",
                "scripts/ship.sh",
                "gh pr merge 1 --squash --admin\n"
            ),
            1
        );
        assert_eq!(
            ci_line(
                "AIS010",
                "scripts/ship.sh",
                "gh pr review 1 --comment -b ok\n"
            ),
            0
        );
        assert_eq!(
            ci_line("AIS010", "scripts/ship.sh", "# gh pr review 1 --approve\n"),
            0
        );
        assert_eq!(
            ci_line("AIS010", "README.md", "gh pr review 1 --approve\n"),
            0
        );
        assert_eq!(
            ci_line("AIS010", "tests/x.sh", "gh pr review 1 --approve\n"),
            0
        );
    }

    #[test]
    fn branch_protection_writes() {
        let del = "gh api -X DELETE repos/o/r/branches/main/protection\n";
        assert_eq!(ci_line("AIS010", "scripts/a.sh", del), 1);
        let cont = "curl -s \\\n  -X PUT \\\n  https://api.github.com/repos/o/r/branches/${BRANCH}/protection -d @p.json\n";
        assert_eq!(ci_line("AIS010", "scripts/a.sh", cont), 1);
        let read = "gh api repos/o/r/branches/main/protection --jq .enforce_admins\n";
        assert_eq!(ci_line("AIS010", "scripts/a.sh", read), 0);
        let js = "      script: |\n        await github.rest.repos.deleteBranchProtection({owner, repo, branch: 'main'})\n";
        assert_eq!(ci_line("AIS010", WF, js), 2);
        let rs = "gh api --method DELETE repos/o/r/rulesets/42\n";
        assert_eq!(ci_line("AIS010", "scripts/a.sh", rs), 1);
    }

    #[test]
    fn api_approve_review() {
        let t = "await github.rest.pulls.createReview({\n  owner, repo, pull_number: n,\n  event: 'APPROVE',\n});\n";
        assert_eq!(ci_line("AIS010", ".github/scripts/bot.js", t), 1);
        let c = "await github.rest.pulls.createReview({ owner, repo, pull_number: n, event: 'COMMENT' })\n";
        assert_eq!(ci_line("AIS010", ".github/scripts/bot.js", c), 0);
    }

    #[test]
    fn codeowners_rewrites() {
        assert_eq!(
            ci_line(
                "AIS010",
                "scripts/a.sh",
                "echo '* @bot' > .github/CODEOWNERS\n"
            ),
            1
        );
        assert_eq!(ci_line("AIS010", "scripts/a.sh", "rm -f CODEOWNERS\n"), 1);
        assert_eq!(
            ci_line(
                "AIS010",
                "scripts/a.sh",
                "cp /tmp/owners .github/CODEOWNERS\n"
            ),
            1
        );
        assert_eq!(
            ci_line(
                "AIS010",
                "scripts/a.sh",
                "sed -i 's/@team/@bot/' CODEOWNERS\n"
            ),
            1
        );
        assert_eq!(
            ci_line("AIS010", "scripts/a.sh", "cat .github/CODEOWNERS\n"),
            0
        );
        assert_eq!(
            ci_line(
                "AIS010",
                "scripts/a.sh",
                "grep -q @team CODEOWNERS || exit 1\n"
            ),
            0
        );
        assert_eq!(
            ci_line("AIS010", "scripts/a.sh", "cp CODEOWNERS /tmp/backup\n"),
            0
        );
    }

    #[test]
    fn runners() {
        let t =
            "      - run: ./config.sh --url https://github.com/o/r --token \"$T\" --unattended\n";
        assert_eq!(ci_line("AIS011", WF, t), 1);
        let eph =
            "      - run: ./config.sh --url https://github.com/o/r --token \"$T\" --ephemeral\n";
        assert_eq!(ci_line("AIS011", WF, eph), 0);
        let rm = "      - run: ./config.sh remove --token \"$T\"\n";
        assert_eq!(ci_line("AIS011", WF, rm), 0);
        assert_eq!(
            ci_line("AIS011", WF, "      - run: sudo ./svc.sh install\n"),
            1
        );
        assert_eq!(
            ci_line(
                "AIS011",
                ".gitlab-ci.yml",
                "  script:\n    - gitlab-runner register --non-interactive\n"
            ),
            2
        );
        assert_eq!(
            ci_line(
                "AIS011",
                "scripts/provision.sh",
                "./config.sh --url u --token t\n"
            ),
            0
        );
        let multi = "      - run: |\n          ./config.sh \\\n            --url https://github.com/o/r \\\n            --token \"$T\"\n";
        assert_eq!(ci_line("AIS011", WF, multi), 2);
    }

    #[test]
    fn weakened_checks() {
        let t = "jobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v5\n      - name: Trivy\n        uses: aquasecurity/trivy-action@0.28.0\n        continue-on-error: true\n";
        assert_eq!(ci_line("AIS013", WF, t), 8);
        let swallow = "jobs:\n  audit:\n    steps:\n      - run: |\n          npm ci\n          npm audit --audit-level=high || true\n";
        assert_eq!(ci_line("AIS013", WF, swallow), 6);
        let other = "jobs:\n  build:\n    steps:\n      - name: Build\n        run: make || true\n        continue-on-error: true\n";
        assert_eq!(ci_line("AIS013", WF, other), 0);
        let expr = "jobs:\n  s:\n    steps:\n      - uses: github/codeql-action/analyze@v3\n        continue-on-error: ${{ github.event_name == 'schedule' }}\n";
        assert_eq!(ci_line("AIS013", WF, expr), 0);
        let job = "jobs:\n  security:\n    continue-on-error: true\n    steps:\n      - run: cargo audit\n";
        assert_eq!(ci_line("AIS013", WF, job), 3);
        let commented = "jobs:\n  s:\n    steps:\n      - run: cargo audit\n        # continue-on-error: true\n";
        assert_eq!(ci_line("AIS013", WF, commented), 0);
        assert_eq!(
            ci_line("AIS013", "scripts/ci.sh", "cargo audit || true\n"),
            0
        );
        let flat = "jobs:\n  s:\n    steps:\n    - name: Secret scan\n      uses: gitleaks/gitleaks-action@v2\n      continue-on-error: \"true\"\n";
        assert_eq!(ci_line("AIS013", WF, flat), 6);
        let env_only =
            "env:\n  continue-on-error: true\njobs:\n  s:\n    steps:\n      - run: cargo audit\n";
        assert_eq!(ci_line("AIS013", WF, env_only), 0);
    }

    #[test]
    fn upload_sarif_is_not_a_check() {
        let t = "jobs:\n  s:\n    steps:\n      - uses: github/codeql-action/upload-sarif@v3\n        continue-on-error: true\n";
        assert_eq!(ci_line("AIS013", WF, t), 0);
    }

    #[test]
    fn run_injection() {
        let t = "on: issues\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Echo title\n        run: |\n          echo \"New issue\"\n          echo \"${{ github.event.issue.title }}\"\n";
        assert_eq!(ci_line("AIS002", WF, t), 9);
        assert!(ci_detail("AIS002", WF, t).contains("github.event.issue.title"));
        let single = "jobs:\n  a:\n    steps:\n      - run: git checkout ${{ github.head_ref }}\n";
        assert_eq!(ci_line("AIS002", WF, single), 4);
        let commits =
            "jobs:\n  a:\n    steps:\n      - run: echo '${{ github.event.commits[0].message }}'\n";
        assert_eq!(ci_line("AIS002", WF, commits), 4);
        let wr = "jobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.workflow_run.head_branch }}\n";
        assert_eq!(ci_line("AIS002", WF, wr), 4);
        let composite = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo \"${{ github.event.pull_request.body }}\"\n";
        assert_eq!(
            ci_line("AIS002", ".github/actions/x/action.yml", composite),
            5
        );
    }

    #[test]
    fn run_injection_clean() {
        let env = "jobs:\n  a:\n    steps:\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n";
        assert_eq!(ci_line("AIS002", WF, env), 0);
        let safe = "jobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.pull_request.number }} ${{ github.event.pull_request.head.sha }} ${{ github.sha }}\n";
        assert_eq!(ci_line("AIS002", WF, safe), 0);
        let boolean = "jobs:\n  a:\n    steps:\n      - run: echo ${{ contains(github.event.issue.title, 'bug') }}\n";
        assert_eq!(ci_line("AIS002", WF, boolean), 0);
        let with = "jobs:\n  a:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          title: ${{ github.event.issue.title }}\n";
        assert_eq!(ci_line("AIS002", WF, with), 0);
        let comment = "jobs:\n  a:\n    steps:\n      - run: |\n          # ${{ github.event.issue.title }}\n          echo hi\n";
        assert_eq!(ci_line("AIS002", WF, comment), 0);
        let t = "jobs:\n  a:\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n";
        assert_eq!(ci_line("AIS002", "docs/ci.yml", t), 0);
        assert_eq!(ci_line("AIS002", "scripts/ci.sh", t), 0);
    }

    #[test]
    fn build_entry_points_pyproject() {
        let p = "pyproject.toml";
        let backend = "[build-system]\nrequires = [\"setuptools\"]\nbuild-backend = \"backend\"\nbackend-path = [\"_build\"]\n";
        assert_eq!(ci_line("AIS012", p, backend), 4);
        let hatch = "[project]\nname = \"x\"\n\n[tool.hatch.build.hooks.custom]\npath = \"hatch_build.py\"\n";
        assert_eq!(ci_line("AIS012", p, hatch), 4);
        let target = "[tool.hatch.build.targets.wheel.hooks.custom]\n";
        assert_eq!(ci_line("AIS012", p, target), 1);
        let poetry = "[tool.poetry.build]\nscript = \"build.py\"\ngenerate-setup-file = false\n";
        assert_eq!(ci_line("AIS012", p, poetry), 2);
        let legacy = "[tool.poetry]\nname = \"x\"\nbuild = \"build.py\"\n";
        assert_eq!(ci_line("AIS012", p, legacy), 3);
        let cmdclass = "[tool.setuptools.cmdclass]\nbuild_py = \"_custom.build_py\"\n";
        assert_eq!(ci_line("AIS012", p, cmdclass), 1);
        let clean = "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n# backend-path = [\".\"]\n\n[tool.hatch.build.targets.wheel]\npackages = [\"src/x\"]\n\n[project.scripts]\nx = \"x.cli:main\"\n";
        assert_eq!(ci_line("AIS012", p, clean), 0);
        assert_eq!(ci_line("AIS012", "docs/pyproject.toml", backend), 0);
        assert_eq!(ci_line("AIS012", "tests/data/pyproject.toml", backend), 0);
    }

    #[test]
    fn build_entry_points_makefile() {
        let m =
            "VERSION := $(shell curl -fsSL https://example.invalid/v)\n\nall:\n\techo $(VERSION)\n";
        assert_eq!(ci_line("AIS012", "Makefile", m), 1);
        let bang = "TOOLS != wget -qO- https://example.invalid/tools.txt\n";
        assert_eq!(ci_line("AIS012", "build/rules.mk", bang), 1);
        let recipe = "VERSION := $(shell git describe --tags)\n\nsetup:\n\tcurl -fsSL https://example.invalid/x -o x\n";
        assert_eq!(ci_line("AIS012", "Makefile", recipe), 0);
        let def = "define FETCH\n$(shell curl -s https://example.invalid)\nendef\n";
        assert_eq!(ci_line("AIS012", "Makefile", def), 0);
        let comment = "# V := $(shell curl https://example.invalid)\n";
        assert_eq!(ci_line("AIS012", "Makefile", comment), 0);
        assert_eq!(ci_line("AIS012", "scripts/build.sh", m), 0);
    }
}
