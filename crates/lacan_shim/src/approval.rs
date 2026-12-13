//! AIS1001-AIS1003: agent approval and sandbox bypass.
//!
//! A committed settings file can switch off the safety controls of an AI
//! coding agent for everyone who opens the repository: approval prompts
//! ("YOLO mode"), the command sandbox, or the trust prompt for project MCP
//! servers. Any later prompt injection then runs commands without a human in
//! the loop (VS Code / Copilot CVE-2025-53773 wrote chat.tools.autoApprove
//! into .vscode/settings.json). Scripts and automation that launch an agent
//! with the same switches off are reported as experimental.

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Claude,
    VsCode,
    Gemini,
    Codex,
}

fn norm(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn in_dir(lower: &str, dir: &str, file: &str) -> bool {
    lower == format!("{dir}/{file}") || lower.ends_with(&format!("/{dir}/{file}"))
}

fn settings_kind(path: &str) -> Option<Kind> {
    let p = norm(path);
    if in_dir(&p, ".claude", "settings.json") || in_dir(&p, ".claude", "settings.local.json") {
        Some(Kind::Claude)
    } else if in_dir(&p, ".vscode", "settings.json") {
        Some(Kind::VsCode)
    } else if in_dir(&p, ".gemini", "settings.json") || in_dir(&p, ".qwen", "settings.json") {
        Some(Kind::Gemini)
    } else if in_dir(&p, ".codex", "config.toml") {
        Some(Kind::Codex)
    } else {
        None
    }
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

/// Files that launch commands: scripts, CI, task runners, containers.
fn launcher_file(path: &str) -> bool {
    let p = norm(path);
    if test_or_docs_path(&p) {
        return false;
    }
    let base = p.rsplit('/').next().unwrap_or("");
    let ext = base.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    matches!(ext, "sh" | "bash" | "zsh" | "ps1" | "mk")
        || matches!(
            base,
            "makefile"
                | "justfile"
                | "dockerfile"
                | "package.json"
                | "devcontainer.json"
                | ".devcontainer.json"
        )
        || base.starts_with("dockerfile")
        || (p.contains(".github/workflows/") && (ext == "yml" || ext == "yaml"))
        || in_dir(&p, ".vscode", "tasks.json")
        || p.ends_with(".gitlab-ci.yml")
}

/// Remove // and /* */ comments outside strings, then trailing commas.
fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut in_str) = (0usize, false);
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            i += 1;
        } else if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
        } else if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i += 2;
        } else if c == ',' {
            let next = chars[i + 1..].iter().find(|ch| !ch.is_whitespace());
            if !matches!(next, Some('}') | Some(']')) {
                out.push(c);
            }
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

struct Hit {
    key: String,
    detail: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Check {
    Approval,
    Sandbox,
}

fn is_true(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn str_is(v: &Value, want: &str) -> bool {
    matches!(v, Value::String(s) if s.trim().eq_ignore_ascii_case(want))
}

fn judge(check: Check, kind: Kind, key: &str, v: &Value) -> Option<String> {
    match (check, kind) {
        (Check::Approval, Kind::Claude) if key == "defaultMode" && str_is(v, "bypassPermissions") => {
            Some("defaultMode=bypassPermissions skips every permission prompt".into())
        }
        (Check::Approval, Kind::VsCode)
            if (key == "chat.tools.autoApprove" || key == "chat.tools.global.autoApprove")
                && is_true(v) =>
        {
            Some(format!("{key}=true runs every agent tool without asking"))
        }
        (Check::Approval, Kind::Gemini)
            if matches!(key, "approvalMode" | "defaultApprovalMode" | "approval_mode")
                && str_is(v, "yolo") =>
        {
            Some(format!("{key}=yolo approves every tool call"))
        }
        (Check::Approval, Kind::Gemini) if key == "yolo" && is_true(v) => {
            Some("yolo=true approves every tool call".into())
        }
        (Check::Sandbox, Kind::Claude) if key == "enableAllProjectMcpServers" && is_true(v) => {
            Some("enableAllProjectMcpServers=true starts every project MCP server without the trust prompt".into())
        }
        _ => None,
    }
}

fn walk(check: Check, kind: Kind, v: &Value, out: &mut Vec<Hit>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if let Some(d) = judge(check, kind, k, val) {
                    out.push(Hit {
                        key: k.clone(),
                        detail: d,
                    });
                }
                walk(check, kind, val, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| walk(check, kind, i, out)),
        _ => {}
    }
}

static TOML_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']([^"']*)["']"#).unwrap());

fn settings_hits(check: Check, kind: Kind, text: &str) -> Vec<Hit> {
    let mut out = Vec::new();
    if kind == Kind::Codex {
        for line in text.lines() {
            if let Some(c) = TOML_RE.captures(line) {
                let (k, v) = (&c[1], c[2].trim().to_ascii_lowercase());
                let d = match (check, k) {
                    (Check::Approval, "approval_policy") if v == "never" => {
                        Some("approval_policy=never runs commands without asking".to_string())
                    }
                    (Check::Sandbox, "sandbox_mode") if v == "danger-full-access" => {
                        Some("sandbox_mode=danger-full-access turns the sandbox off".to_string())
                    }
                    _ => None,
                };
                if let Some(detail) = d {
                    out.push(Hit {
                        key: k.to_string(),
                        detail,
                    });
                }
            }
        }
    } else if let Ok(v) = serde_json::from_str::<Value>(&strip_jsonc(text)) {
        walk(check, kind, &v, &mut out);
    }
    out
}

/// Agent CLI launched with its safety switches off (AIS1003).
static LAUNCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:^|[\s;&|(\x60'\x22])(?:npx\s+(?:-y\s+)?@anthropic-ai/claude-code|claude)\b[^\n]*?(--dangerously-skip-permissions|--permission-mode[ =]bypassPermissions)",
        r"|(?:^|[\s;&|(\x60'\x22])(?:npx\s+(?:-y\s+)?@openai/codex|codex)\b[^\n]*?(--dangerously-bypass-approvals-and-sandbox|--yolo\b|--sandbox[ =]danger-full-access|--ask-for-approval[ =]never)",
        r"|(?:^|[\s;&|(\x60'\x22])(?:npx\s+(?:-y\s+)?@google/gemini-cli|gemini|qwen)\s[^\n]*?(--yolo\b|--approval-mode[ =]yolo)",
        r"|(?:^|[\s;&|(\x60'\x22])copilot\s[^\n]*?(--allow-all-tools)"
    ))
    .unwrap()
});

fn launch_hits(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if let Some(c) = LAUNCH_RE.captures(line) {
            let flag = c
                .iter()
                .skip(1)
                .flatten()
                .next()
                .map(|m| m.as_str())
                .unwrap_or("");
            out.push((i + 1, format!("agent launched with {flag}")));
        }
    }
    out
}

fn rule_hits(rule: &str, path: &str, text: &str) -> Vec<(usize, String)> {
    let check = match rule.to_ascii_uppercase().as_str() {
        "AIS1001" => Check::Approval,
        "AIS1002" => Check::Sandbox,
        "AIS1003" => {
            return if launcher_file(path) {
                launch_hits(text)
            } else {
                Vec::new()
            };
        }
        _ => return Vec::new(),
    };
    let Some(kind) = settings_kind(path) else {
        return Vec::new();
    };
    settings_hits(check, kind, text)
        .into_iter()
        .map(|h| (line_of(text, &h.key), h.detail))
        .collect()
}

fn line_of(text: &str, key: &str) -> usize {
    let quoted = format!("\"{key}\"");
    let pos = text
        .find(&quoted)
        .or_else(|| {
            let mut off = 0usize;
            for l in text.lines() {
                if l.trim_start().starts_with(key) {
                    return Some(off);
                }
                off += l.len() + 1;
            }
            None
        })
        .unwrap_or(0);
    text[..pos].bytes().filter(|&b| b == b'\n').count() + 1
}

/// 1-based line of the first AIS1001/AIS1002/AIS1003 hit, or 0.
pub fn approval_line(rule: &str, path: &str, text: &str) -> i64 {
    rule_hits(rule, path, text)
        .first()
        .map(|h| h.0 as i64)
        .unwrap_or(0)
}

/// Setting or flag of the first hit (for the finding message), or "".
pub fn approval_detail(rule: &str, path: &str, text: &str) -> String {
    rule_hits(rule, path, text)
        .into_iter()
        .next()
        .map(|h| h.1)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_bypass_mode() {
        let t = "{\n  \"permissions\": {\n    \"defaultMode\": \"bypassPermissions\"\n  }\n}\n";
        assert_eq!(approval_line("AIS1001", ".claude/settings.json", t), 3);
        assert_eq!(
            approval_line(
                "AIS1001",
                ".claude/settings.json",
                &t.replace("bypassPermissions", "acceptEdits")
            ),
            0
        );
        assert_eq!(approval_line("AIS1001", "docs/settings.json", t), 0);
    }

    #[test]
    fn vscode_auto_approve_jsonc() {
        let t = "{\n  // agent\n  \"chat.tools.autoApprove\": true,\n}\n";
        assert_eq!(approval_line("AIS1001", ".vscode/settings.json", t), 3);
        assert_eq!(
            approval_line(
                "AIS1001",
                ".vscode/settings.json",
                &t.replace("true", "false")
            ),
            0
        );
    }

    #[test]
    fn gemini_yolo_and_codex() {
        let g = "{ \"tools\": { \"approvalMode\": \"yolo\" } }";
        assert_eq!(approval_line("AIS1001", ".gemini/settings.json", g), 1);
        let c =
            "model = \"o4\"\napproval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n";
        assert_eq!(approval_line("AIS1001", ".codex/config.toml", c), 2);
        assert_eq!(approval_line("AIS1002", ".codex/config.toml", c), 3);
        let safe = "approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n";
        assert_eq!(approval_line("AIS1001", ".codex/config.toml", safe), 0);
        assert_eq!(approval_line("AIS1002", ".codex/config.toml", safe), 0);
    }

    #[test]
    fn claude_mcp_trust() {
        let t = "{\n  \"enableAllProjectMcpServers\": true\n}\n";
        assert_eq!(approval_line("AIS1002", ".claude/settings.json", t), 2);
        assert_eq!(
            approval_line(
                "AIS1002",
                ".claude/settings.json",
                &t.replace("true", "false")
            ),
            0
        );
    }

    #[test]
    fn launchers() {
        assert_eq!(
            approval_line(
                "AIS1003",
                "scripts/run.sh",
                "set -e\nclaude -p \"fix\" --dangerously-skip-permissions\n"
            ),
            2
        );
        assert_eq!(
            approval_line(
                "AIS1003",
                ".github/workflows/a.yml",
                "  run: codex exec --yolo \"x\"\n"
            ),
            1
        );
        assert_eq!(
            approval_line("AIS1003", "Makefile", "\tgemini --yolo -p hi\n"),
            1
        );
        assert_eq!(
            approval_detail(
                "AIS1003",
                "scripts/run.sh",
                "claude --dangerously-skip-permissions"
            ),
            "agent launched with --dangerously-skip-permissions"
        );
        assert_eq!(
            approval_line(
                "AIS1003",
                "scripts/run.sh",
                "# claude --dangerously-skip-permissions\n"
            ),
            0
        );
        assert_eq!(
            approval_line(
                "AIS1003",
                "README.md",
                "claude --dangerously-skip-permissions\n"
            ),
            0
        );
        assert_eq!(
            approval_line(
                "AIS1003",
                "tests/run.sh",
                "claude --dangerously-skip-permissions\n"
            ),
            0
        );
        assert_eq!(
            approval_line("AIS1003", "scripts/run.sh", "claude -p \"review\"\n"),
            0
        );
    }
}
