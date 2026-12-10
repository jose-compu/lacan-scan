//! AIS007: agent permission allow-lists that grant code execution.
//!
//! Reads committed agent settings with a JSON parser (comments and trailing
//! commas are stripped first, so JSONC settings files work). Only allow-lists
//! are read; deny and ask lists never produce a finding.

use serde_json::Value;

/// Interpreters, shells and package runners: any argument runs arbitrary code.
const RUNNERS: &[&str] = &[
    "python",
    "python3",
    "python2",
    "node",
    "deno",
    "bun",
    "bunx",
    "npx",
    "pnpx",
    "uvx",
    "pipx",
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "pwsh",
    "powershell",
    "cmd",
    "ruby",
    "perl",
    "php",
    "lua",
    "osascript",
    "eval",
    "exec",
    "sudo",
    "su",
    "doas",
];

/// Commands that look read-only but run other programs through options.
const EXEC_VIA_OPTIONS: &[&str] = &["find", "xargs", "env", "man", "awk", "git ls-remote"];

fn is_settings_path(path: &str) -> Option<&'static str> {
    let p = path.replace('\\', "/");
    let lower = p.to_ascii_lowercase();
    let in_dir = |dir: &str, file: &str| {
        lower == format!("{dir}/{file}") || lower.ends_with(&format!("/{dir}/{file}"))
    };
    if in_dir(".claude", "settings.json") || in_dir(".claude", "settings.local.json") {
        Some("claude")
    } else if in_dir(".cursor", "cli.json") || in_dir(".cursor", "cli-config.json") {
        Some("cursor")
    } else if in_dir(".vscode", "settings.json") {
        Some("vscode")
    } else {
        None
    }
}

/// Remove `//` and `/* */` comments outside strings, then trailing commas.
fn strip_jsonc(text: &str) -> String {
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let (mut i, mut in_str) = (0usize, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
            i += 1;
        } else if c == b'"' {
            in_str = true;
            out.push(b'"');
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    let s = String::from_utf8_lossy(&out).into_owned();
    let mut res = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut in_str = false;
    let mut k = 0;
    while k < chars.len() {
        let c = chars[k];
        if in_str {
            res.push(c);
            if c == '\\' && k + 1 < chars.len() {
                res.push(chars[k + 1]);
                k += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            res.push(c);
        } else if c == ',' {
            let next = chars[k + 1..].iter().find(|ch| !ch.is_whitespace());
            if !matches!(next, Some('}') | Some(']')) {
                res.push(c);
            }
        } else {
            res.push(c);
        }
        k += 1;
    }
    res
}

/// Command head and whether the entry ends in a wildcard argument.
fn split_command(cmd: &str) -> (String, bool) {
    let c = cmd.trim();
    let wild = c == "*" || c.ends_with(":*") || c.ends_with(" *") || c.ends_with('*');
    let body = c.trim_end_matches('*').trim_end_matches(':').trim_end();
    (body.to_ascii_lowercase(), wild)
}

fn head_word(body: &str) -> &str {
    body.split_whitespace().next().unwrap_or("")
}

/// True when an allowed shell command (inside `Bash(...)` / `Shell(...)`) grants code execution.
fn command_grants_exec(cmd: &str) -> bool {
    let (body, wild) = split_command(cmd);
    if body.is_empty() {
        return true; // `Bash(*)`, `Bash()`, `Shell(:*)`
    }
    let head = head_word(&body);
    let head_base = head.rsplit('/').next().unwrap_or(head);
    if RUNNERS.contains(&head_base) && (wild || body.split_whitespace().count() == 1) {
        return true;
    }
    if wild {
        if EXEC_VIA_OPTIONS
            .iter()
            .any(|e| body == *e || body.starts_with(&format!("{e} ")))
        {
            return true;
        }
        if body.contains(" -c") && RUNNERS.contains(&head_base) {
            return true;
        }
    }
    false
}

/// Claude Code / Cursor CLI allow entry.
fn allow_entry_grants_exec(entry: &str) -> bool {
    let e = entry.trim();
    if e == "*" || e.eq_ignore_ascii_case("bash") || e.eq_ignore_ascii_case("shell") {
        return true;
    }
    for tool in ["Bash(", "Shell("] {
        if let Some(rest) = e.strip_prefix(tool) {
            if let Some(inner) = rest.strip_suffix(')') {
                return command_grants_exec(inner);
            }
        }
    }
    false
}

/// VS Code terminal auto-approve key (plain prefix or `/regex/`).
fn vscode_key_grants_exec(key: &str) -> bool {
    let k = key.trim();
    if let Some(re) = k.strip_prefix('/') {
        let re = re.rsplit_once('/').map(|(r, _)| r).unwrap_or(re);
        let r = re.trim_start_matches('^').trim_end_matches('$');
        if matches!(r, ".*" | ".+" | "" | "[\\s\\S]*") {
            return true;
        }
        let head = r
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .find(|s| !s.is_empty())
            .unwrap_or("");
        return RUNNERS.contains(&head) && (r.contains(".*") || r.contains(".+"));
    }
    k == "*" || command_grants_exec(k)
}

fn findings(path: &str, text: &str) -> Vec<String> {
    let Some(kind) = is_settings_path(path) else {
        return Vec::new();
    };
    if kind == "vscode" && !text.contains("chat.tools") {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_str::<Value>(&strip_jsonc(text)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match kind {
        "claude" | "cursor" => {
            if let Some(list) = v.pointer("/permissions/allow").and_then(Value::as_array) {
                for e in list.iter().filter_map(Value::as_str) {
                    if allow_entry_grants_exec(e) {
                        out.push(e.to_string());
                    }
                }
            }
        }
        _ => {
            if v.get("chat.tools.autoApprove") == Some(&Value::Bool(true)) {
                out.push("chat.tools.autoApprove".to_string());
            }
            if let Some(map) = v
                .get("chat.tools.terminal.autoApprove")
                .and_then(Value::as_object)
            {
                for (k, val) in map {
                    let approved = match val {
                        Value::Bool(b) => *b,
                        Value::Object(o) => o.get("approve") == Some(&Value::Bool(true)),
                        _ => false,
                    };
                    if approved && vscode_key_grants_exec(k) {
                        out.push(k.clone());
                    }
                }
            }
        }
    }
    out
}

/// The first allow entry that grants code execution, or "" if none.
pub fn agent_permission_entry(path: &str, text: &str) -> String {
    findings(path, text).into_iter().next().unwrap_or_default()
}

/// 1-based line of the first allow entry that grants code execution, or 0.
pub fn agent_permission_line(path: &str, text: &str) -> i64 {
    let entry = agent_permission_entry(path, text);
    if entry.is_empty() {
        return 0;
    }
    let quoted = serde_json::to_string(&entry).unwrap_or_default();
    let pos = text
        .find(&quoted)
        .or_else(|| text.find(&entry))
        .unwrap_or(0);
    (text[..pos].bytes().filter(|&b| b == b'\n').count() as i64) + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claude(allow: &str) -> String {
        format!(
            "{{\n  \"permissions\": {{\n    \"allow\": [{allow}],\n    \"deny\": []\n  }}\n}}\n"
        )
    }

    #[test]
    fn bare_and_wildcard_shell() {
        for e in ["\"Bash(*)\"", "\"Bash\"", "\"*\"", "\"Bash(:*)\""] {
            assert!(
                !agent_permission_entry(".claude/settings.json", &claude(e)).is_empty(),
                "{e}"
            );
        }
    }

    #[test]
    fn runners_with_wildcard() {
        for e in [
            "\"Bash(python:*)\"",
            "\"Bash(node *)\"",
            "\"Bash(npx:*)\"",
            "\"Bash(bash -c:*)\"",
            "\"Bash(uvx:*)\"",
        ] {
            assert!(
                !agent_permission_entry(".claude/settings.local.json", &claude(e)).is_empty(),
                "{e}"
            );
        }
    }

    #[test]
    fn exec_via_options() {
        for e in [
            "\"Bash(find:*)\"",
            "\"Bash(git ls-remote:*)\"",
            "\"Bash(xargs:*)\"",
            "\"Bash(env:*)\"",
            "\"Bash(man:*)\"",
        ] {
            assert!(
                !agent_permission_entry(".claude/settings.json", &claude(e)).is_empty(),
                "{e}"
            );
        }
    }

    #[test]
    fn narrow_entries_are_clean() {
        let t = claude("\"Bash(git status)\", \"Bash(npm run test)\", \"Bash(npm run lint:*)\", \"Read(*)\", \"Bash(ls:*)\", \"Bash(python -m pytest)\"");
        assert_eq!(agent_permission_entry(".claude/settings.json", &t), "");
    }

    #[test]
    fn deny_list_is_clean() {
        let t = "{\"permissions\": {\"allow\": [\"Bash(git status)\"], \"deny\": [\"Bash(*)\", \"Bash(curl:*)\"], \"ask\": [\"Bash(python:*)\"]}}";
        assert_eq!(agent_permission_line(".claude/settings.json", t), 0);
    }

    #[test]
    fn other_paths_are_clean() {
        let t = claude("\"Bash(*)\"");
        assert_eq!(agent_permission_line("docs/settings.json", &t), 0);
        assert_eq!(agent_permission_line("settings.json", &t), 0);
        assert_eq!(agent_permission_line("README.md", &t), 0);
    }

    #[test]
    fn line_and_entry() {
        let t = "{\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(git status)\",\n      \"Bash(python3:*)\"\n    ]\n  }\n}\n";
        assert_eq!(
            agent_permission_entry(".claude/settings.json", t),
            "Bash(python3:*)"
        );
        assert_eq!(agent_permission_line(".claude/settings.json", t), 5);
    }

    #[test]
    fn cursor_cli_shell() {
        let t = "{\"permissions\": {\"allow\": [\"Shell(ls)\", \"Shell(node)\"]}}";
        assert_eq!(agent_permission_entry(".cursor/cli.json", t), "Shell(node)");
    }

    #[test]
    fn jsonc_comments_and_trailing_commas() {
        let t = "{\n  // allow everything for now\n  \"permissions\": {\n    /* temp */ \"allow\": [\"Bash(*)\",],\n  },\n}\n";
        assert_eq!(agent_permission_line(".claude/settings.json", t), 4);
        let url = "{\"permissions\": {\"allow\": [\"WebFetch(domain:https://x.dev//a)\"]}}";
        assert_eq!(agent_permission_entry(".claude/settings.json", url), "");
    }

    #[test]
    fn vscode_auto_approve() {
        let t = "{\n  \"editor.tabSize\": 2,\n  \"chat.tools.autoApprove\": true\n}\n";
        assert_eq!(agent_permission_line(".vscode/settings.json", t), 3);
        let t2 = "{\"chat.tools.terminal.autoApprove\": {\"/.*/\": true, \"ls\": true}}";
        assert_eq!(agent_permission_entry(".vscode/settings.json", t2), "/.*/");
        let t3 = "{\"chat.tools.terminal.autoApprove\": {\"ls\": true, \"git status\": true, \"rm\": false, \"/.*/\": false}}";
        assert_eq!(agent_permission_entry(".vscode/settings.json", t3), "");
    }

    #[test]
    fn utf8_survives_strip() {
        let t = "{\"permissions\": {\"allow\": [\"Bash(echo héllo)\", \"Bash(*)\"]}}";
        assert_eq!(
            agent_permission_entry(".claude/settings.json", t),
            "Bash(*)"
        );
    }
}
