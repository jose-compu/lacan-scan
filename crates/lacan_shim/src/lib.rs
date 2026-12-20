//! Thin Rust surface for Crisp: git diff, SARIF FNV-1a fingerprints, binary model parsers,
//! minijinja chat-template evaluation, and tree-sitter AST walkers.
//! Crisp `extern rust` only accepts scalar / `vec<{float,int,str,bool}>` signatures.

mod artifacts;
mod deser;
mod flow;
mod model_load;
mod prompt;
mod sarif;
pub use artifacts::{
    chat_template_issue, gguf_chat_templates, gguf_header_issue, model_format_issue,
    safetensors_diff_issue, safetensors_header_issue,
};
pub use deser::unsafe_deser_hits;
pub use flow::llm_sink_line;
pub use model_load::{hf_trust_remote_code_lines, hf_unpinned_from_pretrained_lines};
pub use prompt::prompt_sink_line;
pub use sarif::sarif_fingerprints;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MAX_SOURCE_BYTES: u64 = 10 * 1024 * 1024;

fn git_diff_names(root: &Path, base: &str, head: &str) -> Option<Vec<String>> {
    let out = Command::new("git")
        .args([
            "-C",
            &root.to_string_lossy(),
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            base,
            head,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_git_name_list(root, &out.stdout))
}

fn parse_git_name_list(root: &Path, stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter(|line| !line.is_empty())
        .filter_map(|rel| {
            let p = root.join(rel);
            if p.is_file() {
                Some(p.to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .collect()
}

/// Paths to regular files changed between `base` and `HEAD` inside a git work tree.
pub fn git_is_repo(root: &str) -> bool {
    Command::new("git")
        .args(["-C", root, "rev-parse", "--is-inside-work-tree"])
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

pub fn git_changed_files(root: &str, base: &str) -> Vec<String> {
    let root_path = PathBuf::from(root);
    let canonical = if root_path.is_file() {
        root_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        root_path
    };
    if !git_is_repo(&canonical.to_string_lossy()) {
        return Vec::new();
    }
    let base = if base.is_empty() { "HEAD~1" } else { base };
    if let Some(mut names) = git_diff_names(&canonical, base, "HEAD") {
        names.sort();
        names.dedup();
        return names;
    }
    // Fallback: three-dot range (merge-base..HEAD).
    let out = Command::new("git")
        .args([
            "-C",
            &canonical.to_string_lossy(),
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            &format!("{base}...HEAD"),
        ])
        .output();
    if let Ok(out) = out {
        if out.status.success() {
            let mut names = parse_git_name_list(&canonical, &out.stdout);
            names.sort();
            names.dedup();
            return names;
        }
    }
    Vec::new()
}

// Internal file reader for sarif_fingerprints (the Crisp side has its own
// read_text since v12.2.0). Not exported to Crisp.
fn read_text(path: &str, max_bytes: i64) -> String {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return String::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return String::new();
    }
    let cap = if max_bytes <= 0 {
        MAX_SOURCE_BYTES
    } else {
        max_bytes as u64
    };
    if meta.len() > cap {
        return String::new();
    }
    fs::read_to_string(path).unwrap_or_default()
}

/// 1-based line numbers of every match of `pattern` in `text` (v12.4.0, #28),
/// ascending and at most one per line, capped at 200 entries. The line is the
/// line where the match starts, also for multiline `(?s)` patterns. An invalid
/// pattern yields no lines.
pub fn regex_match_lines(pattern: &str, text: &str) -> Vec<i64> {
    let Ok(re) = regex::Regex::new(pattern) else {
        return Vec::new();
    };
    let mut out: Vec<i64> = Vec::new();
    let mut line: i64 = 1;
    let mut counted_to = 0usize;
    for m in re.find_iter(text) {
        line += text[counted_to..m.start()].bytes().filter(|b| *b == b'\n').count() as i64;
        counted_to = m.start();
        if out.last() != Some(&line) {
            out.push(line);
        }
        if out.len() >= 200 {
            break;
        }
    }
    out
}

/// Milliseconds from a monotonic clock since the first call (v12.4.0, #144).
pub fn mono_millis() -> i64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_is_repo_for_project_root() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        assert!(git_is_repo(root));
    }

    #[test]
    fn git_changed_files_returns_vec() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let files = git_changed_files(root, "HEAD~1");
        assert!(files.len() <= 10_000);
    }
}
