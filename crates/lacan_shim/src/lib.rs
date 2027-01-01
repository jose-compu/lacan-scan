//! Thin Rust surface for Crisp: minijinja chat-template evaluation, tree-sitter
//! AST handle, cached regex matching, and a monotonic clock.

mod artifacts;
mod ast;

use std::cell::RefCell;
use std::collections::HashMap;

pub use artifacts::chat_template_issue;
pub use ast::{
    ast_children, ast_end_byte, ast_field, ast_fields, ast_has_error, ast_is_named, ast_kind,
    ast_named_children, ast_node_count, ast_ok, ast_parent, ast_parse, ast_parse_python,
    ast_start_byte, ast_start_line, ast_text, Ast,
};

thread_local! {
    static RE_CACHE: RefCell<HashMap<String, Option<regex::Regex>>> = RefCell::new(HashMap::new());
}

fn with_regex<R>(pattern: &str, f: impl FnOnce(&regex::Regex) -> R, default: R) -> R {
    RE_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        if !map.contains_key(pattern) {
            let compiled = regex::Regex::new(pattern).ok();
            map.insert(pattern.to_string(), compiled);
        }
        match map.get(pattern).and_then(|o| o.as_ref()) {
            Some(re) => f(re),
            None => default,
        }
    })
}

/// True when pattern matches anywhere in text. Compiles each pattern once per thread.
pub fn regex_is_match(pattern: &str, text: &str) -> bool {
    with_regex(pattern, |re| re.is_match(text), false)
}

/// 1-based line number of the first match of pattern in text, or 0 if none.
pub fn regex_find_line(pattern: &str, text: &str) -> i64 {
    with_regex(
        pattern,
        |re| match re.find(text) {
            Some(m) => text[..m.start()].bytes().filter(|b| *b == b'\n').count() as i64 + 1,
            None => 0,
        },
        0,
    )
}

/// 1-based line numbers of every match of pattern in text (v12.4.0, #28),
/// ascending and at most one per line, capped at 200 entries. The line is the
/// line where the match starts, also for multiline (?s) patterns. An invalid
/// pattern yields no lines.
pub fn regex_match_lines(pattern: &str, text: &str) -> Vec<i64> {
    with_regex(
        pattern,
        |re| {
            let mut out: Vec<i64> = Vec::new();
            let mut line: i64 = 1;
            let mut counted_to = 0usize;
            for m in re.find_iter(text) {
                line += text[counted_to..m.start()]
                    .bytes()
                    .filter(|b| *b == b'\n')
                    .count() as i64;
                counted_to = m.start();
                if out.last() != Some(&line) {
                    out.push(line);
                }
                if out.len() >= 200 {
                    break;
                }
            }
            out
        },
        Vec::new(),
    )
}

/// Milliseconds from a monotonic clock since the first call (v12.4.0, #144).
pub fn mono_millis() -> i64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as i64
}
