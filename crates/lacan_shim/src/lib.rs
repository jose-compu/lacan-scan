//! Thin Rust surface for Crisp: binary model parsers,
//! minijinja chat-template evaluation, and tree-sitter AST walkers.
//! Crisp `extern rust` only accepts scalar / `vec<{float,int,str,bool}>` signatures.

mod artifacts;
mod deser;
mod flow;
mod model_load;
mod prompt;
pub use artifacts::{
    chat_template_issue, gguf_chat_templates, gguf_header_issue, model_format_issue,
    safetensors_diff_issue, safetensors_header_issue,
};
pub use deser::unsafe_deser_hits;
pub use flow::llm_sink_line;
pub use model_load::model_load_hits;
pub use prompt::prompt_sink_line;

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
}

/// Milliseconds from a monotonic clock since the first call (v12.4.0, #144).
pub fn mono_millis() -> i64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as i64
}
