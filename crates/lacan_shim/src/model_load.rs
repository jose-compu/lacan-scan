// lacan:skip=AIS203:pattern literals and unit tests in this module
//! AIS203: Hugging Face `from_pretrained` / `trust_remote_code` at real call sites.

use regex::Regex;
use std::sync::LazyLock;
use tree_sitter::{Node, Parser};

fn file_uses_hf_stack(text: &str) -> bool {
    text.contains("transformers") || text.contains("huggingface_hub")
}

fn hf_receiver_name(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("auto")
        || lower == "pipeline"
        || lower.contains("pretrainedmodel")
}

fn call_is_pinned(call_text: &str) -> bool {
    call_text.contains("revision")
        || call_text.contains("commit_hash")
        || call_text.contains("hub_kwargs")
}

fn trust_remote_literal_true(fragment: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"trust_remote_code\s*=\s*True\b").unwrap());
    RE.is_match(fragment)
        && !fragment.contains("trust_remote_code=self")
        && !fragment.contains("trust_remote_code=config")
}

fn node_in_docstring(node: Node, _src: &[u8]) -> bool {
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        if matches!(
            parent.kind(),
            "module" | "class_definition" | "function_definition"
        ) {
            if let Some(body) = parent.child_by_field_name("body") {
                if let Some(first) = body.named_child(0) {
                    if first.kind() == "expression_statement" {
                        if let Some(child) = first.named_child(0) {
                            if matches!(child.kind(), "string" | "concatenated_string") {
                                if node.start_byte() >= child.start_byte()
                                    && node.end_byte() <= child.end_byte()
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        cur = parent;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HfCallHit {
    line: i64,
    pinned: bool,
    trust_remote: bool,
}

fn collect_hf_from_pretrained_calls(text: &str) -> Vec<HfCallHit> {
    if !file_uses_hf_stack(text) {
        return Vec::new();
    }
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let Some(tree) = parser.parse(text, None) else {
        return Vec::new();
    };
    let src = text.as_bytes();
    let mut out = Vec::new();
    walk_hf_calls(tree.root_node(), src, &mut out);
    out
}

fn walk_hf_calls(node: Node, src: &[u8], out: &mut Vec<HfCallHit>) {
    if node.kind() == "call" {
        if let Some(func) = node.child_by_field_name("function") {
            if func.kind() == "attribute" {
                if let Some(method) = func.child_by_field_name("attribute") {
                    if method.utf8_text(src).ok() == Some("from_pretrained") {
                        if let Some(recv) = func.child_by_field_name("object") {
                            if let Ok(recv_text) = recv.utf8_text(src) {
                                if hf_receiver_name(recv_text) && !node_in_docstring(node, src) {
                                    if let Ok(call_text) = node.utf8_text(src) {
                                        let line = node.start_position().row as i64 + 1;
                                        out.push(HfCallHit {
                                            line,
                                            pinned: call_is_pinned(call_text),
                                            trust_remote: trust_remote_literal_true(call_text),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_hf_calls(child, src, out);
    }
}

fn hf_call_hits(path: &str, text: &str) -> Vec<HfCallHit> {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if ext != "py" {
        return Vec::new();
    }
    if !text.contains("from_pretrained") || !file_uses_hf_stack(text) {
        return Vec::new();
    }
    collect_hf_from_pretrained_calls(text)
}

/// Each Hugging Face `from_pretrained` call with `trust_remote_code=True` on that call (1-based lines).
pub fn hf_trust_remote_code_lines(path: &str, text: &str) -> Vec<i64> {
    hf_call_hits(path, text)
        .into_iter()
        .filter(|h| h.trust_remote)
        .map(|h| h.line)
        .collect()
}

/// Each unpinned Hugging Face `from_pretrained` call without trust-remote on that call (1-based lines).
pub fn hf_unpinned_from_pretrained_lines(path: &str, text: &str) -> Vec<i64> {
    hf_call_hits(path, text)
        .into_iter()
        .filter(|h| !h.pinned && !h.trust_remote)
        .map(|h| h.line)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        hf_trust_remote_code_lines, hf_unpinned_from_pretrained_lines,
    };

    #[test]
    fn vertex_from_pretrained_clean() {
        let src = "from vertexai import TextEmbeddingModel\nm = TextEmbeddingModel.from_pretrained('id')\n";
        assert!(hf_unpinned_from_pretrained_lines("m.py", src).is_empty());
    }

    #[test]
    fn hf_unpinned_hits() {
        let src = "from transformers import AutoModel\nm = AutoModel.from_pretrained('x/y')\n";
        assert_eq!(hf_unpinned_from_pretrained_lines("m.py", src), vec![2]);
    }

    #[test]
    fn hf_pinned_clean() {
        let src =
            "from transformers import AutoModel\nm = AutoModel.from_pretrained('x', revision='abc')\n";
        assert!(hf_unpinned_from_pretrained_lines("m.py", src).is_empty());
    }

    #[test]
    fn pinned_then_unpinned() {
        let src = "from transformers import AutoModel\n\
            m = AutoModel.from_pretrained('a', revision='abc')\n\
            m2 = AutoModel.from_pretrained('b')\n";
        assert_eq!(hf_unpinned_from_pretrained_lines("m.py", src), vec![3]);
    }

    #[test]
    fn two_unpinned() {
        let src = "from transformers import AutoModel\n\
            m = AutoModel.from_pretrained('a')\n\
            m2 = AutoModel.from_pretrained('b')\n";
        assert_eq!(hf_unpinned_from_pretrained_lines("m.py", src), vec![2, 3]);
    }

    #[test]
    fn combined_trust_remote_one_line() {
        let src = "from transformers import AutoModel\nm = AutoModel.from_pretrained('x', trust_remote_code=True)\n";
        assert_eq!(hf_trust_remote_code_lines("m.py", src), vec![2]);
        assert!(hf_unpinned_from_pretrained_lines("m.py", src).is_empty());
    }

    #[test]
    fn pinned_with_trust_remote() {
        let src = "from transformers import AutoModel\n\
            m = AutoModel.from_pretrained('x', revision='abc', trust_remote_code=True)\n";
        assert_eq!(hf_trust_remote_code_lines("m.py", src), vec![2]);
        assert!(hf_unpinned_from_pretrained_lines("m.py", src).is_empty());
    }

    #[test]
    fn load_dataset_trust_remote_clean() {
        let src = "from datasets import load_dataset\n\
            ds = load_dataset('x', trust_remote_code=True)\n";
        assert!(hf_trust_remote_code_lines("m.py", src).is_empty());
        assert!(hf_unpinned_from_pretrained_lines("m.py", src).is_empty());
    }

    #[test]
    fn trust_remote_outside_call_clean() {
        let src = "from transformers import AutoModel\n\
            TRUST = True\n\
            m = AutoModel.from_pretrained('x')\n";
        assert!(hf_trust_remote_code_lines("m.py", src).is_empty());
        assert_eq!(hf_unpinned_from_pretrained_lines("m.py", src), vec![3]);
    }

    #[test]
    fn config_trust_remote_clean() {
        let src = "AutoModel.from_pretrained(n, trust_remote_code=self.config.trust_remote_code)\n";
        assert!(hf_trust_remote_code_lines("m.py", src).is_empty());
    }

    #[test]
    fn non_py_clean() {
        let src = "AutoModel.from_pretrained('x', trust_remote_code=True)\n";
        assert!(hf_trust_remote_code_lines("readme.md", src).is_empty());
    }
}