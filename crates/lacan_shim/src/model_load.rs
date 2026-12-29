// lacan:skip=AIS203:pattern literals and unit tests in this module
//! AIS203: model and data loads at real call sites. Returns one entry per call;
//! the Crisp detector maps each kind to a severity and message.

use std::collections::HashMap;
use tree_sitter::{Node, Parser};

fn nt<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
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
                            if matches!(child.kind(), "string" | "concatenated_string")
                                && node.start_byte() >= child.start_byte()
                                && node.end_byte() <= child.end_byte()
                            {
                                return true;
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

fn children(node: Node) -> Vec<Node> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn kwarg<'a>(call: Node<'a>, src: &[u8], name: &str) -> Option<Node<'a>> {
    let args = call.child_by_field_name("arguments")?;
    if args.kind() == "dictionary" {
        for pair in children(args) {
            if pair.kind() == "pair" {
                if let Some(key) = pair.child_by_field_name("key") {
                    if string_value(key, src).as_deref() == Some(name) {
                        return pair.child_by_field_name("value");
                    }
                }
            }
        }
        return None;
    }
    for arg in children(args) {
        if arg.kind() == "keyword_argument" {
            if let Some(key) = arg.child_by_field_name("name") {
                if nt(key, src) == name {
                    return arg.child_by_field_name("value");
                }
            }
        } else if arg.kind() == "dictionary_splat" {
            for inner in children(arg) {
                if inner.kind() == "dictionary" {
                    for pair in children(inner) {
                        if pair.kind() == "pair" {
                            if let Some(key) = pair.child_by_field_name("key") {
                                if string_value(key, src).as_deref() == Some(name) {
                                    return pair.child_by_field_name("value");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn positional(call: Node, index: usize) -> Option<Node> {
    let args = call.child_by_field_name("arguments")?;
    children(args)
        .into_iter()
        .filter(|a| {
            !matches!(
                a.kind(),
                "keyword_argument" | "dictionary_splat" | "list_splat" | "comment"
            )
        })
        .nth(index)
}

fn string_value(node: Node, src: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let mut out = String::new();
    for c in children(node) {
        match c.kind() {
            "string_start" | "string_end" => {}
            "interpolation" => return None,
            _ => out.push_str(nt(c, src)),
        }
    }
    Some(out)
}

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn remote_pinned(call: Node, src: &[u8]) -> bool {
    let rev = kwarg(call, src, "code_revision").or_else(|| kwarg(call, src, "revision"));
    rev.and_then(|r| string_value(r, src))
        .map(|r| is_commit(&r))
        .unwrap_or(false)
}

fn plain_pinned(call: Node, src: &[u8]) -> bool {
    ["revision", "commit_hash", "hub_kwargs"]
        .iter()
        .any(|name| {
            kwarg(call, src, name)
                .map(|v| nt(v, src) != "None")
                .unwrap_or(false)
        })
}

struct Scan<'a> {
    src: &'a [u8],
    aliases: HashMap<String, String>,
    hf: bool,
    vllm: bool,
    tokenizers: bool,
    hub: bool,
    datasets: bool,
    out: Vec<(i64, &'static str)>,
}

fn collect_imports(node: Node, src: &[u8], aliases: &mut HashMap<String, String>) {
    if node.kind() == "import_from_statement" {
        if let Some(module) = node.child_by_field_name("module_name") {
            let m = nt(module, src);
            let mut cursor = node.walk();
            for item in node.children_by_field_name("name", &mut cursor) {
                if item.kind() == "aliased_import" {
                    if let (Some(name), Some(alias)) = (
                        item.child_by_field_name("name"),
                        item.child_by_field_name("alias"),
                    ) {
                        aliases.insert(
                            nt(alias, src).to_string(),
                            format!("{}.{}", m, nt(name, src)),
                        );
                    }
                } else if item.kind() == "dotted_name" {
                    let name = nt(item, src);
                    aliases.insert(name.to_string(), format!("{}.{}", m, name));
                }
            }
        }
        return;
    }
    if node.kind() == "import_statement" {
        for item in children(node) {
            if item.kind() == "aliased_import" {
                if let (Some(name), Some(alias)) = (
                    item.child_by_field_name("name"),
                    item.child_by_field_name("alias"),
                ) {
                    aliases.insert(nt(alias, src).to_string(), nt(name, src).to_string());
                }
            }
        }
        return;
    }
    for c in children(node) {
        collect_imports(c, src, aliases);
    }
}

impl Scan<'_> {
    fn resolve(&self, name: &str) -> String {
        let (head, rest) = match name.split_once('.') {
            Some((h, r)) => (h, format!(".{}", r)),
            None => (name, String::new()),
        };
        match self.aliases.get(head) {
            Some(full) => format!("{}{}", full, rest),
            None => name.to_string(),
        }
    }

    fn classify(&self, call: Node) -> Option<&'static str> {
        let src = self.src;
        let func = call.child_by_field_name("function")?;
        let raw = nt(func, src);
        let name = self.resolve(raw);
        let (recv, method) = match func.kind() {
            "attribute" => {
                let r = func.child_by_field_name("object")?;
                let m = func.child_by_field_name("attribute")?;
                (nt(r, src), nt(m, src))
            }
            _ => ("", raw),
        };

        let flag = kwarg(call, src, "trust_remote_code");
        let trust = flag.map(|v| v.kind() == "true").unwrap_or(false);

        if method == "load_dataset"
            && self.datasets
            && (name == "datasets.load_dataset"
                || name.starts_with("datasets.")
                || raw == "load_dataset")
        {
            return if trust { Some("dataset") } else { None };
        }

        let vllm_call = self.vllm
            && matches!(
                name.as_str(),
                "vllm.LLM"
                    | "vllm.EngineArgs"
                    | "vllm.AsyncEngineArgs"
                    | "vllm.AsyncLLMEngine"
                    | "vllm.engine.arg_utils.EngineArgs"
                    | "vllm.engine.arg_utils.AsyncEngineArgs"
                    | "vllm.LLM.from_engine_args"
            );
        if vllm_call {
            return if trust {
                Some(if remote_pinned(call, src) {
                    "remote-pinned"
                } else {
                    "remote"
                })
            } else {
                None
            };
        }

        if self.hub && (name == "huggingface_hub.hf_hub_download" || name == "hf_hub_download") {
            if plain_pinned(call, src) {
                return None;
            }
            let file = kwarg(call, src, "filename").or_else(|| positional(call, 1));
            let file = file.and_then(|f| string_value(f, src)).unwrap_or_default();
            let lower = file.to_ascii_lowercase();
            if lower.ends_with(".json") || lower.ends_with(".safetensors") {
                return Some("data");
            }
            return None;
        }

        if method != "from_pretrained" || func.kind() != "attribute" {
            return None;
        }
        let resolved_recv = self.resolve(recv);
        let tokenizer = self.tokenizers
            && (resolved_recv == "tokenizers.Tokenizer"
                || (recv == "Tokenizer" && !self.aliases.contains_key("Tokenizer")));

        if tokenizer {
            if trust {
                return Some(if remote_pinned(call, src) {
                    "remote-pinned"
                } else {
                    "remote"
                });
            }
            return if plain_pinned(call, src) {
                None
            } else {
                Some("data")
            };
        }

        if !self.hf {
            return None;
        }
        let lower = recv.to_ascii_lowercase();
        if !(lower.starts_with("auto") || lower == "pipeline" || lower.contains("pretrainedmodel"))
        {
            return None;
        }
        if trust {
            Some(if remote_pinned(call, src) {
                "remote-pinned"
            } else {
                "remote"
            })
        } else if !plain_pinned(call, src) {
            Some("unpinned")
        } else {
            None
        }
    }

    fn walk(&mut self, node: Node) {
        if node.kind() == "call" && !node_in_docstring(node, self.src) {
            if let Some(kind) = self.classify(node) {
                let line = node.start_position().row as i64 + 1;
                self.out.push((line, kind));
            }
        }
        if node.kind() == "list" || node.kind() == "tuple" {
            let items = children(node);
            let idx = items.iter().position(|n| {
                string_value(*n, self.src)
                    .map(|s| s == "--trust-remote-code" || s == "--trust-remote-code=true")
                    .unwrap_or(false)
            });
            if let Some(i) = idx {
                if !node_in_docstring(node, self.src) {
                    let args: Vec<String> = items
                        .iter()
                        .filter_map(|n| string_value(*n, self.src))
                        .collect();
                    let pinned = cli_pinned(&args);
                    let line = items[i].start_position().row as i64 + 1;
                    self.out
                        .push((line, if pinned { "cli-pinned" } else { "cli-remote" }));
                }
            }
        }
        for c in children(node) {
            self.walk(c);
        }
    }
}

fn scan_python(text: &str) -> Vec<(i64, &'static str)> {
    if !text.contains("from_pretrained")
        && !text.contains("trust_remote_code")
        && !text.contains("trust-remote-code")
        && !text.contains("hf_hub_download")
    {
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
    let mut aliases = HashMap::new();
    collect_imports(tree.root_node(), src, &mut aliases);
    let mut scan = Scan {
        src,
        aliases,
        hf: text.contains("transformers") || text.contains("huggingface_hub"),
        vllm: text.contains("vllm"),
        tokenizers: text.contains("tokenizers"),
        hub: text.contains("huggingface_hub") || text.contains("hf_hub_download"),
        datasets: text.contains("datasets"),
        out: Vec::new(),
    };
    scan.walk(tree.root_node());
    scan.out
}

fn cli_pinned(args: &[String]) -> bool {
    let mut revision: Option<String> = None;
    let mut code_revision: Option<String> = None;
    for (i, arg) in args.iter().enumerate() {
        let a = arg.trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == '\\');
        for (flag, slot) in [
            ("--revision", &mut revision),
            ("--code-revision", &mut code_revision),
        ] {
            if a == flag {
                *slot = args.get(i + 1).map(|v| {
                    v.trim_matches(|c: char| {
                        c == '"' || c == '\'' || c == ',' || c == ']' || c == '\\' || c == ';'
                    })
                    .to_string()
                });
            } else if let Some(v) = a.strip_prefix(&format!("{}=", flag)) {
                *slot = Some(v.trim_matches(|c| c == '"' || c == '\'').to_string());
            }
        }
    }
    code_revision
        .or(revision)
        .map(|v| is_commit(&v))
        .unwrap_or(false)
}

fn scan_cli(text: &str) -> Vec<(i64, &'static str)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let mut command = String::new();
        loop {
            command.push_str(lines[i]);
            command.push(' ');
            if lines[i].trim_end().ends_with('\\') && i + 1 < lines.len() {
                i += 1;
            } else {
                break;
            }
        }
        i += 1;
        if lines[start].trim_start().starts_with('#') {
            continue;
        }
        // Shell operators separate independent commands.
        for segment in command.split("&&").flat_map(|s| s.split(';')) {
            let args: Vec<String> = segment
                .split_whitespace()
                .map(|s| {
                    s.trim_matches(|c| c == '[' || c == ']' || c == '"' || c == '\'' || c == ',')
                        .trim_end_matches('\\')
                        .trim_end()
                        .to_string()
                })
                .collect();
            if args.iter().any(|a| {
                a == "--trust-remote-code"
                    || a == "--trust-remote-code=true"
                    || a == "--trust-remote-code=True"
            }) {
                out.push((
                    start as i64 + 1,
                    if cli_pinned(&args) {
                        "cli-pinned"
                    } else {
                        "cli-remote"
                    },
                ));
            }
        }
    }
    out
}

fn scan_notebook(text: &str) -> Vec<(i64, &'static str)> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(cells) = val.get("cells").and_then(|c| c.as_array()) else {
        return Vec::new();
    };
    let nb: Vec<&str> = text.lines().collect();
    let mut search = 0usize;
    let mut out = Vec::new();

    // Collect imports across cells so later cells resolve earlier imports.
    let mut shared = String::new();
    let mut cell_lines: Vec<Vec<String>> = Vec::new();
    for cell in cells {
        if cell.get("cell_type").and_then(|c| c.as_str()) != Some("code") {
            continue;
        }
        let mut ls: Vec<String> = Vec::new();
        match cell.get("source") {
            Some(serde_json::Value::Array(arr)) => {
                for s in arr.iter().filter_map(|s| s.as_str()) {
                    ls.extend(s.split_inclusive('\n').map(str::to_string));
                }
            }
            Some(serde_json::Value::String(s)) => {
                ls.extend(s.split_inclusive('\n').map(str::to_string));
            }
            _ => {}
        }
        for l in &ls {
            let t = l.trim_start();
            if t.starts_with("import ") || t.starts_with("from ") {
                shared.push_str(t.trim_end());
                shared.push('\n');
            }
        }
        cell_lines.push(ls);
    }
    let prefix = shared.lines().count() as i64;
    for ls in cell_lines {
        let mut code = shared.clone();
        for l in &ls {
            let t = l.trim_start();
            if t.starts_with('%') || t.starts_with('!') {
                code.push('#');
                code.push('\n');
            } else {
                code.push_str(l);
                if !l.ends_with('\n') {
                    code.push('\n');
                }
            }
        }
        for (line, kind) in scan_python(&code) {
            // Imports are prefixes only for alias resolution.
            if line <= prefix {
                continue;
            }
            let idx = (line - prefix - 1) as usize;
            let raw = ls.get(idx).map(|s| s.trim()).unwrap_or("");
            let escaped = serde_json::to_string(raw).unwrap_or_default();
            let inner = escaped.trim_matches('"');
            let found = (search..nb.len())
                .find(|&i| !raw.is_empty() && (nb[i].contains(inner) || nb[i].contains(raw)));
            let mapped = found.unwrap_or(search.min(nb.len().saturating_sub(1)));
            search = mapped;
            out.push((mapped as i64 + 1, kind));
        }
    }
    out
}

/// AIS203 calls, one per call: "<1-based line>|<kind>".
pub fn model_load_hits(path: &str, text: &str) -> Vec<String> {
    let normalized = path.replace('\\', "/");
    let base = normalized
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let ext = base.rsplit('.').next().unwrap_or("");
    let mut hits = if ext == "py" {
        scan_python(text)
    } else if ext == "ipynb" {
        scan_notebook(text)
    } else if text.contains("--trust-remote-code")
        && (matches!(ext, "sh" | "bash" | "zsh" | "yml" | "yaml" | "toml")
            || base == "dockerfile"
            || base.starts_with("dockerfile.")
            || base.ends_with(".dockerfile")
            || base == "containerfile"
            || base == "makefile")
    {
        scan_cli(text)
    } else {
        Vec::new()
    };
    hits.sort_by_key(|h| h.0);
    hits.into_iter()
        .map(|(line, kind)| format!("{}|{}", line, kind))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::model_load_hits;

    fn kinds(path: &str, src: &str) -> Vec<String> {
        model_load_hits(
            path,
            &format!("from transformers import AutoModel\n{}", src),
        )
    }

    #[test]
    fn vertex_from_pretrained_clean() {
        let src =
            "from vertexai import TextEmbeddingModel\nm = TextEmbeddingModel.from_pretrained('id')\n";
        assert!(model_load_hits("m.py", src).is_empty());
    }

    #[test]
    fn plain_loads() {
        assert_eq!(
            kinds("m.py", "m = AutoModel.from_pretrained('x/y')\n"),
            vec!["2|unpinned"]
        );
        assert!(kinds(
            "m.py",
            "m = AutoModel.from_pretrained('x', revision='abc')\n"
        )
        .is_empty());
        assert_eq!(
            kinds(
                "m.py",
                "m = AutoModel.from_pretrained('a', revision='abc')\nm2 = AutoModel.from_pretrained('b')\n"
            ),
            vec!["3|unpinned"]
        );
        assert_eq!(
            kinds(
                "m.py",
                "m = AutoModel.from_pretrained('a')\nm2 = AutoModel.from_pretrained('b')\n"
            ),
            vec!["2|unpinned", "3|unpinned"]
        );
    }

    #[test]
    fn remote_code_is_one_hit_per_call() {
        let src = "m = AutoModel.from_pretrained(\n 'x',\n trust_remote_code=True,\n)\n";
        assert_eq!(kinds("m.py", src), vec!["2|remote"]);
        let pinned = format!(
            "m = AutoModel.from_pretrained('x', trust_remote_code=True, revision='{}')\n",
            "a".repeat(40)
        );
        assert_eq!(kinds("m.py", &pinned), vec!["2|remote-pinned"]);
        assert_eq!(
            kinds(
                "m.py",
                "m = AutoModel.from_pretrained('x', trust_remote_code=True, revision='main')\n"
            ),
            vec!["2|remote"]
        );
        assert_eq!(
            kinds(
                "m.py",
                "m = AutoModel.from_pretrained('x', trust_remote_code=self.config.trust_remote_code)\n"
            ),
            vec!["2|unpinned"]
        );
    }

    #[test]
    fn data_and_dataset_loads() {
        assert_eq!(
            model_load_hits(
                "m.py",
                "from tokenizers import Tokenizer\nt = Tokenizer.from_pretrained('x')\n"
            ),
            vec!["2|data"]
        );
        let hub = "from huggingface_hub import hf_hub_download\na = hf_hub_download('x', 'config.json')\nb = hf_hub_download(repo_id='x', filename='model.safetensors')\nc = hf_hub_download('x', 'model.bin')\n";
        assert_eq!(model_load_hits("m.py", hub), vec!["2|data", "3|data"]);
        assert_eq!(
            model_load_hits(
                "m.py",
                "import datasets\nds = datasets.load_dataset('x', trust_remote_code=True)\n"
            ),
            vec!["2|dataset"]
        );
    }

    #[test]
    fn vllm_and_cli() {
        assert_eq!(
            model_load_hits(
                "m.py",
                "from vllm import LLM\nm = LLM(model='x', trust_remote_code=True)\n"
            ),
            vec!["2|remote"]
        );
        assert_eq!(
            model_load_hits(
                "run.sh",
                "vllm serve org/m \\\n  --trust-remote-code\n# vllm serve x --trust-remote-code\n"
            ),
            vec!["1|cli-remote"]
        );
        let pinned = format!(
            "vllm serve org/m --trust-remote-code --revision {}\n",
            "b".repeat(40)
        );
        assert_eq!(model_load_hits("run.sh", &pinned), vec!["1|cli-pinned"]);
    }

    #[test]
    fn nested_calls_do_not_share_keywords() {
        let src = "m = AutoModel.from_pretrained('x', config=AutoConfig.from_pretrained('y', revision='abc'))\n";
        assert_eq!(kinds("m.py", src), vec!["2|unpinned"]);
    }

    #[test]
    fn markdown_is_clean() {
        let src = "AutoModel.from_pretrained('x', trust_remote_code=True)\n";
        assert!(kinds("readme.md", src).is_empty());
    }
}
