//! AIS212: Unsafe deserialization calls in Python source and notebooks
//! (pickle, dill, cloudpickle, joblib, numpy.load with allow_pickle=True,
//! and torch.load without weights_only=True).

use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Parser};

#[derive(Clone, Debug, PartialEq, Eq)]
struct DeserHit {
    line: i64,
    severity: &'static str,
    loader: String,
    detail: String,
}

#[derive(Default, Clone)]
struct Imports {
    mod_aliases: HashMap<String, String>,
    func_aliases: HashMap<String, (String, String)>,
    shadowed: HashSet<String>,
}

fn canonical_module(name: &str) -> Option<&'static str> {
    match name {
        "pickle" | "_pickle" | "cPickle" => Some("pickle"),
        "dill" => Some("dill"),
        "cloudpickle" => Some("cloudpickle"),
        "joblib" => Some("joblib"),
        "numpy" => Some("numpy"),
        "torch" => Some("torch"),
        _ => None,
    }
}

fn collect_imports(node: Node, src: &[u8], out: &mut Imports) {
    match node.kind() {
        "import_statement" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                match child.kind() {
                    "dotted_name" => {
                        if let Ok(name) = child.utf8_text(src) {
                            let name = name.trim();
                            if let Some(canon) = canonical_module(name) {
                                out.mod_aliases.insert(name.to_string(), canon.to_string());
                            } else {
                                out.shadowed.insert(name.to_string());
                            }
                        }
                    }
                    "aliased_import" => {
                        let orig = child
                            .child_by_field_name("name")
                            .and_then(|n| n.utf8_text(src).ok())
                            .map(str::trim);
                        let alias = child
                            .child_by_field_name("alias")
                            .and_then(|n| n.utf8_text(src).ok())
                            .map(str::trim);
                        if let (Some(orig), Some(alias)) = (orig, alias) {
                            if let Some(canon) = canonical_module(orig) {
                                out.mod_aliases.insert(alias.to_string(), canon.to_string());
                            } else {
                                out.shadowed.insert(alias.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        "import_from_statement" => {
            let mod_name = node
                .child_by_field_name("module_name")
                .and_then(|n| n.utf8_text(src).ok())
                .map(str::trim)
                .unwrap_or("");
            let canon = canonical_module(mod_name);
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if Some(child) == node.child_by_field_name("module_name") {
                    continue;
                }
                match child.kind() {
                    "dotted_name" => {
                        if let Ok(name) = child.utf8_text(src) {
                            let name = name.trim();
                            if let Some(c) = canon {
                                out.func_aliases
                                    .insert(name.to_string(), (c.to_string(), name.to_string()));
                            } else {
                                out.shadowed.insert(name.to_string());
                            }
                        }
                    }
                    "aliased_import" => {
                        let orig = child
                            .child_by_field_name("name")
                            .and_then(|n| n.utf8_text(src).ok())
                            .map(str::trim);
                        let alias = child
                            .child_by_field_name("alias")
                            .and_then(|n| n.utf8_text(src).ok())
                            .map(str::trim);
                        if let (Some(orig), Some(alias)) = (orig, alias) {
                            if let Some(c) = canon {
                                out.func_aliases
                                    .insert(alias.to_string(), (c.to_string(), orig.to_string()));
                            } else {
                                out.shadowed.insert(alias.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_imports(child, src, out);
            }
        }
    }
}

fn resolve_module<'a>(obj_name: &str, imports: &'a Imports) -> Option<&'a str> {
    if let Some(m) = imports.mod_aliases.get(obj_name) {
        return Some(m.as_str());
    }
    if imports.shadowed.contains(obj_name) {
        return None;
    }
    match obj_name {
        "pickle" | "_pickle" | "cPickle" => Some("pickle"),
        "dill" => Some("dill"),
        "cloudpickle" => Some("cloudpickle"),
        "joblib" => Some("joblib"),
        "numpy" | "np" => Some("numpy"),
        "torch" => Some("torch"),
        _ => None,
    }
}

fn kwarg_value<'a>(call_node: Node<'a>, src: &[u8], kw_name: &str) -> Option<Node<'a>> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.kind() == "keyword_argument" {
            let name = child
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok())
                .map(str::trim);
            if name == Some(kw_name) {
                return child.child_by_field_name("value");
            }
        }
    }
    None
}

fn is_literal_true(node: Node, src: &[u8]) -> bool {
    node.kind() == "true" || node.utf8_text(src).ok().map(str::trim) == Some("True")
}

fn match_deser_call(call_node: Node, src: &[u8], imports: &Imports) -> Option<(String, &'static str)> {
    let func = call_node.child_by_field_name("function")?;
    let (canon_mod, method): (&str, &str) = match func.kind() {
        "attribute" => {
            let obj = func.child_by_field_name("object")?.utf8_text(src).ok()?.trim();
            let attr = func.child_by_field_name("attribute")?.utf8_text(src).ok()?.trim();
            let canon = resolve_module(obj, imports)?;
            (canon, attr)
        }
        "identifier" => {
            let name = func.utf8_text(src).ok()?.trim();
            let (canon, orig) = imports.func_aliases.get(name)?;
            (canon.as_str(), orig.as_str())
        }
        _ => return None,
    };

    match (canon_mod, method) {
        ("pickle", "load" | "loads" | "Unpickler") => {
            Some((format!("pickle.{method}"), "pickle deserialization"))
        }
        ("dill", "load" | "loads" | "load_session" | "load_module" | "Unpickler") => {
            Some((format!("dill.{method}"), "dill deserialization"))
        }
        ("cloudpickle", "load" | "loads") => {
            Some((format!("cloudpickle.{method}"), "cloudpickle deserialization"))
        }
        ("joblib", "load") => Some(("joblib.load".to_string(), "joblib deserialization")),
        ("numpy", "load") => {
            if let Some(val) = kwarg_value(call_node, src, "allow_pickle") {
                if is_literal_true(val, src) {
                    return Some((
                        "numpy.load".to_string(),
                        "numpy.load with allow_pickle=True",
                    ));
                }
            }
            None
        }
        ("torch", "load") => {
            if let Some(val) = kwarg_value(call_node, src, "weights_only") {
                if is_literal_true(val, src) {
                    return None;
                }
            }
            Some((
                "torch.load".to_string(),
                "torch.load without weights_only=True",
            ))
        }
        _ => None,
    }
}

fn is_guard_ident(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    last.contains("allow_pickle")
        || last.contains("allow_unsafe")
        || last.contains("unsafe")
        || last.contains("trust")
        || last.contains("allow_deserial")
        || last.contains("allow_cloudpickle")
        || last.contains("allow_dill")
        || last.contains("dangerously_allow")
}

fn extract_func_params<'a>(func: Node<'a>, src: &[u8]) -> (HashSet<String>, HashMap<String, String>) {
    let mut params = HashSet::new();
    let mut defaults = HashMap::new();
    let Some(plist) = func.child_by_field_name("parameters") else {
        return (params, defaults);
    };
    let mut cursor = plist.walk();
    for child in plist.named_children(&mut cursor) {
        match child.kind() {
            "identifier" => {
                if let Ok(name) = child.utf8_text(src) {
                    let n = name.trim();
                    if n != "self" && n != "cls" {
                        params.insert(n.to_string());
                    }
                }
            }
            "typed_parameter" => {
                let mut c2 = child.walk();
                for sub in child.named_children(&mut c2) {
                    if sub.kind() == "identifier" {
                        if let Ok(name) = sub.utf8_text(src) {
                            let n = name.trim();
                            if n != "self" && n != "cls" {
                                params.insert(n.to_string());
                            }
                        }
                        break;
                    }
                }
            }
            "default_parameter" | "typed_default_parameter" => {
                let pname = child
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(src).ok())
                    .map(str::trim);
                let val = child
                    .child_by_field_name("value")
                    .and_then(|n| n.utf8_text(src).ok())
                    .map(str::trim);
                if let Some(n) = pname {
                    if n != "self" && n != "cls" {
                        params.insert(n.to_string());
                    }
                    if let Some(v) = val {
                        defaults.insert(n.to_string(), v.to_string());
                    }
                }
            }
            "list_splat_pattern" | "dictionary_splat_pattern" => {
                let mut c2 = child.walk();
                for sub in child.named_children(&mut c2) {
                    if sub.kind() == "identifier" {
                        if let Ok(name) = sub.utf8_text(src) {
                            params.insert(name.trim().to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (params, defaults)
}

fn block_contains_raise(node: Node) -> bool {
    if node.kind() == "raise_statement" {
        return true;
    }
    if matches!(node.kind(), "function_definition" | "class_definition") {
        return false;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if block_contains_raise(child) {
            return true;
        }
    }
    false
}

fn negated_guard_name(cond: Node, src: &[u8]) -> Option<String> {
    let mut n = cond;
    while n.kind() == "parenthesized_expression" {
        n = n.named_child(0)?;
    }
    match n.kind() {
        "not_operator" => {
            let arg = n.child_by_field_name("argument")?;
            let text = arg.utf8_text(src).ok()?.trim();
            if is_guard_ident(text) {
                return Some(text.to_string());
            }
            None
        }
        "comparison_operator" => {
            let text = n.utf8_text(src).ok()?.trim();
            if text.ends_with("is False") || text.ends_with("== False") {
                let lhs = n.named_child(0)?.utf8_text(src).ok()?.trim();
                if is_guard_ident(lhs) {
                    return Some(lhs.to_string());
                }
            }
            None
        }
        _ => None,
    }
}

fn positive_guard_name(cond: Node, src: &[u8]) -> Option<String> {
    let mut n = cond;
    while n.kind() == "parenthesized_expression" {
        n = n.named_child(0)?;
    }
    match n.kind() {
        "identifier" | "attribute" => {
            let text = n.utf8_text(src).ok()?.trim();
            if is_guard_ident(text) {
                return Some(text.to_string());
            }
            None
        }
        "comparison_operator" => {
            let text = n.utf8_text(src).ok()?.trim();
            if text.ends_with("is True") || text.ends_with("== True") {
                let lhs = n.named_child(0)?.utf8_text(src).ok()?.trim();
                if is_guard_ident(lhs) {
                    return Some(lhs.to_string());
                }
            }
            None
        }
        _ => None,
    }
}

fn guard_defaults_true(guard_name: &str, defaults: &HashMap<String, String>) -> bool {
    let key = guard_name.rsplit('.').next().unwrap_or(guard_name);
    defaults.get(key).map(|v| v == "True").unwrap_or(false)
}

fn enclosing_function(node: Node) -> Option<Node> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "function_definition" {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

fn is_guarded(call_node: Node, src: &[u8]) -> bool {
    let Some(func) = enclosing_function(call_node) else {
        return false;
    };
    let (_params, defaults) = extract_func_params(func, src);

    let mut cur = call_node;
    while let Some(parent) = cur.parent() {
        if parent == func {
            break;
        }
        // Check 1: Preceding if not guard: raise ... in any enclosing block
        if parent.kind() == "block" {
            let mut cursor = parent.walk();
            for sibling in parent.named_children(&mut cursor) {
                if sibling.end_byte() > cur.start_byte() {
                    break;
                }
                if sibling.kind() == "if_statement" {
                    if let (Some(cond), Some(cons)) = (
                        sibling.child_by_field_name("condition"),
                        sibling.child_by_field_name("consequence"),
                    ) {
                        if let Some(gname) = negated_guard_name(cond, src) {
                            if !guard_defaults_true(&gname, &defaults) && block_contains_raise(cons) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        // Check 2: Call sits inside if guard: where else raises, or following raises, or param defaults False
        if parent.kind() == "if_statement" {
            if let (Some(cond), Some(cons)) = (
                parent.child_by_field_name("condition"),
                parent.child_by_field_name("consequence"),
            ) {
                if cur == cons {
                    if let Some(gname) = positive_guard_name(cond, src) {
                        if !guard_defaults_true(&gname, &defaults) {
                            let key = gname.rsplit('.').next().unwrap_or(&gname);
                            let defaults_false = defaults.get(key).map(|v| v == "False").unwrap_or(false);
                            let else_raises = parent
                                .child_by_field_name("alternative")
                                .map(block_contains_raise)
                                .unwrap_or(false);
                            let next_raises = parent
                                .next_named_sibling()
                                .map(block_contains_raise)
                                .unwrap_or(false);
                            if defaults_false || else_raises || next_raises {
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

fn collect_bindings<'a>(
    scope: Node<'a>,
    call_start: usize,
    src: &[u8],
    out: &mut HashMap<String, Node<'a>>,
) {
    if scope.start_byte() >= call_start {
        return;
    }
    match scope.kind() {
        "assignment" => {
            if scope.end_byte() <= call_start {
                if let (Some(lhs), Some(rhs)) = (
                    scope.child_by_field_name("left"),
                    scope.child_by_field_name("right"),
                ) {
                    if lhs.kind() == "identifier" {
                        if let Ok(name) = lhs.utf8_text(src) {
                            out.insert(name.trim().to_string(), rhs);
                        }
                    }
                }
            }
            return;
        }
        "with_item" => {
            if let Some(val) = scope.child_by_field_name("value") {
                if val.kind() == "as_pattern" {
                    let mut c = val.walk();
                    let children: Vec<Node> = val.named_children(&mut c).collect();
                    if children.len() >= 2 {
                        let expr = children[0];
                        let target = children[1];
                        if let Ok(name) = target.utf8_text(src) {
                            let n = name.trim();
                            if !n.is_empty() {
                                out.insert(n.to_string(), expr);
                            }
                        }
                    }
                }
            }
            return;
        }
        "function_definition" | "class_definition" => {
            if scope.end_byte() < call_start {
                return;
            }
        }
        _ => {}
    }
    let mut cursor = scope.walk();
    for child in scope.named_children(&mut cursor) {
        if child.start_byte() < call_start {
            collect_bindings(child, call_start, src, out);
        }
    }
}

fn first_data_arg<'a>(call_node: Node<'a>, src: &[u8]) -> Option<Node<'a>> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.kind() != "keyword_argument" {
            return Some(child);
        }
    }
    for kw in ["file", "f", "filename", "data", "s"] {
        if let Some(v) = kwarg_value(call_node, src, kw) {
            return Some(v);
        }
    }
    None
}

fn string_is_const_local_path(
    node: Node,
    src: &[u8],
    params: &HashSet<String>,
    bindings: &HashMap<String, Node>,
    depth: u8,
) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "interpolation" {
            let Some(expr) = child.child_by_field_name("expression") else {
                return false;
            };
            if !is_const_local_path(expr, src, params, bindings, depth + 1) {
                return false;
            }
        }
    }
    if let Ok(raw) = node.utf8_text(src) {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("ftp://")
            || lower.contains("s3://")
            || lower.contains("gs://")
        {
            return false;
        }
    }
    true
}

fn is_const_local_path(
    node: Node,
    src: &[u8],
    params: &HashSet<String>,
    bindings: &HashMap<String, Node>,
    depth: u8,
) -> bool {
    if depth > 8 {
        return false;
    }
    match node.kind() {
        "parenthesized_expression" => node
            .named_child(0)
            .map(|c| is_const_local_path(c, src, params, bindings, depth + 1))
            .unwrap_or(false),
        "string" => string_is_const_local_path(node, src, params, bindings, depth),
        "concatenated_string" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_const_local_path(child, src, params, bindings, depth + 1) {
                    return false;
                }
            }
            true
        }
        "identifier" => {
            let Ok(name) = node.utf8_text(src) else {
                return false;
            };
            let n = name.trim();
            if n == "__file__" {
                return true;
            }
            if params.contains(n) {
                return false;
            }
            if let Some(&rhs) = bindings.get(n) {
                return is_const_local_path(rhs, src, params, bindings, depth + 1);
            }
            false
        }
        "binary_operator" => {
            let Some(left) = node.child_by_field_name("left") else {
                return false;
            };
            let Some(right) = node.child_by_field_name("right") else {
                return false;
            };
            is_const_local_path(left, src, params, bindings, depth + 1)
                && is_const_local_path(right, src, params, bindings, depth + 1)
        }
        "attribute" => {
            let Some(obj) = node.child_by_field_name("object") else {
                return false;
            };
            let Some(attr) = node.child_by_field_name("attribute") else {
                return false;
            };
            let attr_name = attr.utf8_text(src).ok().map(str::trim).unwrap_or("");
            if matches!(
                attr_name,
                "parent" | "stem" | "name" | "suffix" | "anchor" | "root"
            ) {
                return is_const_local_path(obj, src, params, bindings, depth + 1);
            }
            false
        }
        "call" => {
            let Some(func) = node.child_by_field_name("function") else {
                return false;
            };
            let func_text = func.utf8_text(src).ok().map(str::trim).unwrap_or("");
            if matches!(
                func_text,
                "open"
                    | "io.open"
                    | "Path"
                    | "pathlib.Path"
                    | "PurePath"
                    | "PosixPath"
                    | "WindowsPath"
                    | "os.path.join"
                    | "os.path.abspath"
                    | "os.path.dirname"
                    | "os.path.realpath"
                    | "os.path.expanduser"
                    | "gzip.open"
                    | "bz2.open"
                    | "lzma.open"
                    | "str"
            ) {
                let Some(args) = node.child_by_field_name("arguments") else {
                    return false;
                };
                let mut cursor = args.walk();
                let mut saw_arg = false;
                for arg in args.named_children(&mut cursor) {
                    if arg.kind() == "keyword_argument" {
                        continue;
                    }
                    saw_arg = true;
                    if !is_const_local_path(arg, src, params, bindings, depth + 1) {
                        return false;
                    }
                }
                return saw_arg;
            }
            if func.kind() == "attribute" {
                let Some(obj) = func.child_by_field_name("object") else {
                    return false;
                };
                let attr = func
                    .child_by_field_name("attribute")
                    .and_then(|n| n.utf8_text(src).ok())
                    .map(str::trim)
                    .unwrap_or("");
                if matches!(
                    attr,
                    "open" | "read" | "read_bytes" | "resolve" | "expanduser" | "with_suffix" | "with_name" | "joinpath"
                ) {
                    if !is_const_local_path(obj, src, params, bindings, depth + 1) {
                        return false;
                    }
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let mut cursor = args.walk();
                        for arg in args.named_children(&mut cursor) {
                            if arg.kind() == "keyword_argument" {
                                continue;
                            }
                            if !is_const_local_path(arg, src, params, bindings, depth + 1) {
                                return false;
                            }
                        }
                    }
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn classify_severity(call_node: Node, root: Node, src: &[u8]) -> &'static str {
    let Some(arg) = first_data_arg(call_node, src) else {
        return "HIGH";
    };
    let params = enclosing_function(call_node)
        .map(|f| extract_func_params(f, src).0)
        .unwrap_or_default();
    let mut bindings = HashMap::new();
    collect_bindings(root, call_node.start_byte(), src, &mut bindings);

    if is_const_local_path(arg, src, &params, &bindings, 0) {
        "MEDIUM"
    } else {
        "HIGH"
    }
}

fn walk_deser_calls(
    node: Node,
    root: Node,
    src: &[u8],
    imports: &Imports,
    out: &mut Vec<DeserHit>,
) {
    if node.kind() == "call" {
        if let Some((loader, detail)) = match_deser_call(node, src, imports) {
            if !is_guarded(node, src) {
                let line = node.start_position().row as i64 + 1;
                let severity = classify_severity(node, root, src);
                out.push(DeserHit {
                    line,
                    severity,
                    loader,
                    detail: detail.to_string(),
                });
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_deser_calls(child, root, src, imports, out);
    }
}

fn scan_python_source(text: &str, extra_imports: Option<&Imports>) -> Vec<DeserHit> {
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
    let mut imports = extra_imports.cloned().unwrap_or_default();
    collect_imports(tree.root_node(), src, &mut imports);
    let mut hits = Vec::new();
    walk_deser_calls(tree.root_node(), tree.root_node(), src, &imports, &mut hits);
    hits
}

fn sanitize_notebook_cell(raw_lines: &[String]) -> String {
    let mut out = String::new();
    for line in raw_lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with('%') || trimmed.starts_with('!') || trimmed.starts_with('?') {
            out.push('#');
            out.push('\n');
        } else {
            out.push_str(line);
            if !line.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

fn find_json_line_for_cell_line(
    notebook_lines: &[&str],
    start_idx: usize,
    raw_line: &str,
) -> usize {
    let needle = raw_line.trim();
    if needle.is_empty() {
        return start_idx + 1;
    }
    let escaped = serde_json::to_string(needle).unwrap_or_default();
    let inner = escaped.trim_matches('"');
    for (i, line) in notebook_lines.iter().enumerate().skip(start_idx) {
        if line.contains(inner) || line.contains(needle) {
            return i + 1;
        }
    }
    start_idx + 1
}

fn scan_notebook(text: &str) -> Vec<DeserHit> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(cells) = val.get("cells").and_then(|c| c.as_array()) else {
        return Vec::new();
    };
    let mut code_cells: Vec<Vec<String>> = Vec::new();
    for cell in cells {
        if cell.get("cell_type").and_then(|t| t.as_str()) != Some("code") {
            continue;
        }
        let mut lines: Vec<String> = Vec::new();
        if let Some(src) = cell.get("source") {
            if let Some(arr) = src.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        lines.push(s.to_string());
                    }
                }
            } else if let Some(s) = src.as_str() {
                for l in s.split_inclusive('\n') {
                    lines.push(l.to_string());
                }
            }
        }
        if !lines.is_empty() {
            code_cells.push(lines);
        }
    }
    if code_cells.is_empty() {
        return Vec::new();
    }

    let mut shared_imports = Imports::default();
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .is_ok()
    {
        for cell_lines in &code_cells {
            let code = sanitize_notebook_cell(cell_lines);
            if let Some(tree) = parser.parse(&code, None) {
                collect_imports(tree.root_node(), code.as_bytes(), &mut shared_imports);
            }
        }
    }

    let nb_lines: Vec<&str> = text.lines().collect();
    let mut search_from = 0usize;
    let mut out = Vec::new();
    for cell_lines in &code_cells {
        let code = sanitize_notebook_cell(cell_lines);
        let hits = scan_python_source(&code, Some(&shared_imports));
        for mut h in hits {
            let idx = (h.line - 1).max(0) as usize;
            let raw_line = cell_lines.get(idx).map(String::as_str).unwrap_or("");
            let nb_line = find_json_line_for_cell_line(&nb_lines, search_from, raw_line);
            search_from = nb_line.saturating_sub(1);
            h.line = nb_line as i64;
            out.push(h);
        }
    }
    out
}

/// Unsafe deserialization calls in .py or .ipynb files.
/// Each entry is formatted as "<line>|<HIGH|MEDIUM>|<loader>|<detail>".
pub fn unsafe_deser_hits(path: &str, text: &str) -> Vec<String> {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if ext != "py" && ext != "ipynb" {
        return Vec::new();
    }
    if !text.contains("load") && !text.contains("Unpickler") {
        return Vec::new();
    }
    let hits = if ext == "ipynb" {
        scan_notebook(text)
    } else {
        scan_python_source(text, None)
    };
    hits.into_iter()
        .map(|h| format!("{}|{}|{}|{}", h.line, h.severity, h.loader, h.detail))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::unsafe_deser_hits;

    #[test]
    fn pickle_high_from_param() {
        let src = "import pickle\ndef load_user(path):\n    with open(path, 'rb') as f:\n        return pickle.load(f)\n";
        let hits = unsafe_deser_hits("app.py", src);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].starts_with("4|HIGH|pickle.load|"), "{:?}", hits);
    }

    #[test]
    fn pickle_medium_const_local_path() {
        let src = "import pickle\nwith open('cache/state.pkl', 'rb') as f:\n    obj = pickle.load(f)\n";
        let hits = unsafe_deser_hits("app.py", src);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].starts_with("3|MEDIUM|pickle.load|"), "{:?}", hits);
    }

    #[test]
    fn dill_loads_from_param_high() {
        let src = "import base64, dill\ndef decode(payload):\n    return dill.loads(base64.b64decode(payload))\n";
        let hits = unsafe_deser_hits("kernel.py", src);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].starts_with("3|HIGH|dill.loads|"), "{:?}", hits);
    }

    #[test]
    fn cloudpickle_guarded_clean() {
        let src = "\
import cloudpickle
def load(path, allow_pickle=False):
    if not allow_pickle:
        raise ValueError('Set allow_pickle=True to load')
    with open(path, 'rb') as f:
        return cloudpickle.load(f)
";
        assert!(unsafe_deser_hits("saving.py", src).is_empty());
    }

    #[test]
    fn cloudpickle_guard_default_true_not_safe() {
        let src = "\
import cloudpickle
def load(path, allow_pickle=True):
    if not allow_pickle:
        raise ValueError('nope')
    with open(path, 'rb') as f:
        return cloudpickle.load(f)
";
        let hits = unsafe_deser_hits("saving.py", src);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].starts_with("6|HIGH|cloudpickle.load|"));
    }

    #[test]
    fn trust_guard_clean() {
        let src = "\
import pickle
def load_cache(path, trust=False):
    if not trust:
        raise RuntimeError('untrusted')
    return pickle.load(open(path, 'rb'))
";
        assert!(unsafe_deser_hits("cache.py", src).is_empty());
    }

    #[test]
    fn joblib_high_and_medium() {
        let src = "\
import joblib
m1 = joblib.load('models/clf.joblib')
def serve(req):
    return joblib.load(req.files['model'])
";
        let hits = unsafe_deser_hits("serve.py", src);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].starts_with("2|MEDIUM|joblib.load|"));
        assert!(hits[1].starts_with("4|HIGH|joblib.load|"));
    }

    #[test]
    fn numpy_load_allow_pickle() {
        let src = "\
import numpy as np
a = np.load('safe.npy')
b = np.load('safe2.npy', allow_pickle=False)
c = np.load('local.npy', allow_pickle=True)
def f(p):
    return np.load(p, allow_pickle=True)
";
        let hits = unsafe_deser_hits("arrays.py", src);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].starts_with("4|MEDIUM|numpy.load|"));
        assert!(hits[1].starts_with("6|HIGH|numpy.load|"));
    }

    #[test]
    fn torch_load_weights_only() {
        let src = "\
import torch
ok = torch.load('ckpt.pt', weights_only=True)
bad_local = torch.load('ckpt.pt')
def load_ckpt(path):
    return torch.load(path, weights_only=False)
";
        let hits = unsafe_deser_hits("model.py", src);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].starts_with("3|MEDIUM|torch.load|"));
        assert!(hits[1].starts_with("5|HIGH|torch.load|"));
    }

    #[test]
    fn notebook_cell_detected() {
        let nb = r#"{
  "cells": [
    {
      "cell_type": "code",
      "source": [
        "import pickle\n"
      ]
    },
    {
      "cell_type": "code",
      "source": [
        "def load_it(p):\n",
        "    return pickle.load(open(p, 'rb'))\n"
      ]
    }
  ]
}"#;
        let hits = unsafe_deser_hits("nb.ipynb", nb);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("|HIGH|pickle.load|"), "{:?}", hits);
        assert!(hits[0].starts_with("13|"), "{:?}", hits);
    }

    #[test]
    fn aliased_and_from_imports() {
        let src = "\
import pickle as pkl
from torch import load as tload
x = pkl.loads(get_bytes())
y = tload('weights.pt')
";
        let hits = unsafe_deser_hits("alias.py", src);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].starts_with("3|HIGH|pickle.loads|"));
        assert!(hits[1].starts_with("4|MEDIUM|torch.load|"));
    }

    #[test]
    fn non_pickle_load_clean() {
        let src = "import json\ndata = json.load(open('a.json'))\n";
        assert!(unsafe_deser_hits("cfg.py", src).is_empty());
    }
}
