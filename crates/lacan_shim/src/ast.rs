//! Owning flat-arena tree-sitter AST exposed to Crisp as an opaque handle.

use tree_sitter::{Language, Parser, TreeCursor};

struct AstNode {
    kind: String,
    start_byte: usize,
    end_byte: usize,
    start_line: i64,
    is_named: bool,
    parent: i64,
    children: Vec<i64>,
    fields: Vec<(String, i64)>,
}

pub struct Ast {
    nodes: Vec<AstNode>,
    src: String,
    has_error: bool,
}

impl Ast {
    fn empty() -> Self {
        Self {
            nodes: Vec::new(),
            src: String::new(),
            has_error: false,
        }
    }

    fn get(&self, id: i64) -> Option<&AstNode> {
        if id < 0 {
            return None;
        }
        self.nodes.get(id as usize)
    }
}

fn language_for(path: &str) -> Option<Language> {
    let ext = path.rsplit('.').next()?.to_ascii_lowercase();
    match ext.as_str() {
        "py" => Some(tree_sitter_python::LANGUAGE.into()),
        "tsx" | "jsx" => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        "ts" | "js" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        _ => None,
    }
}

fn flatten(cursor: &mut TreeCursor, parent: i64, nodes: &mut Vec<AstNode>) -> i64 {
    let id = nodes.len() as i64;
    let node = cursor.node();
    nodes.push(AstNode {
        kind: node.kind().to_string(),
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row as i64 + 1,
        is_named: node.is_named(),
        parent,
        children: Vec::new(),
        fields: Vec::new(),
    });
    if cursor.goto_first_child() {
        loop {
            let fname = cursor.field_name().map(str::to_string);
            let child_id = flatten(cursor, id, nodes);
            nodes[id as usize].children.push(child_id);
            if let Some(f) = fname {
                nodes[id as usize].fields.push((f, child_id));
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
    }
    id
}

fn parse_with(language: Language, text: &str) -> Ast {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return Ast::empty();
    }
    let Some(tree) = parser.parse(text, None) else {
        return Ast::empty();
    };
    let root = tree.root_node();
    let has_error = root.has_error();
    let mut nodes = Vec::new();
    let mut cursor = root.walk();
    flatten(&mut cursor, -1, &mut nodes);
    Ast {
        nodes,
        src: text.to_string(),
        has_error,
    }
}

pub fn ast_parse(path: &str, text: &str) -> Ast {
    let Some(lang) = language_for(path) else {
        return Ast::empty();
    };
    parse_with(lang, text)
}

pub fn ast_parse_python(text: &str) -> Ast {
    parse_with(tree_sitter_python::LANGUAGE.into(), text)
}

pub fn ast_ok(a: &Ast) -> bool {
    !a.nodes.is_empty()
}

pub fn ast_has_error(a: &Ast) -> bool {
    a.has_error
}

pub fn ast_node_count(a: &Ast) -> i64 {
    a.nodes.len() as i64
}

pub fn ast_kind(a: &Ast, id: i64) -> String {
    a.get(id).map(|n| n.kind.clone()).unwrap_or_default()
}

pub fn ast_text(a: &Ast, id: i64) -> String {
    a.get(id)
        .and_then(|n| a.src.get(n.start_byte..n.end_byte))
        .map(str::to_string)
        .unwrap_or_default()
}

pub fn ast_is_named(a: &Ast, id: i64) -> bool {
    a.get(id).map(|n| n.is_named).unwrap_or(false)
}

pub fn ast_parent(a: &Ast, id: i64) -> i64 {
    a.get(id).map(|n| n.parent).unwrap_or(-1)
}

pub fn ast_children(a: &Ast, id: i64) -> Vec<i64> {
    a.get(id).map(|n| n.children.clone()).unwrap_or_default()
}

pub fn ast_named_children(a: &Ast, id: i64) -> Vec<i64> {
    a.get(id)
        .map(|n| {
            n.children
                .iter()
                .copied()
                .filter(|&cid| a.get(cid).map(|c| c.is_named).unwrap_or(false))
                .collect()
        })
        .unwrap_or_default()
}

pub fn ast_field(a: &Ast, id: i64, name: &str) -> i64 {
    a.get(id)
        .and_then(|n| n.fields.iter().find(|(k, _)| k == name).map(|(_, v)| *v))
        .unwrap_or(-1)
}

pub fn ast_fields(a: &Ast, id: i64, name: &str) -> Vec<i64> {
    a.get(id)
        .map(|n| {
            n.fields
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| *v)
                .collect()
        })
        .unwrap_or_default()
}

pub fn ast_start_byte(a: &Ast, id: i64) -> i64 {
    a.get(id).map(|n| n.start_byte as i64).unwrap_or(0)
}

pub fn ast_end_byte(a: &Ast, id: i64) -> i64 {
    a.get(id).map(|n| n.end_byte as i64).unwrap_or(0)
}

pub fn ast_start_line(a: &Ast, id: i64) -> i64 {
    a.get(id).map(|n| n.start_line).unwrap_or(0)
}
