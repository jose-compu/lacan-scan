//! Owning flat-arena tree-sitter AST exposed to Crisp as an opaque handle.

use std::cell::RefCell;
use tree_sitter::{Language, Parser, TreeCursor};

struct AstNode {
    kind: &'static str,
    start_byte: u32,
    end_byte: u32,
    start_line: u32,
    is_named: bool,
    parent: i64,
    children_start: u32,
    children_len: u32,
    fields_start: u32,
    fields_len: u32,
}

pub struct Ast {
    nodes: Vec<AstNode>,
    children_pool: Vec<i64>,
    fields_pool: Vec<(&'static str, i64)>,
    src: String,
    has_error: bool,
}

impl Ast {
    fn empty() -> Self {
        Self {
            nodes: Vec::new(),
            children_pool: Vec::new(),
            fields_pool: Vec::new(),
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

    fn node_children(&self, n: &AstNode) -> &[i64] {
        let s = n.children_start as usize;
        &self.children_pool[s..s + n.children_len as usize]
    }

    fn node_fields(&self, n: &AstNode) -> &[(&'static str, i64)] {
        let s = n.fields_start as usize;
        &self.fields_pool[s..s + n.fields_len as usize]
    }
}

thread_local! {
    static PARSER: RefCell<Parser> = RefCell::new(Parser::new());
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

fn flatten(
    cursor: &mut TreeCursor,
    parent: i64,
    nodes: &mut Vec<AstNode>,
    children_pool: &mut Vec<i64>,
    fields_pool: &mut Vec<(&'static str, i64)>,
) -> i64 {
    let id = nodes.len() as i64;
    let node = cursor.node();
    nodes.push(AstNode {
        kind: node.kind(),
        start_byte: node.start_byte() as u32,
        end_byte: node.end_byte() as u32,
        start_line: node.start_position().row as u32 + 1,
        is_named: node.is_named(),
        parent,
        children_start: 0,
        children_len: 0,
        fields_start: 0,
        fields_len: 0,
    });
    if cursor.goto_first_child() {
        let mut local_children: Vec<i64> = Vec::new();
        let mut local_fields: Vec<(&'static str, i64)> = Vec::new();
        loop {
            let fname = cursor.field_name();
            let child_id = flatten(cursor, id, nodes, children_pool, fields_pool);
            local_children.push(child_id);
            if let Some(f) = fname {
                local_fields.push((f, child_id));
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
        let c_start = children_pool.len() as u32;
        let c_len = local_children.len() as u32;
        children_pool.extend_from_slice(&local_children);
        let f_start = fields_pool.len() as u32;
        let f_len = local_fields.len() as u32;
        fields_pool.extend_from_slice(&local_fields);
        let n = &mut nodes[id as usize];
        n.children_start = c_start;
        n.children_len = c_len;
        n.fields_start = f_start;
        n.fields_len = f_len;
    }
    id
}

fn parse_with(language: Language, text: &str) -> Ast {
    let tree = PARSER.with(|cell| {
        let mut parser = cell.borrow_mut();
        if parser.set_language(&language).is_err() {
            return None;
        }
        parser.parse(text, None)
    });
    let Some(tree) = tree else {
        return Ast::empty();
    };
    let root = tree.root_node();
    let has_error = root.has_error();
    let mut nodes = Vec::new();
    let mut children_pool = Vec::new();
    let mut fields_pool = Vec::new();
    let mut cursor = root.walk();
    flatten(&mut cursor, -1, &mut nodes, &mut children_pool, &mut fields_pool);
    Ast {
        nodes,
        children_pool,
        fields_pool,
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
    a.get(id).map(|n| n.kind.to_string()).unwrap_or_default()
}

pub fn ast_text(a: &Ast, id: i64) -> String {
    a.get(id)
        .and_then(|n| a.src.get(n.start_byte as usize..n.end_byte as usize))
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
    a.get(id).map(|n| a.node_children(n).to_vec()).unwrap_or_default()
}

pub fn ast_named_children(a: &Ast, id: i64) -> Vec<i64> {
    a.get(id)
        .map(|n| {
            a.node_children(n)
                .iter()
                .copied()
                .filter(|&cid| a.get(cid).map(|c| c.is_named).unwrap_or(false))
                .collect()
        })
        .unwrap_or_default()
}

pub fn ast_field(a: &Ast, id: i64, name: &str) -> i64 {
    a.get(id)
        .and_then(|n| {
            a.node_fields(n)
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| *v)
        })
        .unwrap_or(-1)
}

pub fn ast_fields(a: &Ast, id: i64, name: &str) -> Vec<i64> {
    a.get(id)
        .map(|n| {
            a.node_fields(n)
                .iter()
                .filter(|(k, _)| *k == name)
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
    a.get(id).map(|n| n.start_line as i64).unwrap_or(0)
}
