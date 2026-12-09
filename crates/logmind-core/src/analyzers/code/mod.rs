//! Source code analysis built on tree-sitter grammars compiled into the binary.

pub mod javascript;
pub mod python;

use super::{with_ctx, Analyzer};
use crate::detect::{FileKind, Lang};
use crate::input::SourceFile;
use crate::model::*;
use tree_sitter::{Language, Node, Parser, Tree};

pub const MAX_PARSE_BYTES: usize = 8 * 1024 * 1024;

pub fn language(l: Lang) -> Language {
    match l {
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Lang::Html => tree_sitter_html::LANGUAGE.into(),
        Lang::Css => tree_sitter_css::LANGUAGE.into(),
        Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::C => tree_sitter_c::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::Sql => tree_sitter_sequel::LANGUAGE.into(),
        Lang::Bash => tree_sitter_bash::LANGUAGE.into(),
        Lang::PowerShell => tree_sitter_powershell::LANGUAGE.into(),
    }
}

/// How much we trust a grammar's error reports compared with the language's reference compiler.
pub fn grammar_confidence(l: Lang) -> Confidence {
    match l {
        // Preprocessor macros and dialects produce spurious ERROR nodes.
        Lang::C | Lang::Cpp | Lang::Sql | Lang::PowerShell | Lang::Php => Confidence::Medium,
        _ => Confidence::High,
    }
}

/// Parser time budget per file; pathological inputs report `syntax.not_parsed` instead of hanging.
pub const PARSE_TIMEOUT_SECS: u64 = 5;

pub fn parse(l: Lang, text: &str) -> Option<Tree> {
    if text.len() > MAX_PARSE_BYTES {
        return None;
    }
    let mut p = Parser::new();
    p.set_language(&language(l)).ok()?;
    let start = std::time::Instant::now();
    let mut cb = |_: &tree_sitter::ParseState| start.elapsed().as_secs() >= PARSE_TIMEOUT_SECS;
    let opts = tree_sitter::ParseOptions::new().progress_callback(&mut cb);
    p.parse_with_options(
        &mut |i, _| {
            if i < text.len() {
                &text.as_bytes()[i..]
            } else {
                &[]
            }
        },
        None,
        Some(opts),
    )
}

thread_local! {
    static LAST_TREE: std::cell::RefCell<Option<(String, Lang, Option<Tree>)>> = const { std::cell::RefCell::new(None) };
}

/// Parse a source file once per thread: the syntax, semantic and project analyzers of the same
/// file share the tree (and a parser timeout is not paid twice).
pub fn parse_file(l: Lang, f: &SourceFile) -> Option<Tree> {
    LAST_TREE.with(|c| {
        if let Some((sha, lang, tree)) = &*c.borrow() {
            if *lang == l && *sha == f.sha256 {
                return tree.clone();
            }
        }
        let t = parse(l, &f.text);
        *c.borrow_mut() = Some((f.sha256.clone(), l, t.clone()));
        t
    })
}

pub fn node_text<'a>(n: Node, src: &'a str) -> &'a str {
    src.get(n.byte_range()).unwrap_or("")
}

pub struct SyntaxAnalyzer;

impl Analyzer for SyntaxAnalyzer {
    fn id(&self) -> &'static str {
        "syntax"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        matches!(f.kind, FileKind::Code(_))
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let FileKind::Code(lang) = f.kind else {
            return vec![];
        };
        let Some(tree) = parse_file(lang, f) else {
            return vec![Finding::new(
                "syntax.not_parsed",
                "syntax",
                Category::Unsupported,
                Severity::Info,
                Confidence::Verified,
                format!(
                    "File not parsed (larger than {} MiB or parser timeout)",
                    MAX_PARSE_BYTES / 1_048_576
                ),
                &f.path,
                1,
                1,
            )];
        };
        let mut out = vec![];
        collect_errors(tree.root_node(), f, lang, &mut out);
        // Order and mark cascades: later errors are probably caused by the first one.
        out.sort_by_key(|x| (x.line, x.column));
        out.truncate(200);
        out
    }
}

fn collect_errors(n: Node, f: &SourceFile, lang: Lang, out: &mut Vec<Finding>) {
    if out.len() >= 200 {
        return;
    }
    if n.is_missing() {
        let (l, c) = f.pos(n.start_byte());
        let what = n.kind();
        let mut fd = Finding::new(
            "syntax.missing",
            "syntax",
            Category::Syntax,
            Severity::High,
            grammar_confidence(lang),
            format!("{} syntax error: missing `{}`", lang.name(), what),
            &f.path,
            l,
            c,
        );
        fd = fd
            .explain(format!("The {} parser expected `{}` here but did not find it. The code cannot be compiled or interpreted as written.", lang.name(), what))
            .cause(format!("Missing `{}`.", what), "Incomplete statement or unbalanced delimiter.")
            .impact("The file fails to compile/load; any code depending on it fails too.")
            .recommend(format!("Insert `{}` at the indicated position (check the enclosing statement).", what))
            .evidence(Evidence::at("parser", format!("tree-sitter-{} reported MISSING {}", lang.name().to_lowercase(), what), &f.path, l));
        if what.len() == 1 && ":;)]}".contains(what) {
            let at = n.start_byte();
            fd = fd.fix(FixProposal { description: format!("Insert `{}`", what), edits: vec![TextEdit { start: at, end: at, replacement: what.to_string() }], side_effects: "The parser's recovery point is used as the insertion position; review that this matches your intent.".into(), output_encoding: None });
        }
        out.push(with_ctx(fd.with_id(), f));
        return;
    }
    if n.is_error() {
        let (l, c) = f.pos(n.start_byte());
        let (el, ec) = f.pos(n.end_byte());
        let snippet: String = node_text(n, &f.text)
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(40)
            .collect();
        let fd = Finding::new("syntax.error", "syntax", Category::Syntax, Severity::High, grammar_confidence(lang), format!("{} syntax error near `{}`", lang.name(), snippet.trim()), &f.path, l, c)
            .end(el, ec)
            .explain(format!("The {} parser could not match this code to any valid construct. Everything inside the highlighted range was skipped during error recovery.", lang.name()))
            .cause("Unexpected token(s).", "Typo, unbalanced brackets/quotes, or syntax from another language/version.")
            .impact("The file fails to compile/load; subsequent errors in the same file may be consequences of this one.")
            .recommend("Check the start of the highlighted range for an unbalanced bracket, a missing operator or an unclosed string.")
            .evidence(Evidence::at("parser", format!("tree-sitter-{} produced an ERROR node spanning lines {}-{}", lang.name().to_lowercase(), l, el), &f.path, l));
        out.push(with_ctx(fd, f));
        return;
    }
    if n.has_error() {
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            collect_errors(ch, f, lang, out);
        }
    }
}

/// Depth-first iterator over all named nodes.
pub fn walk_named<'a>(root: Node<'a>, mut visit: impl FnMut(Node<'a>)) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        visit(n);
        let children: Vec<Node> = n.named_children(&mut cursor).collect();
        for c in children.into_iter().rev() {
            stack.push(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_grammar_loads_and_parses() {
        for &l in Lang::all() {
            let t = parse(l, "x").unwrap_or_else(|| panic!("{:?} failed to parse", l));
            assert!(t.root_node().kind().len() > 0);
        }
    }
    fn errs(name: &str, src: &str) -> Vec<Finding> {
        let f = SourceFile::from_text(name, src, None);
        SyntaxAnalyzer.analyze(&f)
    }
    #[test]
    fn detects_syntax_errors_in_each_language() {
        let cases: &[(&str, &str, u32)] = &[
            ("a.py", "def f(:\n    return 1\n", 1),
            ("a.js", "function f() {\n  let x = ;\n}\n", 2),
            ("a.ts", "let x: number = 1\nfunction (\n", 2),
            (
                "a.java",
                "class A {\n  void f() {\n    int x = 1\n  }\n}\n",
                3,
            ),
            ("a.go", "package main\nfunc main() {\n  x := \n}\n", 3),
            ("a.rs", "fn main() {\n    let x = ;\n}\n", 2),
            ("a.c", "int main() {\n  return 0\n}\n", 2),
            ("a.cs", "class A { void F() { int x = ; } }\n", 1),
            ("a.css", "a { color: red;\n", 1),
            ("a.php", "<?php\nfunction f( {\n}\n", 2),
            ("a.sh", "if [ 1 ]; then\n  echo hi\n", 1),
            ("a.sql", "SELECT * FROM WHERE x = 1;\n", 1),
        ];
        for (name, src, line) in cases {
            let r = errs(name, src);
            assert!(!r.is_empty(), "no error for {}", name);
            assert!(
                r.iter()
                    .any(|f| f.line <= *line + 1 && f.line >= line.saturating_sub(1).max(1)),
                "{} wrong line: {:?}",
                name,
                r.iter().map(|f| (f.line, &f.title)).collect::<Vec<_>>()
            );
        }
    }
    #[test]
    fn clean_code_has_no_syntax_errors() {
        for (name, src) in [
            ("a.py", "def f(a):\n    return a\n"),
            ("a.js", "export const f = (a) => a ?? 1;\n"),
            ("a.go", "package main\nfunc main() {}\n"),
            ("a.rs", "fn main() { println!(\"x\"); }\n"),
            ("a.java", "class A { int f() { return 1; } }\n"),
        ] {
            assert!(errs(name, src).is_empty(), "false positive for {}", name);
        }
    }
}
