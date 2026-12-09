//! Python semantic rules on the tree-sitter AST: undefined names (with typo suggestions),
//! unused imports, bare except, mutable defaults, `== None`, always-true asserts.

use super::{node_text, parse_file, walk_named};
use crate::analyzers::{with_ctx, Analyzer};
use crate::detect::{FileKind, Lang};
use crate::input::SourceFile;
use crate::model::*;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub const BUILTINS: &[&str] = &[
    "abs",
    "aiter",
    "all",
    "anext",
    "any",
    "ascii",
    "bin",
    "bool",
    "breakpoint",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "classmethod",
    "compile",
    "complex",
    "copyright",
    "credits",
    "delattr",
    "dict",
    "dir",
    "divmod",
    "enumerate",
    "eval",
    "exec",
    "exit",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "globals",
    "hasattr",
    "hash",
    "help",
    "hex",
    "id",
    "input",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "license",
    "list",
    "locals",
    "map",
    "max",
    "memoryview",
    "min",
    "next",
    "object",
    "oct",
    "open",
    "ord",
    "pow",
    "print",
    "property",
    "quit",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "setattr",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "vars",
    "zip",
    "__import__",
    "__name__",
    "__file__",
    "__doc__",
    "__spec__",
    "__loader__",
    "__package__",
    "__builtins__",
    "__debug__",
    "__annotations__",
    "__dict__",
    "__class__",
    "__path__",
    "__all__",
    "__version__",
    "self",
    "cls",
    "NotImplemented",
    "Ellipsis",
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BaseExceptionGroup",
    "BlockingIOError",
    "BrokenPipeError",
    "BufferError",
    "BytesWarning",
    "ChildProcessError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "EncodingWarning",
    "EnvironmentError",
    "Exception",
    "ExceptionGroup",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "FutureWarning",
    "GeneratorExit",
    "IOError",
    "ImportError",
    "ImportWarning",
    "IndentationError",
    "IndexError",
    "InterruptedError",
    "IsADirectoryError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "NotADirectoryError",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PendingDeprecationWarning",
    "PermissionError",
    "ProcessLookupError",
    "RecursionError",
    "ReferenceError",
    "ResourceWarning",
    "RuntimeError",
    "RuntimeWarning",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SyntaxWarning",
    "SystemError",
    "SystemExit",
    "TabError",
    "TimeoutError",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UnicodeWarning",
    "UserWarning",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
    "WindowsError",
    "reveal_type",
    "__builtins__",
];

pub struct PythonAnalyzer;

impl Analyzer for PythonAnalyzer {
    fn id(&self) -> &'static str {
        "python"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Code(Lang::Python)
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let Some(tree) = parse_file(Lang::Python, f) else {
            return vec![];
        };
        let root = tree.root_node();
        let src = f.text.as_str();
        let mut out = vec![];
        let mut defined: HashSet<String> = HashSet::new();
        let mut imports: Vec<(String, Node, Node)> = vec![]; // (bound name, name node, statement)
        let mut star_import = false;
        let mut idents: Vec<Node> = vec![];
        let mut string_text = String::new();

        walk_named(root, |n| match n.kind() {
            "identifier" => idents.push(n),
            "string" => {
                string_text.push_str(node_text(n, src));
                string_text.push('\n');
            }
            "wildcard_import" => star_import = true,
            "import_statement" | "import_from_statement" => {
                let mut c = n.walk();
                for ch in n.children_by_field_name("name", &mut c) {
                    let (bound, node) = match ch.kind() {
                        "aliased_import" => match ch.child_by_field_name("alias") {
                            Some(a) => (node_text(a, src).to_string(), a),
                            None => continue,
                        },
                        "dotted_name" => {
                            let first = ch.named_child(0).unwrap_or(ch);
                            let name = if n.kind() == "import_statement" {
                                node_text(first, src)
                            } else {
                                node_text(ch, src)
                            };
                            (name.to_string(), first)
                        }
                        _ => continue,
                    };
                    defined.insert(bound.clone());
                    imports.push((bound, node, n));
                }
            }
            "function_definition" | "class_definition" => {
                if let Some(nm) = n.child_by_field_name("name") {
                    defined.insert(node_text(nm, src).into());
                }
            }
            "parameters" | "lambda_parameters" => {
                let mut c = n.walk();
                for p in n.named_children(&mut c) {
                    bind_param(p, src, &mut defined);
                }
            }
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                if let Some(l) = n.child_by_field_name("left") {
                    bind_targets(l, src, &mut defined);
                }
            }
            "named_expression" => {
                if let Some(nm) = n.child_by_field_name("name") {
                    defined.insert(node_text(nm, src).into());
                }
            }
            "as_pattern" => {
                if let Some(a) = n.child_by_field_name("alias") {
                    bind_targets(a, src, &mut defined);
                }
            }
            "global_statement"
            | "nonlocal_statement"
            | "case_clause"
            | "case_pattern"
            | "type_alias_statement"
            | "type_parameter" => bind_targets(n, src, &mut defined),
            "except_clause" => check_bare_except(n, f, &mut out),
            "default_parameter" | "typed_default_parameter" => {
                check_mutable_default(n, f, &mut out)
            }
            "comparison_operator" => check_none_compare(n, f, &mut out),
            "assert_statement" => {
                if let Some(c) = n.named_child(0) {
                    if c.kind() == "tuple" && c.named_child_count() > 0 {
                        let (l, col) = f.pos(n.start_byte());
                        out.push(with_ctx(Finding::new("py.assert_tuple", "python", Category::Semantic, Severity::High, Confidence::Verified, "assert on a tuple is always true", &f.path, l, col).explain("`assert (cond, \"msg\")` asserts a non-empty tuple, which is always truthy, so the check never fails.").cause("Parentheses around the condition and the message.", "Confusion with function-call syntax.").impact("The safety check is silently disabled.").recommend("Write `assert cond, \"msg\"` without parentheses."), f));
                    }
                }
            }
            _ => {}
        });

        let builtins: HashSet<&str> = BUILTINS.iter().copied().collect();
        let dynamic = src.contains("globals()")
            || src.contains("locals()")
            || src.contains("__getattr__")
            || src.contains("exec(");

        // Undefined names
        if !star_import && !dynamic {
            let mut undefined: HashMap<String, Vec<Node>> = HashMap::new();
            for &n in &idents {
                let name = node_text(n, src);
                if defined.contains(name) || builtins.contains(name) || !is_load_context(n) {
                    continue;
                }
                undefined.entry(name.to_string()).or_default().push(n);
            }
            let mut names: Vec<_> = undefined.into_iter().collect();
            names.sort_by_key(|(_, v)| v[0].start_byte());
            let candidates: Vec<&str> = defined
                .iter()
                .map(|s| s.as_str())
                .chain(builtins.iter().copied())
                .collect();
            for (name, uses) in names.into_iter().take(100) {
                let first = uses[0];
                let (l, c) = f.pos(first.start_byte());
                let suggestion = closest(&name, &candidates);
                let mut fd = Finding::new("py.undefined_name", "python", Category::Semantic, Severity::High, Confidence::High, format!("Undefined name `{}`", name), &f.path, l, c)
                    .end(l, c + name.chars().count() as u32)
                    .explain(format!("`{}` is used but never assigned, imported, defined or provided as a builtin anywhere in this file. Executing this line raises NameError.", name))
                    .cause(format!("No binding for `{}`.", name), match &suggestion { Some(s) => format!("Probable typo of `{}`.", s), None => "Missing import or definition.".into() })
                    .impact("NameError at runtime when this code path executes.")
                    .recommend(match &suggestion { Some(s) => format!("Did you mean `{}`?", s), None => format!("Import or define `{}` before use.", name) });
                for u in uses.iter().skip(1).take(5) {
                    let (ul, _) = f.pos(u.start_byte());
                    fd = fd.evidence(Evidence::at(
                        "also_used",
                        format!("also used on line {}", ul),
                        &f.path,
                        ul,
                    ));
                }
                if let Some(s) = suggestion {
                    fd = fd.fix(FixProposal { description: format!("Rename `{}` to `{}` ({} occurrence(s))", name, s, uses.len()), edits: uses.iter().map(|u| TextEdit { start: u.start_byte(), end: u.end_byte(), replacement: s.clone() }).collect(), side_effects: "Behaviour changes only if the intended name differs from the suggestion.".into(), output_encoding: None });
                }
                out.push(with_ctx(fd.with_id(), f));
            }
        }

        // Unused imports
        let is_init = f.path.ends_with("__init__.py");
        if !is_init && !src.contains("__all__") {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for &n in &idents {
                if !in_import(n) {
                    *counts.entry(node_text(n, src)).or_default() += 1;
                }
            }
            let mut seen = HashSet::new();
            for (name, node, stmt) in &imports {
                if counts.get(name.as_str()).copied().unwrap_or(0) > 0
                    || string_text.contains(name.as_str())
                    || name == "__future__"
                    || stmt_is_future(*stmt, src)
                    || !seen.insert(name.clone())
                {
                    continue;
                }
                let (l, c) = f.pos(node.start_byte());
                let mut fd = Finding::new("py.unused_import", "python", Category::Style, Severity::Low, Confidence::High, format!("`{}` is imported but never used", name), &f.path, l, c).explain("The imported name is never referenced in this file. Unused imports slow start-up and can hide circular-import problems.").recommend("Remove the import.");
                let names_in_stmt = {
                    let mut cc = stmt.walk();
                    stmt.children_by_field_name("name", &mut cc).count()
                };
                if names_in_stmt == 1 && stmt.start_position().row == stmt.end_position().row {
                    let (s, e) = f.line_range(l);
                    fd = fd.fix(FixProposal { description: "Delete the import line".into(), edits: vec![TextEdit { start: s, end: e, replacement: String::new() }], side_effects: "If the module is imported for its side effects (registration, monkey-patching), removing it changes behaviour.".into(), output_encoding: None });
                }
                out.push(with_ctx(fd, f));
            }
        }
        out
    }
}

fn stmt_is_future(stmt: Node, src: &str) -> bool {
    node_text(stmt, src).starts_with("from __future__")
}

fn in_import(mut n: Node) -> bool {
    while let Some(p) = n.parent() {
        if matches!(p.kind(), "import_statement" | "import_from_statement") {
            return true;
        }
        n = p;
    }
    false
}

/// True when the identifier is read (not an attribute name, keyword name, or import component).
fn is_load_context(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "attribute" => p
            .child_by_field_name("attribute")
            .map(|a| a.id() != n.id())
            .unwrap_or(true),
        "keyword_argument" => p
            .child_by_field_name("name")
            .map(|a| a.id() != n.id())
            .unwrap_or(true),
        "dotted_name"
        | "aliased_import"
        | "import_statement"
        | "import_from_statement"
        | "global_statement"
        | "nonlocal_statement" => false,
        "function_definition" | "class_definition" => p
            .child_by_field_name("name")
            .map(|a| a.id() != n.id())
            .unwrap_or(true),
        _ => !in_import(n),
    }
}

fn bind_param(p: Node, src: &str, defined: &mut HashSet<String>) {
    match p.kind() {
        "identifier" => {
            defined.insert(node_text(p, src).into());
        }
        "default_parameter" | "typed_default_parameter" => {
            if let Some(n) = p.child_by_field_name("name") {
                defined.insert(node_text(n, src).into());
            }
        }
        "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" | "tuple_pattern" => {
            let mut c = p.walk();
            for ch in p.named_children(&mut c) {
                if ch.kind() == "identifier" {
                    defined.insert(node_text(ch, src).into());
                    if p.kind() == "typed_parameter" {
                        break;
                    }
                } else if matches!(ch.kind(), "list_splat_pattern" | "dictionary_splat_pattern") {
                    bind_param(ch, src, defined);
                }
            }
        }
        _ => {}
    }
}

fn bind_targets(n: Node, src: &str, defined: &mut HashSet<String>) {
    if n.kind() == "identifier" {
        defined.insert(node_text(n, src).into());
        return;
    }
    if matches!(n.kind(), "attribute" | "subscript") {
        return;
    }
    let mut c = n.walk();
    let ch: Vec<Node> = n.named_children(&mut c).collect();
    for x in ch {
        bind_targets(x, src, defined);
    }
}

fn check_bare_except(n: Node, f: &SourceFile, out: &mut Vec<Finding>) {
    let named: Vec<Node> = {
        let mut c = n.walk();
        n.named_children(&mut c).collect()
    };
    if named.len() == 1 && named[0].kind() == "block" {
        let (l, c) = f.pos(n.start_byte());
        let at = n.start_byte() + "except".len();
        out.push(with_ctx(
            Finding::new("py.bare_except", "python", Category::Reliability, Severity::Medium, Confidence::Verified, "Bare `except:` catches every exception", &f.path, l, c)
                .explain("A bare `except:` also catches KeyboardInterrupt and SystemExit and hides programming errors such as NameError, making failures silent and the program hard to stop.")
                .cause("No exception type specified.", "Overly broad error handling.")
                .impact("Real errors are swallowed; root causes disappear from logs.")
                .recommend("Catch the specific exception, or at least `except Exception:`.")
                .fix(FixProposal { description: "Change to `except Exception:`".into(), edits: vec![TextEdit { start: at, end: at, replacement: " Exception".into() }], side_effects: "KeyboardInterrupt and SystemExit will now propagate (usually the desired behaviour).".into(), output_encoding: None }),
            f,
        ));
    }
}

fn check_mutable_default(n: Node, f: &SourceFile, out: &mut Vec<Finding>) {
    let Some(v) = n.child_by_field_name("value") else {
        return;
    };
    let mutable = matches!(
        v.kind(),
        "list" | "dictionary" | "set" | "list_comprehension" | "dictionary_comprehension"
    ) || (v.kind() == "call"
        && matches!(
            v.child_by_field_name("function")
                .map(|x| node_text(x, &f.text)),
            Some("list" | "dict" | "set")
        ));
    if mutable {
        let (l, c) = f.pos(v.start_byte());
        out.push(with_ctx(
            Finding::new("py.mutable_default", "python", Category::Reliability, Severity::Medium, Confidence::Verified, "Mutable default argument", &f.path, l, c)
                .explain("Default values are evaluated once, when the function is defined. Every call that relies on the default shares and mutates the same object.")
                .cause("Mutable object used as a default value.", "Python evaluates defaults at definition time.")
                .impact("State leaks between calls, producing order-dependent bugs.")
                .recommend("Use `None` as the default and create the object inside the function."),
            f,
        ));
    }
}

fn check_none_compare(n: Node, f: &SourceFile, out: &mut Vec<Finding>) {
    let mut c = n.walk();
    let kids: Vec<Node> = n.children(&mut c).collect();
    if !kids.iter().any(|k| k.kind() == "none") {
        return;
    }
    for k in kids {
        if k.kind() == "==" || k.kind() == "!=" {
            let (l, col) = f.pos(k.start_byte());
            let rep = if k.kind() == "==" { "is" } else { "is not" };
            out.push(with_ctx(
                Finding::new("py.none_equality", "python", Category::Style, Severity::Low, Confidence::Verified, format!("Comparison to None with `{}`", k.kind()), &f.path, l, col)
                    .explain("`== None` calls `__eq__`, which classes (e.g. NumPy arrays, ORMs) may override. PEP 8 requires identity comparison.")
                    .recommend(format!("Use `{}`.", rep))
                    .fix(FixProposal { description: format!("Replace `{}` with `{}`", k.kind(), rep), edits: vec![TextEdit { start: k.start_byte(), end: k.end_byte(), replacement: rep.into() }], side_effects: "Differs only for objects with a custom __eq__ that equals None.".into(), output_encoding: None }),
                f,
            ));
        }
    }
}

/// Closest candidate by Levenshtein distance (≤ 2, and less than half the length).
pub fn closest(name: &str, cands: &[&str]) -> Option<String> {
    let mut best: Option<(usize, &str)> = None;
    for &c in cands {
        if c == name || c.len().abs_diff(name.len()) > 2 {
            continue;
        }
        let d = levenshtein(name, c);
        if d <= 2 && d * 2 < name.len() && best.map(|b| d < b.0).unwrap_or(true) {
            best = Some((d, c));
        }
    }
    best.map(|b| b.1.to_string())
}

pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            cur[j] = (prev[j] + 1)
                .min(cur[j - 1] + 1)
                .min(prev[j - 1] + if a[i - 1] == b[j - 1] { 0 } else { 1 });
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(src: &str) -> Vec<Finding> {
        PythonAnalyzer.analyze(&SourceFile::from_text("m.py", src, None))
    }
    fn ids(v: &[Finding]) -> Vec<&str> {
        v.iter().map(|f| f.rule_id.as_str()).collect()
    }
    #[test]
    fn undefined_name_with_typo_fix() {
        let r = run("def greet(name):\n    pritn(name)\n");
        assert_eq!(ids(&r), vec!["py.undefined_name"]);
        assert_eq!(r[0].line, 2);
        assert!(r[0].recommended_fix.contains("print"));
        assert!(r[0].fix.is_some());
    }
    #[test]
    fn no_false_positives_on_common_constructs() {
        let src = r#"
import os, sys as system
from collections import defaultdict as dd
from typing import Optional
class A(object):
    x: int = 1
    def m(self, a, b=2, *args, c: int = 3, **kw):
        y = [i * 2 for i in range(a)]
        with open(os.devnull) as fh, open("x") as (g):
            pass
        try:
            pass
        except ValueError as err:
            print(err)
        if (n := len(y)) > 1:
            return lambda q, r=1: q + r + n
        for k, v in kw.items():
            print(k, v, system.argv, dd, args, b, c, fh, g)
        global G
        G = 1
        match a:
            case [first, *rest]:
                print(first, rest)
        return Optional
"#;
        let r = run(src);
        assert!(
            r.is_empty(),
            "{:?}",
            r.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
    }
    #[test]
    fn other_rules() {
        let r = run("import json\ndef f(a=[]):\n    try:\n        assert (a, 'x')\n    except:\n        pass\n    return a == None\n");
        let i = ids(&r);
        for want in [
            "py.unused_import",
            "py.mutable_default",
            "py.bare_except",
            "py.none_equality",
            "py.assert_tuple",
        ] {
            assert!(i.contains(&want), "missing {} in {:?}", want, i);
        }
    }
    #[test]
    fn star_import_disables_undefined_check() {
        assert!(run("from os.path import *\nprint(join('a'))\n").is_empty());
    }
}
