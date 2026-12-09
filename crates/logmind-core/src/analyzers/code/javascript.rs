//! JavaScript / TypeScript semantic rules on the tree-sitter AST.

use super::{node_text, parse_file, walk_named};
use crate::analyzers::{with_ctx, Analyzer};
use crate::detect::{FileKind, Lang};
use crate::input::SourceFile;
use crate::model::*;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub struct JsAnalyzer;

impl Analyzer for JsAnalyzer {
    fn id(&self) -> &'static str {
        "javascript"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        matches!(
            f.kind,
            FileKind::Code(Lang::JavaScript | Lang::TypeScript | Lang::Tsx)
        )
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let FileKind::Code(lang) = f.kind else {
            return vec![];
        };
        let Some(tree) = parse_file(lang, f) else {
            return vec![];
        };
        let src = f.text.as_str();
        let mut out = vec![];
        let mut imports: Vec<Node> = vec![];
        let mut ident_counts: HashMap<String, usize> = HashMap::new();
        let mut any_count = 0;

        walk_named(tree.root_node(), |n| match n.kind() {
            "identifier"
            | "type_identifier"
            | "shorthand_property_identifier"
            | "property_identifier"
            | "jsx_identifier"
            | "nested_identifier" => {
                if !inside(n, "import_statement") {
                    *ident_counts
                        .entry(node_text(n, src).to_string())
                        .or_default() += 1;
                }
            }
            "import_clause" => {
                walk_named(n, |m| {
                    if m.kind() == "identifier" {
                        imports.push(m);
                    }
                });
            }
            "binary_expression" => {
                let op = n.child_by_field_name("operator");
                if let Some(op) = op {
                    if matches!(op.kind(), "==" | "!=") {
                        let l = n
                            .child_by_field_name("left")
                            .map(|x| node_text(x, src))
                            .unwrap_or("");
                        let r = n
                            .child_by_field_name("right")
                            .map(|x| node_text(x, src))
                            .unwrap_or("");
                        if l != "null" && r != "null" && l != "undefined" && r != "undefined" {
                            let (ln, c) = f.pos(op.start_byte());
                            let rep = format!("{}=", op.kind());
                            out.push(with_ctx(
                                    Finding::new("js.loose_equality", "javascript", Category::Reliability, Severity::Low, Confidence::Verified, format!("Loose equality `{}`", op.kind()), &f.path, ln, c)
                                        .explain("`==`/`!=` apply type coercion (`'0' == 0`, `'' == 0`, `[] == false` are all true), a frequent source of subtle bugs.")
                                        .recommend(format!("Use `{}`.", rep))
                                        .fix(FixProposal { description: format!("Replace `{}` with `{}`", op.kind(), rep), edits: vec![TextEdit { start: op.start_byte(), end: op.end_byte(), replacement: rep.clone() }], side_effects: "Comparisons that relied on coercion (e.g. string vs number) will now be false.".into(), output_encoding: None }),
                                    f,
                                ));
                        }
                    }
                }
            }
            "debugger_statement" => {
                let (l, c) = f.pos(n.start_byte());
                let (s, e) = f.line_range(l);
                let whole_line = f.line(l).trim().trim_end_matches(';') == "debugger";
                let edit = if whole_line {
                    TextEdit {
                        start: s,
                        end: e,
                        replacement: String::new(),
                    }
                } else {
                    TextEdit {
                        start: n.start_byte(),
                        end: n.end_byte(),
                        replacement: String::new(),
                    }
                };
                out.push(with_ctx(
                    Finding::new(
                        "js.debugger",
                        "javascript",
                        Category::Reliability,
                        Severity::Medium,
                        Confidence::Verified,
                        "`debugger` statement left in code",
                        &f.path,
                        l,
                        c,
                    )
                    .explain(
                        "Pauses execution whenever developer tools are open; it should never ship.",
                    )
                    .recommend("Remove the statement.")
                    .fix(FixProposal {
                        description: "Remove the debugger statement".into(),
                        edits: vec![edit],
                        side_effects: "None.".into(),
                        output_encoding: None,
                    }),
                    f,
                ));
            }
            "object" => {
                let mut seen: HashMap<String, u32> = HashMap::new();
                let mut c = n.walk();
                for p in n.named_children(&mut c) {
                    if p.kind() != "pair" {
                        continue;
                    }
                    let Some(k) = p.child_by_field_name("key") else {
                        continue;
                    };
                    if k.kind() == "computed_property_name" {
                        continue;
                    }
                    let key = node_text(k, src).trim_matches(['"', '\'']).to_string();
                    let (l, col) = f.pos(k.start_byte());
                    if let Some(prev) = seen.insert(key.clone(), l) {
                        out.push(with_ctx(
                            Finding::new(
                                "js.duplicate_key",
                                "javascript",
                                Category::Semantic,
                                Severity::Medium,
                                Confidence::Verified,
                                format!("Duplicate object key `{}` (first on line {})", key, prev),
                                &f.path,
                                l,
                                col,
                            )
                            .explain("The later definition silently overwrites the earlier one.")
                            .recommend("Remove or rename one of the keys."),
                            f,
                        ));
                    }
                }
            }
            "if_statement" | "while_statement" => {
                if let Some(cond) = n.child_by_field_name("condition") {
                    let inner = if cond.kind() == "parenthesized_expression" {
                        cond.named_child(0)
                    } else {
                        Some(cond)
                    };
                    if let Some(i) = inner {
                        if i.kind() == "assignment_expression" {
                            let (l, c) = f.pos(i.start_byte());
                            out.push(with_ctx(Finding::new("js.assign_in_condition", "javascript", Category::Semantic, Severity::Medium, Confidence::High, "Assignment used as a condition", &f.path, l, c).explain("`if (a = b)` assigns instead of comparing; the branch depends on the truthiness of b.").recommend("Use `===` to compare, or wrap in extra parentheses if the assignment is intentional."), f));
                        }
                    }
                }
            }
            "await_expression" => {
                if in_loop_same_function(n) {
                    let (l, c) = f.pos(n.start_byte());
                    out.push(with_ctx(Finding::new("js.await_in_loop", "javascript", Category::Performance, Severity::Low, Confidence::Medium, "`await` inside a loop runs iterations sequentially", &f.path, l, c).explain("Each iteration waits for the previous one. If iterations are independent this multiplies latency by the number of items.").recommend("Collect promises and use `await Promise.all(...)` when the iterations are independent."), f));
                }
            }
            "variable_declaration" => {
                if node_text(n, src).starts_with("var ") {
                    let (l, c) = f.pos(n.start_byte());
                    out.push(Finding::new("js.var", "javascript", Category::Style, Severity::Info, Confidence::Verified, "`var` declaration (function-scoped)", &f.path, l, c).explain("`var` is hoisted and function-scoped, which can cause surprising behaviour in loops and closures.").recommend("Use `let` or `const`."));
                }
            }
            "predefined_type" if node_text(n, src) == "any" => any_count += 1,
            "comment" if node_text(n, src).contains("@ts-ignore") => {
                let (l, c) = f.pos(n.start_byte());
                out.push(with_ctx(Finding::new("ts.ts_ignore", "javascript", Category::Style, Severity::Low, Confidence::Verified, "`@ts-ignore` suppresses a type error", &f.path, l, c).explain("The type checker error on the next line is hidden, not fixed.").recommend("Fix the type error, or use `@ts-expect-error` with a reason so it is flagged once the error disappears."), f));
            }
            _ => {}
        });

        let mut seen = HashSet::new();
        for imp in imports {
            let name = node_text(imp, src);
            if !seen.insert(name.to_string()) || ident_counts.get(name).copied().unwrap_or(0) > 0 {
                continue;
            }
            if src.matches(name).count() > 1 && lang == Lang::Tsx {
                continue; // JSX pragma / usage in text we did not model
            }
            let (l, c) = f.pos(imp.start_byte());
            out.push(with_ctx(
                Finding::new(
                    "js.unused_import",
                    "javascript",
                    Category::Style,
                    Severity::Low,
                    Confidence::High,
                    format!("`{}` is imported but never used", name),
                    &f.path,
                    l,
                    c,
                )
                .explain(
                    "The imported binding is never referenced. It adds bundle size and load time.",
                )
                .recommend("Remove the import specifier."),
                f,
            ));
        }
        if any_count > 0 {
            out.push(
                Finding::new(
                    "ts.any",
                    "javascript",
                    Category::Style,
                    Severity::Info,
                    Confidence::Verified,
                    format!("`any` type used {} time(s)", any_count),
                    &f.path,
                    1,
                    1,
                )
                .explain("`any` disables type checking for the affected values.")
                .recommend("Prefer `unknown` or a precise type."),
            );
        }
        out
    }
}

fn inside(mut n: Node, kind: &str) -> bool {
    while let Some(p) = n.parent() {
        if p.kind() == kind {
            return true;
        }
        n = p;
    }
    false
}

fn in_loop_same_function(mut n: Node) -> bool {
    while let Some(p) = n.parent() {
        match p.kind() {
            "for_statement" | "for_in_statement" | "while_statement" | "do_statement" => {
                return true;
            }
            "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "function" => return false,
            _ => {}
        }
        n = p;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(name: &str, src: &str) -> Vec<Finding> {
        JsAnalyzer.analyze(&SourceFile::from_text(name, src, None))
    }
    #[test]
    fn detects_rules() {
        let r = run("a.js", "import fs from 'fs';\nimport { a, b } from './x';\nconst o = { k: 1, k: 2 };\nif (x = 2) { debugger; }\nif (a == 1 && y != null) {}\nasync function g(items){ for (const i of items) { await i(); } }\n");
        let ids: Vec<_> = r.iter().map(|f| f.rule_id.as_str()).collect();
        for want in [
            "js.unused_import",
            "js.duplicate_key",
            "js.assign_in_condition",
            "js.debugger",
            "js.loose_equality",
            "js.await_in_loop",
        ] {
            assert!(ids.contains(&want), "missing {} in {:?}", want, ids);
        }
        assert_eq!(
            r.iter().filter(|f| f.rule_id == "js.unused_import").count(),
            2
        ); // fs and b
        assert_eq!(
            r.iter()
                .filter(|f| f.rule_id == "js.loose_equality")
                .count(),
            1
        ); // != null is idiomatic
    }
    #[test]
    fn clean_ts_is_clean() {
        let r = run("a.ts", "import { readFile } from 'fs';\nexport async function f(p: string): Promise<string> {\n  const s = await readFile(p, 'utf8');\n  return s === '' ? 'x' : s;\n}\n");
        assert!(
            r.is_empty(),
            "{:?}",
            r.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
    }
}
