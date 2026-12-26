//! Structured data & configuration analyzers: JSON, YAML, TOML, XML, INI, CSV, .env

use super::{with_ctx, Analyzer};
use crate::detect::FileKind;
use crate::input::SourceFile;
use crate::model::*;
use std::collections::{HashMap, HashSet};

fn syntax(
    rule: &str,
    analyzer: &str,
    title: String,
    file: &SourceFile,
    line: u32,
    col: u32,
) -> Finding {
    with_ctx(
        Finding::new(
            rule,
            analyzer,
            Category::Syntax,
            Severity::High,
            Confidence::Verified,
            title,
            &file.path,
            line.max(1),
            col.max(1),
        ),
        file,
    )
}

// ───────────────────────────────── JSON ─────────────────────────────────

pub struct JsonAnalyzer;

impl Analyzer for JsonAnalyzer {
    fn id(&self) -> &'static str {
        "json"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Json
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let mut out = vec![];
        if f.text.trim().is_empty() {
            out.push(syntax("json.empty", "json", "Empty JSON document".into(), f, 1, 1).explain("The file contains no JSON value. A JSON document must contain exactly one value (object, array, string, number, boolean or null).").impact("Any consumer calling a JSON parser on this file will fail.").recommend("Add a value such as {} or remove the file."));
            return out;
        }
        use super::json_doctor::{self, Dialect};
        let dialect = json_doctor::dialect_for(&f.path);
        let lenient = dialect != Dialect::Strict;
        let text = if lenient {
            strip_json_comments(&f.text)
        } else {
            f.text.clone()
        };
        // Only success or the error is needed: drop the parsed tree at once (peak memory).
        let strict = serde_json::from_str::<serde_json::Value>(&text).map(|_| ());
        if let Err(e) = &strict {
            if e.to_string().contains("recursion limit") {
                let (line, col) = (e.line() as u32, e.column() as u32);
                out.push(syntax("json.too_deep", "json", "JSON nesting is too deep (> 128 levels)".into(), f, line, col)
                    .cat(Category::Security)
                    .explain("Extremely deep nesting is rejected to prevent stack exhaustion; it is typical of malformed or hostile input.")
                    .impact("Parsers with recursion limits (serde_json, System.Text.Json default 64, Python's json at ~1000) reject or crash on the document.")
                    .recommend("Flatten the structure; if the file comes from an untrusted source, treat it as hostile."));
                return out;
            }
        }
        let dx = json_doctor::diagnose(&f.text);
        let mut diags = dx.diags;
        if !dx.comments.is_empty() && !lenient {
            let (cs, ce) = dx.comments[0];
            let edits: Vec<TextEdit> = dx
                .comments
                .iter()
                .map(|&(s, e)| {
                    // Remove the whole line when the comment is the only thing on it.
                    let ls = f.text[..s].rfind('\n').map(|x| x + 1).unwrap_or(0);
                    let le = f.text[e..]
                        .find('\n')
                        .map(|x| e + x + 1)
                        .unwrap_or(f.text.len());
                    if f.text[ls..s].trim().is_empty() && f.text[e..le].trim().is_empty() {
                        TextEdit {
                            start: ls,
                            end: le,
                            replacement: String::new(),
                        }
                    } else {
                        TextEdit {
                            start: s,
                            end: e,
                            replacement: String::new(),
                        }
                    }
                })
                .collect();
            let mut d = json_doctor_diag(
                "json.comment",
                format!(
                    "Comments are not allowed in JSON ({} comment(s))",
                    dx.comments.len()
                ),
                cs,
                ce,
            );
            d.explanation = "Standard JSON has no comment syntax. // and /* */ comments are accepted only by JSONC consumers (VS Code settings, tsconfig, .NET appsettings). npm, Python's json, Node's JSON.parse, PowerShell 5.1 ConvertFrom-Json and most web APIs reject the file.".into();
            d.cause = "Comments were added to document the configuration, or the file was copied from a JSONC file.".into();
            d.fix_text = "Remove the comments, or keep them by renaming the file to .jsonc if (and only if) its consumer supports JSONC.".into();
            d.steps = vec!["Check which program reads this file and whether it supports comments.".into(), "If it does not, apply the fix to remove the comments (move important notes to a README).".into(), "If it does (e.g. a VS Code or .NET file under a non-standard name), keep them and rename the file to .jsonc.".into()];
            d.fix_description = "Remove all comments".into();
            d.edits = edits;
            d.side_effects = "The comment text is deleted. Copy it elsewhere first if it documents important settings.".into();
            diags.push(d);
            diags.sort_by_key(|d| d.start);
        }
        for d in diags.iter_mut() {
            if lenient && d.rule == "json.trailing_comma" {
                d.tolerated = true;
                d.explanation = format!("{} This file's consumer ({}) tolerates trailing commas, but other tools that read the same file (formatters, linters, deployment scripts, other languages) may not.", d.explanation, if dialect == Dialect::DotNet { ".NET configuration" } else { "a JSONC reader" });
            }
        }
        let fatal: Vec<&json_doctor::Diag> = diags
            .iter()
            .filter(|d| !d.tolerated && d.rule != "json.windows_path_escape_trap")
            .collect();
        // The diagnosis closest before serde's error position is the one the parser actually hit.
        let err_off = strict
            .as_ref()
            .err()
            .map(|e| f.offset(e.line() as u32, e.column() as u32));
        let verified_start = err_off.and_then(|eo| {
            fatal
                .iter()
                .filter(|d| d.start <= eo)
                .map(|d| d.start)
                .max()
        });
        let matched = verified_start.is_some();
        for d in &diags {
            let (l, c) = f.pos(d.start);
            let (el, ec) = f.pos(d.end);
            let verified = Some(d.start) == verified_start
                && !d.tolerated
                && d.rule != "json.windows_path_escape_trap";
            let (sev, conf, cat) = if d.tolerated {
                (Severity::Low, Confidence::Verified, Category::Style)
            } else if d.rule == "json.windows_path_escape_trap" {
                (Severity::High, Confidence::High, Category::Configuration)
            } else if strict.is_ok() && !lenient {
                (Severity::Medium, Confidence::High, Category::Syntax)
            } else {
                (
                    Severity::High,
                    if verified {
                        Confidence::Verified
                    } else {
                        Confidence::High
                    },
                    Category::Syntax,
                )
            };
            let mut fd = Finding::new(d.rule, "json", cat, sev, conf, d.title.clone(), &f.path, l, c)
                .end(el, ec)
                .explain(d.explanation.clone())
                .cause(d.cause.clone(), if d.rule.starts_with("json.windows_path") { "Backslash is the escape character in JSON." } else { "The document does not follow the JSON grammar (RFC 8259)." })
                .impact(if d.tolerated { "Works with the primary consumer; breaks tools that read the file as strict JSON." } else if d.rule == "json.windows_path_escape_trap" { "The program reads a different path than the one written and fails with \"file not found\" or writes to the wrong place." } else { "Any program loading this file fails at startup or silently falls back to defaults." })
                .recommend(d.fix_text.clone())
                .steps(d.steps.clone());
            if !d.edits.is_empty() {
                fd = fd.fix(FixProposal::new(
                    d.fix_description.clone(),
                    d.edits.clone(),
                    d.side_effects.clone(),
                ));
            }
            if !verified
                && !d.tolerated
                && d.rule != "json.windows_path_escape_trap"
                && strict.is_err()
            {
                fd = fd.evidence(Evidence::new("tolerant_scan", "Found by LogMind's error-tolerant scan after the parser's first error; confirm after fixing earlier problems."));
            }
            out.push(with_ctx(fd.with_id(), f));
        }
        match &strict {
            Ok(_) => out.extend(json_duplicate_keys(f, &text)),
            Err(e) if !matched || fatal.is_empty() => {
                let (line, col) = (e.line() as u32, e.column() as u32);
                let msg = e.to_string();
                if !(lenient && fatal.is_empty() && !diags.is_empty()) {
                    out.push(syntax("json.parse", "json", format!("Invalid JSON: {}", strip_pos(&msg)), f, line, col)
                        .evidence(Evidence::at("parser", msg.clone(), &f.path, line))
                        .explain("The JSON parser stopped at this position. Everything after it was not read, so later errors may be hidden until this one is fixed.")
                        .cause(strip_pos(&msg), "The document does not follow the JSON grammar (RFC 8259).")
                        .impact("Applications loading this file will fail at startup or fall back to defaults.")
                        .recommend("Correct the syntax at the indicated position.")
                        .steps(["Open the file at the indicated line and column.", "Look at the character just before the position: a missing comma, quote or bracket there is the usual cause.", "Re-run LogMind after each change; later errors only become visible once earlier ones are fixed."]));
                }
            }
            Err(_) => {}
        }
        // Tolerated problems (trailing commas in .NET/JSONC) are included too, so the combined
        // repair produces strict JSON that every tool can read.
        let fixable: Vec<&json_doctor::Diag> =
            diags.iter().filter(|d| !d.edits.is_empty()).collect();
        if fixable.len() >= 2 {
            let owned: Vec<json_doctor::Diag> = fixable.iter().map(|d| (*d).clone()).collect();
            let edits = json_doctor::combined_edits(&owned);
            out.push(Finding::new("json.repair_all", "json", Category::Syntax, Severity::Info, Confidence::High, format!("Repair all {} fixable JSON problems at once", fixable.len()), &f.path, 1, 1)
                .explain("Combines every proposed JSON repair in this file into one change. Review the diff: the pre-apply verification re-parses the result and shows whether the document becomes valid.")
                .recommend("Review and apply the combined repair, or fix the problems one by one.")
                .steps(["Open the fix review and read the whole diff.", "Apply it only if every change matches what the file is meant to contain.", "Re-run the program that reads this file."])
                .fix(FixProposal::new(format!("Apply {} repairs", fixable.len()), edits, "Every individual side effect listed on the separate findings applies.")));
        }
        out
    }
}

/// Conservative estimate of YAML nesting (indentation, block indicators and flow brackets):
/// Some((depth, line)) when it exceeds `limit`.
fn yaml_too_deep(text: &str, limit: usize) -> Option<(usize, u32)> {
    let mut flow = 0usize;
    for (i, line) in text.lines().enumerate() {
        let indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        let rest = &line[line.len() - line.trim_start().len()..];
        let mut block = 0usize;
        let mut r = rest;
        while let Some(x) = r.strip_prefix("- ").or_else(|| r.strip_prefix("? ")) {
            block += 1;
            r = x.trim_start();
        }
        block += line.matches(": ").count();
        for c in line.chars() {
            match c {
                '[' | '{' => flow += 1,
                ']' | '}' => flow = flow.saturating_sub(1),
                _ => {}
            }
        }
        let d = indent / 2 + block + flow;
        if d > limit {
            return Some((d, i as u32 + 1));
        }
    }
    None
}

fn json_doctor_diag(
    rule: &'static str,
    title: String,
    s: usize,
    e: usize,
) -> super::json_doctor::Diag {
    super::json_doctor::Diag {
        rule,
        title,
        start: s,
        end: e,
        explanation: String::new(),
        cause: String::new(),
        fix_text: String::new(),
        steps: vec![],
        edits: vec![],
        fix_description: String::new(),
        side_effects: String::new(),
        tolerated: false,
    }
}

fn strip_pos(msg: &str) -> String {
    match msg.find(" at line ") {
        Some(i) => msg[..i].to_string(),
        None => msg.to_string(),
    }
}

pub(crate) fn strip_json_comments(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_str = true;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            out.extend_from_slice(b"  ");
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Detect duplicate keys in objects (serde_json silently keeps the last one).
fn json_duplicate_keys(f: &SourceFile, text: &str) -> Vec<Finding> {
    let b = text.as_bytes();
    let mut out = vec![];
    // Stack of (is_object, keys seen, expecting_key)
    let mut stack: Vec<(bool, HashSet<String>, bool)> = vec![];
    let mut i = 0;
    while i < b.len() && out.len() < 200 {
        match b[i] {
            b'{' => stack.push((true, HashSet::new(), true)),
            b'[' => stack.push((false, HashSet::new(), false)),
            b'}' | b']' => {
                stack.pop();
            }
            b',' => {
                if let Some(top) = stack.last_mut() {
                    if top.0 {
                        top.2 = true;
                    }
                }
            }
            b':' => {
                if let Some(top) = stack.last_mut() {
                    top.2 = false;
                }
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut s = Vec::new();
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        s.push(b[i]);
                        i += 1;
                    }
                    if i < b.len() {
                        s.push(b[i]);
                    }
                    i += 1;
                }
                if let Some(top) = stack.last_mut() {
                    if top.0 && top.2 {
                        let key = String::from_utf8_lossy(&s).into_owned();
                        if !top.1.insert(key.clone()) {
                            let (l, c) = f.pos(start);
                            out.push(with_ctx(
                                Finding::new("json.duplicate_key", "json", Category::Data, Severity::Medium, Confidence::Verified, format!("Duplicate key \"{}\"", key), &f.path, l, c)
                                    .explain("The same key appears twice in one object. Most parsers silently keep only the last value, so the first definition is ignored.")
                                    .cause("Key defined more than once in the same object.", "Usually a merge or copy/paste error.")
                                    .impact("Configuration values may not be what the author expects; behaviour differs between parsers.")
                                    .recommend("Keep a single definition of the key and remove the other."),
                                f,
                            ));
                        }
                        top.2 = false;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

// ───────────────────────────────── YAML ─────────────────────────────────

pub struct YamlAnalyzer;

/// Plain-language explanation of the most common YAML parser messages.
fn yaml_hint(info: &str, f: &SourceFile, line: u32) -> (String, Vec<String>) {
    let i = info.to_ascii_lowercase();
    let prev = if line > 1 { f.line(line - 1) } else { "" };
    let cur = f.line(line);
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    if i.contains("mapping values are not allowed") {
        return ("A value contains \": \" (colon followed by a space) — e.g. a Windows path, a URL with a port or a sentence — so YAML reads it as a new key.".into(), v(&["Put the whole value in quotes: key: \"text: with colon\" (use single quotes for Windows paths: 'C:\\Program Files\\App').", "If the line was meant to be a nested key, indent it under its parent with spaces."]));
    }
    if i.contains("did not find expected key")
        || i.contains("did not find expected '-'")
        || i.contains("while parsing a block mapping")
    {
        return ("The indentation of this line does not match its siblings, or a previous line has an unclosed quote/bracket.".into(), v(&["Align the line with the other keys of the same level using spaces only.", "Check the previous lines for a quote or [ { that is not closed."]));
    }
    if i.contains("found character that cannot start any token") {
        let c = cur.trim_start().chars().next().unwrap_or(' ');
        return (format!("A value starts with a character YAML reserves ({}). @ and ` are reserved, % starts a directive, and a tab is never allowed as indentation.", c.escape_default()), v(&["Quote the value: key: \"@value\".", "Replace tab indentation with spaces."]));
    }
    if i.contains("unknown escape") || i.contains("found unknown escape character") {
        return ("A double-quoted string contains a backslash that is not a valid escape — usually a Windows path such as \"C:\\Users\\new\".".into(), v(&["Use single quotes for Windows paths: 'C:\\Users\\new' (no escaping inside single quotes).", "Or write the path with forward slashes: C:/Users/new — Windows accepts them."]));
    }
    if i.contains("did not find expected node content")
        || i.contains("block sequence entries are not allowed")
    {
        return ("A list item (- ) is placed where a value was expected, typically on the same line as a key or mis-indented.".into(), v(&["Put list items on their own lines, indented under the key.", "Check that the key above ends with a colon."]));
    }
    if i.contains("end of the stream")
        || i.contains("unexpected end")
        || i.contains("found unexpected end")
    {
        return (
            "The file ends while a quote, [ or { is still open.".into(),
            v(&["Find the opening quote/bracket near the reported line and close it."]),
        );
    }
    if prev.trim_end().ends_with(':') && !cur.starts_with(' ') && !cur.trim().is_empty() {
        return (
            "The line after a key ending in ':' is not indented.".into(),
            v(&["Indent the nested content with two spaces."]),
        );
    }
    (
        String::new(),
        v(&[
            "Fix indentation/quoting at the indicated position.",
            "Validate again; YAML reports only the first error.",
        ]),
    )
}

impl Analyzer for YamlAnalyzer {
    fn id(&self) -> &'static str {
        "yaml"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Yaml
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let mut out = vec![];
        // Tabs in indentation are illegal in YAML.
        let mut tab_edits = vec![];
        let mut first_tab = None;
        for l in 1..=f.line_count() {
            let line = f.line(l);
            let indent: String = line
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect();
            if indent.contains('\t') {
                first_tab.get_or_insert(l);
                let start = f.offset(l, 1);
                tab_edits.push(TextEdit {
                    start,
                    end: start + indent.len(),
                    replacement: indent.replace('\t', "  "),
                });
            }
        }
        if let Some(l) = first_tab {
            out.push(
                syntax("yaml.tab_indent", "yaml", format!("Tab characters used for indentation ({} line(s))", tab_edits.len()), f, l, 1)
                    .explain("YAML forbids tab characters in indentation. Parsers reject the document or mis-nest keys.")
                    .cause("Indentation contains tabs.", "Editor configured to insert tabs.")
                    .impact("The YAML file cannot be loaded.")
                    .recommend("Replace each tab in indentation with spaces (2 per tab).")
                    .fix(FixProposal { description: "Replace indentation tabs with two spaces each".into(), edits: tab_edits, side_effects: "If tabs were rendered as a different width in your editor, nesting levels may need review.".into(), output_encoding: None }),
            );
        }
        if let Some((depth, line)) = yaml_too_deep(&f.text, 256) {
            out.push(syntax("yaml.too_deep", "yaml", format!("YAML nesting is too deep (about {} levels)", depth), f, line, 1)
                .explain("The document nests sequences or mappings hundreds of levels deep. No real configuration needs this; such files are usually generated by a bug or crafted to crash parsers, so LogMind does not parse it further.")
                .cause("Extreme nesting.", "A generator bug, a broken merge, or a deliberately malicious file.")
                .impact("Parsers can exhaust their stack and crash the program that loads the file.")
                .recommend("Regenerate the file or flatten the structure.")
                .steps(["Check which program produced the file.", "Regenerate it, or flatten the structure to a sensible depth."]));
            return out;
        }
        match yaml_rust2::YamlLoader::load_from_str(&f.text) {
            Ok(_) => out.extend(yaml_duplicate_keys(f)),
            Err(e) if e.to_string().contains("duplicated key") => {
                let dups = yaml_duplicate_keys(f);
                if !dups.is_empty() {
                    out.extend(dups);
                    return out;
                }
                let m = e.marker();
                out.push(syntax(
                    "yaml.duplicate_key",
                    "yaml",
                    format!("Invalid YAML: {}", e.info()),
                    f,
                    (m.line() as u32).clamp(1, f.line_count().max(1)),
                    m.col() as u32 + 1,
                ));
            }
            Err(e) => {
                let m = e.marker();
                // At end of input the parser points one line past the last line.
                let last = f.line_count().max(1);
                let (line, col) = if m.line() as u32 > last {
                    (last, f.line(last).chars().count() as u32 + 1)
                } else {
                    (m.line() as u32, m.col() as u32 + 1)
                };
                if first_tab.is_some() && e.to_string().contains("tab") {
                    return out; // same issue, already reported with fix
                }
                let (hint, steps) = yaml_hint(e.info(), f, line);
                out.push(
                    syntax("yaml.parse", "yaml", format!("Invalid YAML: {}", e.info()), f, line, col)
                        .evidence(Evidence::at("parser", e.to_string(), &f.path, line))
                        .explain(format!("The YAML parser could not continue at this position; content after it was not read. {}", hint))
                        .cause(e.info().to_string(), "The document violates YAML syntax (often indentation or an unclosed quote/bracket).")
                        .impact("Tools reading this file (CI, Kubernetes, Docker Compose, application config) will fail.")
                        .recommend(steps[0].clone())
                        .steps(steps),
                );
            }
        }
        out
    }
}

fn yaml_duplicate_keys(f: &SourceFile) -> Vec<Finding> {
    let re = regex_lite_key();
    let mut out = vec![];
    // stack of (indent, keys)
    let mut stack: Vec<(usize, HashMap<String, u32>)> = vec![(0, HashMap::new())];
    let mut in_block_scalar: Option<usize> = None;
    for l in 1..=f.line_count() {
        let line = f.line(l);
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(bi) = in_block_scalar {
            if indent > bi {
                continue;
            }
            in_block_scalar = None;
        }
        if trimmed.starts_with("---") {
            stack = vec![(0, HashMap::new())];
            continue;
        }
        let item = trimmed.starts_with("- ");
        let (indent, body) = if item {
            (indent + 2, &trimmed[2..])
        } else {
            (indent, trimmed)
        };
        while stack.len() > 1 && stack.last().unwrap().0 > indent {
            stack.pop();
        }
        if item || stack.last().unwrap().0 < indent {
            stack.push((indent, HashMap::new()));
        }
        if let Some(c) = re.captures(body) {
            let key = c
                .get(1)
                .unwrap()
                .as_str()
                .trim_matches(['"', '\''])
                .to_string();
            let top = stack.last_mut().unwrap();
            if let Some(prev) = top.1.get(&key) {
                out.push(with_ctx(
                    Finding::new("yaml.duplicate_key", "yaml", Category::Data, Severity::Medium, Confidence::High, format!("Duplicate key \"{}\" (first defined on line {})", key, prev), &f.path, l, (line.len() - trimmed.len()) as u32 + 1)
                        .explain("The same mapping contains this key twice. YAML 1.2 forbids it; many loaders silently keep the last value.")
                        .evidence(Evidence::at("first_definition", format!("first defined on line {}", prev), &f.path, *prev))
                        .impact("One of the two values is silently ignored.")
                        .recommend("Remove or rename one of the definitions."),
                    f,
                ));
            } else {
                top.1.insert(key, l);
            }
            let rest = c.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            if rest.starts_with('|') || rest.starts_with('>') {
                in_block_scalar = Some(indent);
            }
        }
    }
    out
}

fn regex_lite_key() -> &'static regex::Regex {
    static R: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(r#"^("[^"]+"|'[^']+'|[A-Za-z0-9_.\-/]+)\s*:(\s.*|$)"#).unwrap()
    });
    &R
}

// ───────────────────────────────── TOML ─────────────────────────────────

pub struct TomlAnalyzer;

impl Analyzer for TomlAnalyzer {
    fn id(&self) -> &'static str {
        "toml"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Toml
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        match f.text.parse::<toml::Table>() {
            Ok(_) => vec![],
            Err(e) => {
                let (line, col) = e.span().map(|s| f.pos(s.start)).unwrap_or((1, 1));
                let msg = e.message().to_string();
                let dup = msg.contains("duplicate");
                vec![syntax(if dup { "toml.duplicate_key" } else { "toml.parse" }, "toml", format!("Invalid TOML: {}", msg), f, line, col)
                    .evidence(Evidence::at("parser", e.to_string(), &f.path, line))
                    .explain(if dup { "TOML forbids defining the same key or table twice." } else { "The TOML parser stopped at this position." })
                    .impact("Tools reading this file (Cargo, pyproject-based builds, app config) will refuse it.")
                    .recommend("Correct the syntax at the indicated position.")]
            }
        }
    }
}

// ───────────────────────────────── XML ─────────────────────────────────

pub struct XmlAnalyzer;

impl Analyzer for XmlAnalyzer {
    fn id(&self) -> &'static str {
        "xml"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Xml
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        use quick_xml::events::Event;
        let mut r = quick_xml::Reader::from_str(&f.text);
        r.config_mut().check_end_names = true;
        let mut stack: Vec<(String, usize)> = vec![];
        let mut roots = 0;
        let mut out = vec![];
        loop {
            let pos = r.buffer_position() as usize;
            match r.read_event() {
                Ok(Event::Start(e)) => {
                    if stack.is_empty() {
                        roots += 1;
                    }
                    stack.push((String::from_utf8_lossy(e.name().as_ref()).into_owned(), pos));
                    if stack.len() > 512 {
                        let (l, c) = f.pos(pos);
                        out.push(syntax("xml.too_deep", "xml", "XML nesting exceeds 512 levels".into(), f, l, c).explain("Refusing to continue: extremely deep nesting is typical of hostile input (billion-laughs style)."));
                        break;
                    }
                }
                Ok(Event::Empty(_)) => {
                    if stack.is_empty() {
                        roots += 1;
                    }
                }
                Ok(Event::End(_)) => {
                    stack.pop();
                }
                Ok(Event::DocType(d)) => {
                    let s = String::from_utf8_lossy(&d).to_string();
                    if s.contains("<!ENTITY") {
                        let (l, c) = f.pos(pos);
                        out.push(with_ctx(
                            Finding::new("xml.entity_declaration", "xml", Category::Security, Severity::Medium, Confidence::High, "DTD declares entities (XXE / entity expansion risk)", &f.path, l, c)
                                .explain("Entity declarations can be abused for XML External Entity (XXE) attacks or exponential entity expansion when the document is parsed by a permissive parser.")
                                .impact("If an application parses this document with DTD processing enabled, local files may be read or memory exhausted.")
                                .recommend("Remove the DTD if it is not required and disable DTD processing in the consuming parser."),
                            f,
                        ));
                    }
                }
                Ok(Event::Eof) => {
                    if let Some((name, p)) = stack.last() {
                        let (l, c) = f.pos(*p);
                        out.push(
                            syntax(
                                "xml.unclosed",
                                "xml",
                                format!("Element <{}> is never closed", name),
                                f,
                                l,
                                c,
                            )
                            .explain("The document ended while this element was still open.")
                            .impact("XML parsers will reject the document.")
                            .recommend(format!("Add </{}> at the correct position.", name)),
                        );
                    }
                    break;
                }
                Err(e) => {
                    let (l, c) = f.pos(r.error_position() as usize);
                    let msg = e.to_string();
                    let mut fd = syntax(
                        "xml.parse",
                        "xml",
                        format!("Malformed XML: {}", msg),
                        f,
                        l,
                        c,
                    )
                    .evidence(Evidence::at("parser", msg, &f.path, l))
                    .impact("XML parsers will reject the document.")
                    .recommend("Fix the markup at the indicated position.");
                    if let Some((name, p)) = stack.last() {
                        let (ol, _) = f.pos(*p);
                        fd = fd.evidence(Evidence::at(
                            "open_element",
                            format!("<{}> opened on line {}", name, ol),
                            &f.path,
                            ol,
                        ));
                    }
                    out.push(fd);
                    break;
                }
                _ => {}
            }
        }
        if roots > 1 && out.is_empty() {
            out.push(
                syntax(
                    "xml.multiple_roots",
                    "xml",
                    "Document has more than one root element".into(),
                    f,
                    1,
                    1,
                )
                .explain("A well-formed XML document has exactly one root element."),
            );
        }
        out
    }
}

// ───────────────────────────────── INI ─────────────────────────────────

pub struct IniAnalyzer;

impl Analyzer for IniAnalyzer {
    fn id(&self) -> &'static str {
        "ini"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Ini
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let mut out = vec![];
        let mut section = String::new();
        let mut keys: HashMap<(String, String), u32> = HashMap::new();
        let mut sections: HashMap<String, u32> = HashMap::new();
        let props = f.path.ends_with(".properties");
        for l in 1..=f.line_count() {
            let raw = f.line(l);
            let t = raw.trim();
            if t.is_empty()
                || t.starts_with(';')
                || t.starts_with('#')
                || (props && t.starts_with('!'))
            {
                continue;
            }
            if raw.starts_with(' ') || raw.starts_with('\t') {
                continue; // continuation line
            }
            if t.starts_with('[') {
                if !t.ends_with(']') || t.len() < 3 {
                    out.push(
                        syntax(
                            "ini.bad_section",
                            "ini",
                            format!("Malformed section header: {}", t),
                            f,
                            l,
                            1,
                        )
                        .explain("A section header must have the form [name].")
                        .recommend("Close the bracket or fix the section name."),
                    );
                } else {
                    section = t[1..t.len() - 1].trim().to_string();
                    if let Some(p) = sections.insert(section.clone(), l) {
                        out.push(with_ctx(Finding::new("ini.duplicate_section", "ini", Category::Configuration, Severity::Low, Confidence::Verified, format!("Section [{}] defined again (first on line {})", section, p), &f.path, l, 1).explain("Some INI readers merge duplicate sections, others raise an error or keep only one."), f));
                    }
                }
                continue;
            }
            let sep = t.find(['=', ':']);
            match sep {
                None => out.push(
                    syntax(
                        "ini.no_separator",
                        "ini",
                        format!(
                            "Line is not a key=value pair: {}",
                            t.chars().take(60).collect::<String>()
                        ),
                        f,
                        l,
                        1,
                    )
                    .explain("Every non-comment line must be a section header or a key/value pair.")
                    .recommend("Add '=' with a value, or comment the line out with ';'."),
                ),
                Some(i) => {
                    let key = t[..i].trim().to_string();
                    if key.is_empty() {
                        out.push(syntax(
                            "ini.empty_key",
                            "ini",
                            "Key name is empty".into(),
                            f,
                            l,
                            1,
                        ));
                        continue;
                    }
                    if let Some(p) = keys.insert((section.clone(), key.clone()), l) {
                        out.push(with_ctx(
                            Finding::new("ini.duplicate_key", "ini", Category::Configuration, Severity::Medium, Confidence::Verified, format!("Duplicate key \"{}\" in [{}] (first on line {})", key, section, p), &f.path, l, 1)
                                .explain("The key is defined twice in the same section; one value is silently ignored (which one depends on the reader).")
                                .evidence(Evidence::at("first_definition", format!("line {}", p), &f.path, p))
                                .recommend("Remove one of the definitions."),
                            f,
                        ));
                    }
                }
            }
        }
        out
    }
}

// ───────────────────────────────── CSV ─────────────────────────────────

pub struct CsvAnalyzer;

impl Analyzer for CsvAnalyzer {
    fn id(&self) -> &'static str {
        "csv"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Csv && super::eventlog::detect_format(f).is_none()
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let delim = if f.path.ends_with(".tsv") {
            b'\t'
        } else {
            sniff_delim(f.line(1))
        };
        let mut rdr = csv::ReaderBuilder::new()
            .delimiter(delim)
            .flexible(true)
            .has_headers(false)
            .from_reader(f.text.as_bytes());
        let mut out = vec![];
        let mut expected: Option<usize> = None;
        let mut bad_rows = 0usize;
        let mut header: Vec<String> = vec![];
        for rec in rdr.records() {
            match rec {
                Ok(r) => {
                    let line = r.position().map(|p| p.line() as u32).unwrap_or(1);
                    match expected {
                        None => {
                            expected = Some(r.len());
                            header = r.iter().map(|s| s.trim().to_string()).collect();
                        }
                        Some(n)
                            if r.len() != n
                                && !(r.len() == 1
                                    && r.get(0).is_some_and(|v| v.trim().is_empty())) =>
                        {
                            bad_rows += 1;
                            if bad_rows <= 25 {
                                out.push(with_ctx(
                                    Finding::new("csv.field_count", "csv", Category::Data, Severity::Medium, Confidence::Verified, format!("Row has {} fields, header has {}", r.len(), n), &f.path, line, 1)
                                        .explain("The number of fields in this row differs from the header row. Usually caused by an unquoted delimiter inside a value or a missing value.")
                                        .cause("Inconsistent field count.", "Unescaped delimiter, embedded newline, or truncated export.")
                                        .impact("Importers will reject the row or shift values into the wrong columns.")
                                        .recommend("Quote values that contain the delimiter, or add the missing fields."),
                                    f,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
                Err(e) => {
                    out.push(syntax(
                        "csv.parse",
                        "csv",
                        format!("CSV read error: {}", e),
                        f,
                        1,
                        1,
                    ));
                    break;
                }
            }
        }
        if bad_rows > 25 {
            out.push(Finding::new(
                "csv.field_count_summary",
                "csv",
                Category::Data,
                Severity::Info,
                Confidence::Verified,
                format!(
                    "{} more rows with inconsistent field counts (not listed individually)",
                    bad_rows - 25
                ),
                &f.path,
                1,
                1,
            ));
        }
        let mut seen = HashSet::new();
        for h in &header {
            if !h.is_empty() && !seen.insert(h.clone()) {
                out.push(with_ctx(Finding::new("csv.duplicate_header", "csv", Category::Data, Severity::Low, Confidence::Verified, format!("Duplicate column name \"{}\"", h), &f.path, 1, 1).explain("Two columns share a name; tools that map columns by name will lose one of them."), f));
            }
        }
        out
    }
}

fn sniff_delim(header: &str) -> u8 {
    let cands = [b',', b';', b'\t', b'|'];
    *cands
        .iter()
        .max_by_key(|&&c| header.bytes().filter(|&b| b == c).count())
        .unwrap_or(&b',')
}

// ───────────────────────────────── .env ─────────────────────────────────

pub struct EnvAnalyzer;

impl Analyzer for EnvAnalyzer {
    fn id(&self) -> &'static str {
        "env"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind == FileKind::Env
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        static KEY: once_cell::sync::Lazy<regex::Regex> =
            once_cell::sync::Lazy::new(|| regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_.]*$").unwrap());
        let mut out = vec![];
        let mut keys: HashMap<String, u32> = HashMap::new();
        for l in 1..=f.line_count() {
            let t = f.line(l).trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let t2 = t.strip_prefix("export ").unwrap_or(t);
            let Some(eq) = t2.find('=') else {
                out.push(
                    syntax(
                        "env.no_assignment",
                        "env",
                        "Line is not a KEY=VALUE assignment".into(),
                        f,
                        l,
                        1,
                    )
                    .explain("Environment files contain one KEY=VALUE pair per line.")
                    .recommend("Add '=' or comment the line with '#'."),
                );
                continue;
            };
            let key_raw = &t2[..eq];
            let key = key_raw.trim();
            if key_raw != key {
                let col = f.line(l).find('=').unwrap_or(0) as u32;
                let start = f.offset(l, 1);
                let line_text = f.line(l);
                let fixed = format!(
                    "{}={}",
                    line_text[..line_text.find('=').unwrap()].trim_end(),
                    line_text[line_text.find('=').unwrap() + 1..].trim_start()
                );
                out.push(with_ctx(
                    Finding::new("env.space_around_equals", "env", Category::Configuration, Severity::Low, Confidence::Verified, format!("Whitespace around '=' for {}", key), &f.path, l, col)
                        .explain("Shells (`source .env`) and several dotenv loaders treat `KEY = value` as a command or a key containing a space.")
                        .recommend("Remove the whitespace around '='.")
                        .fix(FixProposal { description: "Remove whitespace around '='".into(), edits: vec![TextEdit { start, end: start + line_text.len(), replacement: fixed }], side_effects: "None for dotenv loaders that already trimmed the key.".into(), output_encoding: None }),
                    f,
                ));
            }
            if !KEY.is_match(key) {
                out.push(syntax("env.bad_key", "env", format!("Invalid variable name \"{}\"", key), f, l, 1).explain("Variable names must start with a letter or underscore and contain only letters, digits and underscores."));
            }
            let val = t2[eq + 1..].trim();
            if !val.starts_with('"')
                && !val.starts_with('\'')
                && val.contains(' ')
                && !val.contains(" #")
            {
                out.push(with_ctx(Finding::new("env.unquoted_space", "env", Category::Configuration, Severity::Low, Confidence::High, format!("Value of {} contains spaces but is not quoted", key), &f.path, l, eq as u32 + 2).explain("When the file is sourced by a shell, the value is split at the first space and the rest is executed as a command.").recommend("Wrap the value in double quotes."), f));
            }
            if let Some(p) = keys.insert(key.to_string(), l) {
                out.push(with_ctx(
                    Finding::new(
                        "env.duplicate_key",
                        "env",
                        Category::Configuration,
                        Severity::Medium,
                        Confidence::Verified,
                        format!("{} is defined twice (first on line {})", key, p),
                        &f.path,
                        l,
                        1,
                    )
                    .explain("Loaders differ on whether the first or the last definition wins.")
                    .evidence(Evidence::at(
                        "first_definition",
                        format!("line {}", p),
                        &f.path,
                        p,
                    )),
                    f,
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(a: &dyn Analyzer, name: &str, text: &str) -> Vec<Finding> {
        let f = SourceFile::from_text(name, text, None);
        assert!(a.supports(&f), "{} not supported", name);
        a.analyze(&f)
    }
    #[test]
    fn json_trailing_comma_has_fix_at_right_place() {
        let r = run(&JsonAnalyzer, "a.json", "{\n  \"a\": 1,\n  \"b\": 2,\n}\n");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].rule_id, "json.trailing_comma");
        let e = &r[0].fix.as_ref().unwrap().edits[0];
        let f = SourceFile::from_text("a.json", "{\n  \"a\": 1,\n  \"b\": 2,\n}\n", None);
        assert_eq!(f.pos(e.start), (3, 9));
    }
    #[test]
    fn json_valid_and_duplicates() {
        assert!(run(&JsonAnalyzer, "a.json", "{\"a\": [1,2], \"b\": {\"a\": 1}}").is_empty());
        let r = run(&JsonAnalyzer, "a.json", "{\"a\": 1,\n \"a\": 2}");
        assert_eq!(r[0].rule_id, "json.duplicate_key");
        assert_eq!(r[0].line, 2);
        assert!(run(&JsonAnalyzer, "tsconfig.json", "{ // c\n \"a\": 1 }").is_empty());
    }
    #[test]
    fn appsettings_repair_all_yields_strict_json() {
        let t = "{\n  \"ConnectionStrings\": {\n    \"Default\": \"Server=.\\SQLEXPRESS;Database=Shop\"\n  },\n  \"Logging\": { \"LogLevel\": { \"Default\": \"Information\" } }\n  \"Storage\": {\n    \"Root\": \"C:\\Users\\Shop\\new\\data\",\n    \"MaxFiles\": 0100,\n    \"Enabled\": True,\n  },\n}\n";
        let r = run(&JsonAnalyzer, "appsettings.json", t);
        let all = r.iter().find(|x| x.rule_id == "json.repair_all").unwrap();
        let out = crate::remediation::apply_edits(t, &all.fix.as_ref().unwrap().edits).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["Storage"]["Root"], "C:\\Users\\Shop\\new\\data");
        assert_eq!(
            v["ConnectionStrings"]["Default"],
            "Server=.\\SQLEXPRESS;Database=Shop"
        );
        assert_eq!(v["Storage"]["MaxFiles"], 100);
        assert_eq!(v["Storage"]["Enabled"], true);
    }
    #[test]
    fn json_deep_nesting_rejected() {
        let s = "[".repeat(200) + &"]".repeat(200);
        let r = run(&JsonAnalyzer, "a.json", &s);
        assert_eq!(r[0].rule_id, "json.too_deep");
    }
    #[test]
    fn yaml_errors_and_tabs() {
        assert!(run(&YamlAnalyzer, "a.yaml", "a: 1\nb:\n  c: [1, 2]\n").is_empty());
        let r = run(&YamlAnalyzer, "a.yaml", "a: 1\nb:\n\tc: 2\n");
        assert_eq!(r[0].rule_id, "yaml.tab_indent");
        assert!(r[0].fix.is_some());
        let r = run(&YamlAnalyzer, "a.yaml", "a: [1, 2\nb: 3\n");
        assert_eq!(r[0].rule_id, "yaml.parse");
        let r = run(&YamlAnalyzer, "a.yaml", "a: 1\nb:\n  x: 1\n  x: 2\na: 3\n");
        assert_eq!(
            r.len(),
            2,
            "{:?}",
            r.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
    }
    #[test]
    fn yaml_lists_of_maps_are_not_duplicates() {
        assert!(run(
            &YamlAnalyzer,
            "a.yaml",
            "items:\n  - name: a\n    v: 1\n  - name: b\n    v: 2\n"
        )
        .is_empty());
    }
    #[test]
    fn toml_xml_ini_csv_env() {
        assert_eq!(run(&TomlAnalyzer, "a.toml", "a = 1\na = 2\n")[0].line, 2);
        assert!(run(&TomlAnalyzer, "a.toml", "[x]\na = \"s\"\n").is_empty());
        let r = run(&XmlAnalyzer, "a.xml", "<a>\n  <b>\n</a>\n");
        assert_eq!(r[0].rule_id, "xml.parse");
        assert_eq!(
            run(&XmlAnalyzer, "a.xml", "<a>\n<b/>\n")[0].rule_id,
            "xml.unclosed"
        );
        assert!(run(&XmlAnalyzer, "a.xml", "<?xml version=\"1.0\"?><a><b/></a>").is_empty());
        let r = run(&IniAnalyzer, "a.ini", "[s]\na=1\na=2\nbroken\n[bad\n");
        assert_eq!(r.len(), 3);
        let r = run(&CsvAnalyzer, "a.csv", "a,b,c\n1,2,3\n4,5\n");
        assert_eq!(r[0].line, 3);
        let r = run(
            &EnvAnalyzer,
            ".env",
            "A=1\nB = 2\nA=3\n1X=4\nC=hello world\n",
        );
        let ids: Vec<_> = r.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"env.space_around_equals")
                && ids.contains(&"env.duplicate_key")
                && ids.contains(&"env.bad_key")
                && ids.contains(&"env.unquoted_space"),
            "{:?}",
            ids
        );
    }
}
