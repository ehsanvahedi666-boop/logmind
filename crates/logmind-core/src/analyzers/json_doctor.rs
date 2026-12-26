//! Error-tolerant JSON diagnosis.
//!
//! `serde_json` is the authority on *whether* a document is valid, but it stops at the first error
//! and its messages ("expected `,` or `}`") do not say what the author actually did wrong. This
//! module re-reads an invalid document with a forgiving lexer and a recovering parser, so that it
//! can name the real mistake (a Windows path with single backslashes, a comment, a Python `True`,
//! smart quotes pasted from a word processor, a missing comma, an unclosed bracket…), report every
//! problem in one pass, and propose an exact, minimal edit for each one.
//!
//! It never executes or evaluates anything; it only reads characters.

use crate::model::TextEdit;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tk {
    LBrace,
    RBrace,
    LBrack,
    RBrack,
    Colon,
    Comma,
    Equals,
    Str,
    Num,
    Word,
    Other,
}

#[derive(Debug, Clone)]
struct Token {
    k: Tk,
    s: usize,
    e: usize,
}

/// One diagnosed problem. Offsets are byte offsets into the analyzed text.
#[derive(Debug, Clone)]
pub struct Diag {
    pub rule: &'static str,
    pub title: String,
    pub start: usize,
    pub end: usize,
    pub explanation: String,
    pub cause: String,
    pub fix_text: String,
    pub steps: Vec<String>,
    pub edits: Vec<TextEdit>,
    pub fix_description: String,
    pub side_effects: String,
    /// Some problems are accepted by lenient consumers (e.g. .NET configuration); they are still
    /// reported, at a lower severity.
    pub tolerated: bool,
}

impl Diag {
    fn new(rule: &'static str, title: impl Into<String>, start: usize, end: usize) -> Self {
        Diag {
            rule,
            title: title.into(),
            start,
            end,
            explanation: String::new(),
            cause: String::new(),
            fix_text: String::new(),
            steps: vec![],
            edits: vec![],
            fix_description: String::new(),
            side_effects: "None: the parsed value is what the author intended.".into(),
            tolerated: false,
        }
    }
    fn explain(mut self, s: impl Into<String>) -> Self {
        self.explanation = s.into();
        self
    }
    fn cause(mut self, s: impl Into<String>) -> Self {
        self.cause = s.into();
        self
    }
    fn recommend(mut self, s: impl Into<String>) -> Self {
        self.fix_text = s.into();
        self
    }
    fn steps(mut self, s: &[&str]) -> Self {
        self.steps = s.iter().map(|x| x.to_string()).collect();
        self
    }
    fn edit(mut self, desc: impl Into<String>, edits: Vec<TextEdit>) -> Self {
        self.fix_description = desc.into();
        self.edits = edits;
        self
    }
    fn side(mut self, s: impl Into<String>) -> Self {
        self.side_effects = s.into();
        self
    }
}

fn ed(start: usize, end: usize, r: impl Into<String>) -> TextEdit {
    TextEdit {
        start,
        end,
        replacement: r.into(),
    }
}

/// Files whose consumers officially accept comments (JSONC) and, for .NET, trailing commas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Strict,
    /// tsconfig/jsconfig, VS Code settings, devcontainer, Windows Terminal settings, *.jsonc.
    Jsonc,
    /// .NET `appsettings*.json` / `launchSettings.json`: comments and trailing commas are accepted
    /// by Microsoft.Extensions.Configuration (System.Text.Json with Skip/AllowTrailingCommas).
    DotNet,
}

pub fn dialect_for(path: &str) -> Dialect {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let base = p.rsplit('/').next().unwrap_or(&p);
    if base.starts_with("appsettings")
        || base == "launchsettings.json"
        || base.ends_with(".runtimeconfig.template.json")
    {
        return Dialect::DotNet;
    }
    if base.ends_with(".jsonc")
        || base.starts_with("tsconfig")
        || base.starts_with("jsconfig")
        || p.contains(".vscode/")
        || p.contains(".devcontainer")
        || base == "devcontainer.json"
        || base == ".eslintrc.json"
        || base == ".babelrc"
        || (base == "settings.json"
            && (p.contains("windowsterminal")
                || p.contains("windows terminal")
                || p.contains("code/user")))
        || base == "keybindings.json"
    {
        return Dialect::Jsonc;
    }
    Dialect::Strict
}

/// Is a string value shaped like a Windows path or a SQL Server connection string?
pub fn windows_pathish(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || s.starts_with("\\\\")
        || s.starts_with(".\\")
        || s.starts_with("..\\")
        || s.contains("\\Users\\")
        || s.contains("\\Program Files")
        || s.contains("\\Windows\\")
        || s.contains("\\AppData\\")
        || (s.contains('\\')
            && (s.contains("Server=") || s.contains("Data Source=") || s.contains("server=")))
}

struct Lexer<'a> {
    t: &'a str,
    i: usize,
    toks: Vec<Token>,
    diags: Vec<Diag>,
    comments: Vec<(usize, usize)>,
}

const SMART_DQ: [char; 5] = ['\u{201C}', '\u{201D}', '\u{201E}', '\u{201F}', '\u{2033}'];
const SMART_SQ: [char; 3] = ['\u{2018}', '\u{2019}', '\u{201B}'];

impl<'a> Lexer<'a> {
    fn peek(&self) -> Option<char> {
        self.t[self.i..].chars().next()
    }
    fn peek_at(&self, off: usize) -> Option<char> {
        self.t.get(self.i + off..).and_then(|s| s.chars().next())
    }
    fn push(&mut self, k: Tk, s: usize, e: usize) {
        self.toks.push(Token { k, s, e });
    }

    fn run(mut self) -> (Vec<Token>, Vec<Diag>, Vec<(usize, usize)>) {
        let mut invisible: Vec<(usize, usize, char)> = vec![];
        while let Some(c) = self.peek() {
            let s = self.i;
            let n = c.len_utf8();
            match c {
                ' ' | '\t' | '\n' | '\r' => self.i += n,
                '\u{00A0}' | '\u{200B}' | '\u{FEFF}' | '\u{2007}' | '\u{202F}' | '\u{3000}'
                | '\u{2060}' => {
                    invisible.push((s, s + n, c));
                    self.i += n;
                }
                '{' => {
                    self.push(Tk::LBrace, s, s + 1);
                    self.i += 1
                }
                '}' => {
                    self.push(Tk::RBrace, s, s + 1);
                    self.i += 1
                }
                '[' => {
                    self.push(Tk::LBrack, s, s + 1);
                    self.i += 1
                }
                ']' => {
                    self.push(Tk::RBrack, s, s + 1);
                    self.i += 1
                }
                ':' => {
                    self.push(Tk::Colon, s, s + 1);
                    self.i += 1
                }
                ',' => {
                    self.push(Tk::Comma, s, s + 1);
                    self.i += 1
                }
                '=' => {
                    self.push(Tk::Equals, s, s + 1);
                    self.i += 1
                }
                '/' if self.peek_at(1) == Some('/') => self.line_comment(),
                '#' => self.line_comment(),
                '/' if self.peek_at(1) == Some('*') => {
                    let e = self.t[s + 2..]
                        .find("*/")
                        .map(|x| s + 2 + x + 2)
                        .unwrap_or(self.t.len());
                    self.comments.push((s, e));
                    self.i = e;
                }
                '"' | '\'' => self.string(c),
                c if SMART_DQ.contains(&c) || SMART_SQ.contains(&c) => self.string(c),
                c if c.is_ascii_digit() || c == '-' || c == '+' || c == '.' => self.word(Tk::Num),
                c if c.is_alphabetic() || c == '_' || c == '$' => self.word(Tk::Word),
                _ => {
                    self.push(Tk::Other, s, s + n);
                    self.i += n;
                }
            }
        }
        if !invisible.is_empty() {
            let (s, e, c) = invisible[0];
            let name = match c {
                '\u{00A0}' => "non-breaking space (U+00A0)",
                '\u{200B}' => "zero-width space (U+200B)",
                '\u{FEFF}' => {
                    "byte-order mark / zero-width no-break space (U+FEFF) inside the text"
                }
                '\u{3000}' => "ideographic space (U+3000)",
                _ => "invisible Unicode space",
            };
            let edits = invisible
                .iter()
                .map(|&(s, e, c)| {
                    ed(
                        s,
                        e,
                        if c == '\u{200B}' || c == '\u{FEFF}' || c == '\u{2060}' {
                            ""
                        } else {
                            " "
                        },
                    )
                })
                .collect();
            self.diags.push(
                Diag::new("json.invisible_whitespace", format!("Invisible character outside strings: {} ({} occurrence(s))", name, invisible.len()), s, e)
                    .explain("JSON only allows space, tab, line feed and carriage return between tokens. This character looks like a space in an editor, but every JSON parser rejects it with a confusing \"unexpected character\" error at a position that appears to be empty.")
                    .cause("Text copied from a web page, chat application, PDF or word processor.")
                    .recommend("Replace the invisible characters with normal spaces.")
                    .steps(&["Apply the proposed fix, or in VS Code enable \"Render Whitespace: all\" and \"Unicode Highlight\" to see the character.", "Retype the affected line by hand if the problem comes back after copying again."])
                    .edit("Replace invisible characters with ordinary spaces", edits),
            );
        }
        (self.toks, self.diags, self.comments)
    }

    fn line_comment(&mut self) {
        let s = self.i;
        let e = self.t[s..]
            .find('\n')
            .map(|x| s + x)
            .unwrap_or(self.t.len());
        let e = if self.t[s..e].ends_with('\r') {
            e - 1
        } else {
            e
        };
        self.comments.push((s, e));
        self.i = e;
    }

    fn word(&mut self, k: Tk) {
        let s = self.i;
        let mut e = s;
        for (off, c) in self.t[s..].char_indices() {
            let ok = c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '+' | '-');
            if !ok {
                break;
            }
            // '+'/'-' only continue a number in an exponent position.
            if (c == '+' || c == '-') && off > 0 {
                let prev = self.t[s..s + off].chars().last().unwrap_or(' ');
                if !(k == Tk::Num && (prev == 'e' || prev == 'E')) {
                    break;
                }
            }
            e = s + off + c.len_utf8();
        }
        if e == s {
            e = s + self.peek().map(|c| c.len_utf8()).unwrap_or(1);
        }
        self.push(k, s, e);
        self.i = e;
    }

    fn string(&mut self, open: char) {
        let s = self.i;
        let smart = SMART_DQ.contains(&open) || SMART_SQ.contains(&open);
        let single = open == '\'' || SMART_SQ.contains(&open);
        let mut i = s + open.len_utf8();
        let mut bad_escapes: Vec<usize> = vec![];
        let mut ctrl: Vec<(usize, char)> = vec![];
        let mut closed = None;
        let mut close_len = 1;
        while i < self.t.len() {
            let c = self.t[i..].chars().next().unwrap();
            let n = c.len_utf8();
            if c == '\\' {
                let next = self.t[i + 1..].chars().next();
                match next {
                    Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') => i += 2,
                    Some('\'') if single => i += 2,
                    Some('u') => {
                        let hex = self.t.get(i + 2..i + 6).unwrap_or("");
                        if hex.len() == 4 && hex.chars().all(|h| h.is_ascii_hexdigit()) {
                            i += 6;
                        } else {
                            bad_escapes.push(i);
                            i += 2;
                        }
                    }
                    Some('\n') | None => {
                        bad_escapes.push(i);
                        i += 1;
                    }
                    Some(x) => {
                        bad_escapes.push(i);
                        i += 1 + x.len_utf8();
                    }
                }
                continue;
            }
            let is_close = if smart {
                SMART_DQ.contains(&c) || SMART_SQ.contains(&c) || c == '"'
            } else {
                c == open
            };
            if is_close {
                closed = Some(i);
                close_len = n;
                break;
            }
            if c == '\n' {
                break;
            }
            if (c as u32) < 0x20 {
                ctrl.push((i, c));
            }
            i += n;
        }
        let e = closed.map(|c| c + close_len).unwrap_or(i);
        let body_start = s + open.len_utf8();
        let body_end = closed.unwrap_or(i);
        let body = &self.t[body_start..body_end.max(body_start)];
        self.push(Tk::Str, s, e);
        self.i = e;
        let line_end = {
            let mut x = body_end;
            while x > body_start && self.t[..x].ends_with(['\r', ' ', '\t']) {
                x -= 1;
            }
            x
        };

        if closed.is_none() {
            // Unterminated: the line ended (or the file ended) before the closing quote.
            let content = self.t[body_start..line_end].trim_end_matches(',');
            let insert_at = body_start + content.len();
            self.diags.push(
                Diag::new("json.unterminated_string", "String is never closed (missing closing quote)", s, line_end.max(s + 1))
                    .explain("A JSON string must end with a double quote on the same line. The parser reads the rest of the file as part of this string, so every error it reports after this point is a consequence of this one.")
                    .cause("Missing closing quote, or a file that was truncated while being written.")
                    .recommend("Add the closing quote at the end of the value.")
                    .steps(&["Check where the value was meant to end and add a closing \" there.", "If the file was produced by a program that crashed, regenerate it instead of repairing it by hand."])
                    .edit("Insert the missing closing quote at the end of the value", vec![ed(insert_at, insert_at, "\"")])
                    .side("If the value really continues on the next line, join the lines and use \\n for the line break instead."),
            );
            return;
        }

        if smart || single {
            let what = if smart {
                "typographic (smart) quotes"
            } else {
                "single quotes"
            };
            let mut inner = String::new();
            let mut chars = body.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\\' && chars.peek() == Some(&'\'') {
                    inner.push('\'');
                    chars.next();
                } else if c == '"' {
                    inner.push_str("\\\"");
                } else {
                    inner.push(c);
                }
            }
            let mut d = Diag::new(if smart { "json.smart_quotes" } else { "json.single_quotes" }, format!("String delimited with {} instead of straight double quotes", what), s, e)
                .explain(if smart {
                    "The value is wrapped in curly “typographic” quotes. They look like quotes but are different Unicode characters, so the parser sees an unknown character instead of the start of a string."
                } else {
                    "JSON strings must use double quotes. Single quotes are valid in JavaScript and Python, but no JSON parser accepts them."
                })
                .cause(if smart { "The text was edited in or copied from a word processor, e-mail or chat application that replaces \" with “ ”." } else { "The file was written by hand in JavaScript/Python style, or generated with Python's str() instead of json.dumps()." })
                .recommend("Use straight double quotes (\") around the string.")
                .edit("Replace the quotes with straight double quotes", vec![ed(s, e, format!("\"{}\"", inner))]);
            d.steps = if smart {
                vec!["Apply the fix (all smart quotes in the document are listed as separate findings).".into(), "Edit JSON in a code editor (VS Code, Notepad++), not in Word or Outlook.".into()]
            } else {
                vec!["Apply the fix.".into(), "If a program generates this file, serialise with a JSON library (json.dumps / JSON.stringify / ConvertTo-Json) instead of string formatting.".into()]
            };
            self.diags.push(d);
        }

        if !bad_escapes.is_empty() {
            let pathish = windows_pathish(body);
            let fixed: String = if pathish {
                // In a path every lone backslash is a separator, including the ones that happen to
                // form a valid escape (C:\new is "C:" + newline + "ew" otherwise).
                let mut out = String::new();
                let mut it = body.chars().peekable();
                while let Some(c) = it.next() {
                    if c == '\\' {
                        match it.peek() {
                            Some('\\') | Some('"') => {
                                out.push('\\');
                                out.push(it.next().unwrap());
                            }
                            _ => out.push_str("\\\\"),
                        }
                    } else {
                        out.push(c);
                    }
                }
                out
            } else {
                let mut out = String::new();
                let mut idx = body_start;
                for &b in &bad_escapes {
                    out.push_str(&self.t[idx..b]);
                    out.push_str("\\\\");
                    idx = b + 1;
                }
                out.push_str(&self.t[idx..body_end]);
                out
            };
            let first = bad_escapes[0];
            let seq: String = self.t[first..].chars().take(2).collect();
            let mut d = if pathish {
                Diag::new("json.windows_path_backslash", format!("Windows path with single backslashes: invalid escape \"{}\"", seq), first, first + seq.len())
                    .explain("In JSON the backslash starts an escape sequence (\\n, \\t, \\\\ …). A Windows path such as C:\\Users\\app must therefore be written with doubled backslashes (C:\\\\Users\\\\app) or with forward slashes (C:/Users/app), which Windows also accepts.")
                    .cause("A Windows path or SQL Server instance name (e.g. .\\SQLEXPRESS) was typed or pasted into the file without escaping.")
                    .recommend("Double every backslash inside the string, or use forward slashes.")
                    .steps(&["Apply the fix: every single backslash in this value becomes \\\\.", "Search the file for other paths (look for :\\ and \\\\server) and check them the same way.", "If the file is generated by a script, build it with ConvertTo-Json / json.dumps, which escape backslashes automatically."])
            } else {
                Diag::new("json.invalid_escape", format!("Invalid escape sequence \"{}\" in string", seq), first, first + seq.len())
                    .explain("JSON only allows the escapes \\\" \\\\ \\/ \\b \\f \\n \\r \\t and \\uXXXX. Any other character after a backslash makes the document invalid.")
                    .cause("A literal backslash that was not doubled, or an escape copied from another language (\\x41, \\', \\0).")
                    .recommend("Write a literal backslash as \\\\, or use a valid escape.")
                    .steps(&["Apply the fix to double the stray backslash(es).", "If you meant a special character, replace it with its \\uXXXX form instead."])
            };
            d = d.edit("Double the stray backslash(es) in this string", vec![ed(body_start, body_end, fixed)]).side("The string value now contains a literal backslash at each fixed position, which is what Windows paths and instance names need.");
            self.diags.push(d);
        }

        if !ctrl.is_empty() {
            let mut fixed = String::new();
            for c in body.chars() {
                match c {
                    '\t' => fixed.push_str("\\t"),
                    '\r' => fixed.push_str("\\r"),
                    c if (c as u32) < 0x20 => fixed.push_str(&format!("\\u{:04x}", c as u32)),
                    c => fixed.push(c),
                }
            }
            let (p, c) = ctrl[0];
            self.diags.push(
                Diag::new("json.control_character", format!("Unescaped control character {} inside a string", if c == '\t' { "TAB".to_string() } else { format!("U+{:04X}", c as u32) }), p, p + 1)
                    .explain("JSON strings may not contain raw control characters (tab, carriage return, other characters below U+0020). They must be escaped, for example \\t for a tab.")
                    .cause("A tab was typed inside a value, or binary/terminal output was pasted into the file.")
                    .recommend("Replace the character with its escape sequence.")
                    .steps(&["Apply the fix to escape the character(s)."])
                    .edit("Escape control characters in this string", vec![ed(body_start, body_end, fixed)]),
            );
        }

        // Valid but almost certainly wrong: "C:\new\temp" silently contains a newline and a tab.
        if bad_escapes.is_empty() && windows_pathish(body) && !body.contains("\\\\") {
            if let Some(off) = body.find(['\\']) {
                let next = body[off + 1..].chars().next().unwrap_or(' ');
                if matches!(next, 'n' | 't' | 'r' | 'b' | 'f') {
                    let fixed = body.replace('\\', "\\\\");
                    self.diags.push(
                        Diag::new("json.windows_path_escape_trap", format!("Windows path silently contains an escape sequence (\\{})", next), body_start + off, body_start + off + 2)
                            .explain(format!("This value is valid JSON, but \\{} is an escape sequence: the program will read a {} instead of a backslash followed by '{}'. The path will not be found at run time.", next, match next { 'n' => "line break", 't' => "tab", 'r' => "carriage return", 'b' => "backspace", _ => "form feed" }, next))
                            .cause("A Windows path was written with single backslashes.")
                            .recommend("Double the backslashes or use forward slashes.")
                            .steps(&["Apply the fix.", "Restart the application that reads this file, then confirm the path is found."])
                            .edit("Double every backslash in this path", vec![ed(body_start, body_end, fixed)]),
                    );
                }
            }
        }
    }
}

struct Parser<'a> {
    t: &'a str,
    toks: Vec<Token>,
    i: usize,
    diags: Vec<Diag>,
    /// Open containers: (token index, is_object)
    stack: Vec<(usize, bool)>,
    depth_exceeded: bool,
    nls: Vec<usize>,
}

/// 1-based line of a byte offset; `nls` holds the offsets of every '\n' (binary search).
fn line_of(nls: &[usize], off: usize) -> usize {
    nls.partition_point(|&p| p < off) + 1
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.toks.get(self.i)
    }
    fn kind(&self) -> Option<Tk> {
        self.peek().map(|t| t.k)
    }
    fn txt(&self, tk: &Token) -> &'a str {
        &self.t[tk.s..tk.e]
    }
    fn starts_value(k: Tk) -> bool {
        matches!(k, Tk::LBrace | Tk::LBrack | Tk::Str | Tk::Num | Tk::Word)
    }

    fn missing_comma(&mut self, after: usize, next: &Token, in_object: bool) {
        let nl = line_of(&self.nls, next.s);
        self.diags.push(
            Diag::new("json.missing_comma", format!("Missing comma between {}", if in_object { "properties" } else { "array elements" }), after, next.e)
                .explain(format!("Two {} follow each other without a comma. The parser stops at line {} with \"expected `,`\", but the comma is missing at the end of the previous value.", if in_object { "properties" } else { "elements" }, nl))
                .cause("A line was added or reordered and the separating comma was forgotten.")
                .recommend("Add a comma after the previous value.")
                .steps(&["Apply the fix (a comma is inserted directly after the previous value).", "When adding properties by hand, put the comma on the line you are copying from before pasting."])
                .edit("Insert the missing comma", vec![ed(after, after, ",")]),
        );
    }

    fn word_value(&mut self, tk: &Token, as_key: bool) {
        let w = self.txt(tk);
        let lit = match w {
            "true" | "false" | "null" if !as_key => return,
            "True" => Some(("true", "Python boolean True")),
            "False" => Some(("false", "Python boolean False")),
            "None" => Some(("null", "Python None")),
            "TRUE" | "FALSE" | "NULL" | "Null" => Some((
                if w.eq_ignore_ascii_case("true") {
                    "true"
                } else if w.eq_ignore_ascii_case("false") {
                    "false"
                } else {
                    "null"
                },
                "upper-case literal",
            )),
            "undefined" => Some(("null", "JavaScript undefined")),
            _ => None,
        };
        if let (Some((rep, what)), false) = (lit, as_key) {
            self.diags.push(
                Diag::new("json.non_json_literal", format!("{} is not valid JSON (use {})", w, rep), tk.s, tk.e)
                    .explain(format!("JSON literals are lower-case: true, false and null. The document contains a {}, which every JSON parser rejects.", what))
                    .cause("The file was produced by printing a Python/JavaScript object instead of serialising it as JSON, or edited by hand.")
                    .recommend(format!("Replace {} with {}.", w, rep))
                    .steps(&["Apply the fix.", "If a Python program writes this file, use json.dump()/json.dumps() instead of str() or print()."])
                    .edit(format!("Replace {} with {}", w, rep), vec![ed(tk.s, tk.e, rep)]),
            );
            return;
        }
        if !as_key && (w == "NaN" || w == "Infinity") {
            self.diags.push(
                Diag::new("json.nan_infinity", format!("{} is not representable in JSON", w), tk.s, tk.e)
                    .explain("JSON numbers must be finite. NaN and Infinity are produced by JavaScript/Python when a calculation fails, but strict JSON parsers reject them.")
                    .cause("A division by zero or missing measurement was serialised without validation.")
                    .recommend("Use null (or a string such as \"NaN\" if the consumer expects it), and fix the calculation that produced it.")
                    .steps(&["Apply the fix to write null.", "Find the code that produced the value and handle the invalid case before serialising."])
                    .edit("Replace with null", vec![ed(tk.s, tk.e, "null")])
                    .side("The consumer receives null instead of a number; check that it handles missing values."),
            );
            return;
        }
        if as_key {
            self.diags.push(
                Diag::new("json.unquoted_key", format!("Property name {} is not quoted", w), tk.s, tk.e)
                    .explain("In JSON every property name must be a string in double quotes. Unquoted keys are JavaScript object-literal syntax, not JSON.")
                    .cause("Written by hand in JavaScript style, or copied from source code.")
                    .recommend(format!("Write the key as \"{}\".", w))
                    .steps(&["Apply the fix.", "Validate the whole file again: unquoted keys usually come in groups."])
                    .edit("Quote the property name", vec![ed(tk.s, tk.e, format!("\"{}\"", w))]),
            );
        } else {
            self.diags.push(
                Diag::new("json.unquoted_string", format!("Text value {} is not quoted", w.chars().take(40).collect::<String>()), tk.s, tk.e)
                    .explain("Text values in JSON must be in double quotes. Only numbers, true, false and null may appear without quotes.")
                    .cause("A value was typed without quotes.")
                    .recommend("Put the value in double quotes.")
                    .steps(&["Apply the fix.", "Check that the consumer expects a string here and not a number or boolean."])
                    .edit("Quote the value", vec![ed(tk.s, tk.e, format!("\"{}\"", w))]),
            );
        }
    }

    fn number(&mut self, tk: &Token) {
        let w = self.txt(tk);
        static NUM: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
            regex::Regex::new(r"^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$").unwrap()
        });
        if NUM.is_match(w) {
            return;
        }
        let (rule, title, fix, why): (&'static str, String, Option<String>, &str) = if let Some(h) =
            w.strip_prefix("0x").or_else(|| w.strip_prefix("0X"))
        {
            match u64::from_str_radix(h, 16) {
                Ok(v) => (
                    "json.hex_number",
                    format!("Hexadecimal number {} is not allowed", w),
                    Some(v.to_string()),
                    "JSON numbers are decimal only; 0x… is JavaScript syntax.",
                ),
                Err(_) => (
                    "json.bad_number",
                    format!("Malformed number {}", w),
                    None,
                    "This is not a valid JSON number.",
                ),
            }
        } else if let Some(rest) = w.strip_prefix('+') {
            (
                "json.bad_number",
                format!("Number {} has a leading +", w),
                Some(rest.to_string()),
                "JSON does not allow a leading plus sign.",
            )
        } else if w.starts_with('.') || w.starts_with("-.") {
            (
                "json.bad_number",
                format!("Number {} has no digit before the decimal point", w),
                Some(w.replacen('.', "0.", 1)),
                "JSON requires at least one digit before the decimal point (0.5, not .5).",
            )
        } else if w.ends_with('.')
            && w[..w.len() - 1]
                .chars()
                .all(|c| c.is_ascii_digit() || c == '-')
        {
            (
                "json.bad_number",
                format!("Number {} ends with a decimal point", w),
                Some(w.trim_end_matches('.').to_string()),
                "JSON requires digits after the decimal point.",
            )
        } else if (w.starts_with('0') || w.starts_with("-0"))
            && w.trim_start_matches('-').len() > 1
            && w.trim_start_matches('-')
                .chars()
                .nth(1)
                .is_some_and(|c| c.is_ascii_digit())
        {
            let neg = w.starts_with('-');
            let t = w.trim_start_matches('-').trim_start_matches('0');
            let t = if t.is_empty() || t.starts_with('.') {
                format!("0{}", t)
            } else {
                t.to_string()
            };
            ("json.leading_zero", format!("Number {} has a leading zero", w), Some(format!("{}{}", if neg { "-" } else { "" }, t)), "JSON forbids leading zeros because they were historically read as octal. If this is an identifier such as a postcode, phone number or account code, it should be a string.")
        } else {
            (
                "json.bad_number",
                format!(
                    "Malformed number {}",
                    w.chars().take(40).collect::<String>()
                ),
                None,
                "This token starts like a number but is not a valid JSON number.",
            )
        };
        let mut d = Diag::new(rule, title, tk.s, tk.e)
            .explain(why)
            .cause("Hand-edited value or a value written by non-JSON code.")
            .recommend(
                "Write the number in plain decimal form, or quote it if it is an identifier.",
            );
        if let Some(f) = fix {
            let alt = if rule == "json.leading_zero" {
                "If the zeros are significant (postcode, code), quote the value instead of applying this fix."
            } else {
                "Check the consumer still receives the intended value."
            };
            d = d
                .steps(&["Apply the fix.", alt])
                .edit(format!("Rewrite as {}", f), vec![ed(tk.s, tk.e, f)])
                .side(alt.to_string());
        }
        self.diags.push(d);
    }

    /// Parse one value. Returns the end offset of the value, or None if no value was there.
    fn value(&mut self, depth: usize) -> Option<usize> {
        let tk = self.peek()?.clone();
        match tk.k {
            Tk::LBrace | Tk::LBrack => {
                if depth > 256 {
                    self.depth_exceeded = true;
                    return None;
                }
                Some(self.container(depth, tk.k == Tk::LBrace))
            }
            Tk::Str => {
                self.i += 1;
                Some(tk.e)
            }
            Tk::Num => {
                self.number(&tk);
                self.i += 1;
                Some(tk.e)
            }
            Tk::Word => {
                self.word_value(&tk, false);
                self.i += 1;
                Some(tk.e)
            }
            Tk::Other => {
                let c = self.txt(&tk).to_string();
                self.diags.push(
                    Diag::new(
                        "json.unexpected_character",
                        format!("Unexpected character '{}'", c),
                        tk.s,
                        tk.e,
                    )
                    .explain("This character cannot start a JSON value.")
                    .cause("Stray character, copy/paste residue, or a non-JSON syntax element.")
                    .recommend("Remove the character or replace it with the intended value.")
                    .steps(&["Look at the context and remove the stray character."]),
                );
                self.i += 1;
                Some(tk.e)
            }
            _ => None,
        }
    }

    fn container(&mut self, depth: usize, obj: bool) -> usize {
        let open = self.peek().unwrap().clone();
        self.stack.push((self.i, obj));
        self.i += 1;
        let close = if obj { Tk::RBrace } else { Tk::RBrack };
        let wrong = if obj { Tk::RBrack } else { Tk::RBrace };
        let mut expecting = true; // expecting a key (object) or element (array)
        let mut last_end = open.e;
        let mut last_comma: Option<Token> = None;
        let mut first = true;
        loop {
            let Some(tk) = self.peek().cloned() else {
                // EOF: reported by the caller from the stack.
                return self.t.len();
            };
            if tk.k == close {
                if let Some(c) = last_comma.take() {
                    self.trailing_comma(&c, obj);
                }
                self.stack.pop();
                self.i += 1;
                return tk.e;
            }
            if tk.k == wrong {
                // Computed only here: counting lines for every container made large files O(n²).
                let open_line = line_of(&self.nls, open.s);
                let (o, c) = if obj { ('{', '}') } else { ('[', ']') };
                self.diags.push(
                    Diag::new("json.mismatched_bracket", format!("'{}' closes the '{}' opened on line {}", self.txt(&tk), o, open_line), tk.s, tk.e)
                        .explain(format!("The innermost open container started with '{}' on line {}, so it must be closed with '{}'. Brackets and braces must be closed in the reverse order they were opened.", o, open_line, c))
                        .cause("A closing bracket was typed wrong, or an element/property was deleted together with one of its brackets.")
                        .recommend(format!("Replace '{}' with '{}' (or add the missing opening bracket).", self.txt(&tk), c))
                        .steps(&["Use the editor's bracket matching (Ctrl+Shift+\\ in VS Code) to check which bracket pairs with which.", "Apply the fix if the structure above is otherwise correct."])
                        .edit(format!("Replace with '{}'", c), vec![ed(tk.s, tk.e, c.to_string())]),
                );
                self.stack.pop();
                self.i += 1;
                return tk.e;
            }
            if tk.k == Tk::Comma {
                if expecting {
                    let what = if first {
                        "directly after the opening bracket"
                    } else {
                        "twice in a row"
                    };
                    self.diags.push(
                        Diag::new("json.extra_comma", format!("Comma {} (empty element)", what), tk.s, tk.e)
                            .explain("Each comma must separate two values. A doubled comma or a comma right after '{' / '[' leaves an empty element, which JSON does not allow.")
                            .cause("A value was deleted but its comma was left behind.")
                            .recommend("Remove the extra comma.")
                            .steps(&["Apply the fix."])
                            .edit("Remove the extra comma", vec![ed(tk.s, tk.e, "")]),
                    );
                    self.i += 1;
                    continue;
                }
                expecting = true;
                last_comma = Some(tk.clone());
                self.i += 1;
                continue;
            }
            if !Self::starts_value(tk.k) && tk.k != Tk::Other {
                // ':' or '=' where a key/value was expected.
                self.diags.push(
                    Diag::new(
                        "json.unexpected_token",
                        format!("Unexpected '{}'", self.txt(&tk)),
                        tk.s,
                        tk.e,
                    )
                    .explain("This punctuation is not allowed at this position.")
                    .recommend("Remove it or add the missing key/value before it.")
                    .steps(&["Check the property just before this position."]),
                );
                self.i += 1;
                continue;
            }
            if !expecting {
                self.missing_comma(last_end, &tk, obj);
            }
            last_comma = None;
            first = false;
            if obj {
                // key
                match tk.k {
                    Tk::Str => {}
                    Tk::Word | Tk::Num => self.word_value(&tk, true),
                    Tk::LBrace | Tk::LBrack => {
                        self.diags.push(
                            Diag::new("json.value_without_key", "Value in an object has no property name", tk.s, tk.e)
                                .explain("Inside { } every value needs a \"name\": in front of it. If this should be a list of values, the container must be [ ] instead of { }.")
                                .recommend("Add a property name, or change the surrounding braces to square brackets.")
                                .steps(&["Decide whether the container is an object (named properties) or an array (a list).", "Add \"name\": before the value, or change { } to [ ]."]),
                        );
                        last_end = self.value(depth + 1).unwrap_or(tk.e);
                        expecting = false;
                        continue;
                    }
                    _ => {}
                }
                self.i += 1;
                let key_end = tk.e;
                match self.kind() {
                    Some(Tk::Colon) => self.i += 1,
                    Some(Tk::Equals) => {
                        let eq = self.peek().unwrap().clone();
                        self.diags.push(
                            Diag::new("json.equals_instead_of_colon", "'=' used instead of ':' between name and value", eq.s, eq.e)
                                .explain("JSON separates a property name from its value with a colon. '=' is INI / .env / programming-language syntax.")
                                .cause("Content converted from an INI/.env file or written from memory.")
                                .recommend("Replace '=' with ':'.")
                                .steps(&["Apply the fix."])
                                .edit("Replace '=' with ':'", vec![ed(eq.s, eq.e, ":")]),
                        );
                        self.i += 1;
                    }
                    Some(k) if Self::starts_value(k) => {
                        let nx = self.peek().unwrap().clone();
                        self.diags.push(
                            Diag::new(
                                "json.missing_colon",
                                "Missing ':' after property name",
                                key_end,
                                nx.s,
                            )
                            .explain(
                                "A property name must be followed by a colon and then the value.",
                            )
                            .recommend("Insert ':' after the name.")
                            .steps(&["Apply the fix."])
                            .edit("Insert ':'", vec![ed(key_end, key_end, ":")]),
                        );
                    }
                    _ => {
                        self.diags.push(
                            Diag::new("json.missing_value", "Property has a name but no value", tk.s, key_end)
                                .explain("Every property needs a value after the colon. Use null if the value is intentionally empty.")
                                .recommend("Add a value (or null) after the name, or remove the property.")
                                .steps(&["Add the intended value, or null.", "If the property is not needed, delete the whole line."]),
                        );
                        last_end = key_end;
                        expecting = false;
                        continue;
                    }
                }
                match self.kind() {
                    Some(k) if Self::starts_value(k) || k == Tk::Other => {
                        last_end = self.value(depth + 1).unwrap_or(key_end);
                    }
                    _ => {
                        let at = self.peek().map(|t| t.s).unwrap_or(self.t.len());
                        self.diags.push(
                            Diag::new("json.missing_value", "Property has a name but no value", tk.s, at.max(key_end))
                                .explain("Every property needs a value after the colon. Use null if the value is intentionally empty.")
                                .recommend("Add a value (or null) after the colon, or remove the property.")
                                .steps(&["Add the intended value, or null."]),
                        );
                        last_end = key_end;
                    }
                }
            } else {
                last_end = self.value(depth + 1).unwrap_or(tk.e);
            }
            expecting = false;
            if self.depth_exceeded {
                return self.t.len();
            }
        }
    }

    fn trailing_comma(&mut self, c: &Token, obj: bool) {
        self.diags.push(
            Diag::new("json.trailing_comma", "Trailing comma in JSON", c.s, c.e)
                .explain(format!("JSON does not allow a comma after the last {} (JavaScript and many config formats do). Strict parsers such as Python's json, Node's JSON.parse, PowerShell's ConvertFrom-Json (5.1) and npm reject the file.", if obj { "property of an object" } else { "element of an array" }))
                .cause("A property was removed or reordered and its comma left behind.")
                .recommend("Remove the trailing comma.")
                .steps(&["Apply the fix.", "Re-run LogMind: other trailing commas in the file are listed separately."])
                .edit("Remove the trailing comma", vec![ed(c.s, c.e, "")]),
        );
    }

    fn run(mut self) -> (Vec<Diag>, bool) {
        if self.toks.is_empty() {
            return (self.diags, false);
        }
        let first_end = self.value(0);
        if self.depth_exceeded {
            return (self.diags, true);
        }
        // Unclosed containers at EOF.
        if !self.stack.is_empty() {
            let closers: String = self
                .stack
                .iter()
                .rev()
                .map(|&(_, o)| if o { '}' } else { ']' })
                .collect();
            let (ti, o) = self.stack[0];
            let opener = self.toks[ti].clone();
            let innermost = self.toks[self.stack.last().unwrap().0].clone();
            let at = self.t.trim_end().len();
            let mut d = Diag::new("json.unclosed", format!("{} never closed: '{}' opened on line {}{}", if o { "Object" } else { "Array" }, if o { '{' } else { '[' }, line_of(&self.nls, innermost.s), if self.stack.len() > 1 { format!(" ({} containers left open)", self.stack.len()) } else { String::new() }), innermost.s, innermost.e)
                .explain("The document ends while one or more objects/arrays are still open. Either closing brackets are missing at the end, or the file was cut off while being written (disk full, crash, interrupted download or copy).")
                .cause("Missing closing bracket(s) or a truncated file.")
                .recommend(format!("Add the missing closer(s) {} at the correct place.", closers))
                .steps(&["Check whether the end of the file is complete (compare with a backup or the program that wrote it).", "If it is complete, apply the fix to append the missing closers.", "If it was truncated, restore or regenerate the file instead: appending brackets would hide lost data."])
                .edit(format!("Append the missing closer(s) {}", closers), vec![ed(at, at, format!("\n{}", closers))])
                .side("If the file was truncated, the repaired document parses but data written after the cut-off point is still missing.");
            if opener.s != innermost.s {
                d.cause = format!(
                    "{} The outermost unclosed container starts on line {}.",
                    d.cause,
                    line_of(&self.nls, opener.s)
                );
            }
            self.diags.push(d);
        } else if let Some(_end) = first_end {
            // Content after the top-level value.
            if let Some(tk) = self.peek().cloned() {
                if matches!(tk.k, Tk::RBrace | Tk::RBrack) {
                    let rest: Vec<Token> = self.toks[self.i..].to_vec();
                    let only_closers = rest.iter().all(|t| matches!(t.k, Tk::RBrace | Tk::RBrack));
                    let edits = if only_closers {
                        rest.iter().map(|t| ed(t.s, t.e, "")).collect()
                    } else {
                        vec![ed(tk.s, tk.e, "")]
                    };
                    self.diags.push(
                        Diag::new("json.extra_closing_bracket", format!("Extra closing '{}' after the end of the document", self.txt(&tk)), tk.s, tk.e)
                            .explain("The top-level value is already complete at this point, so this bracket has no matching opener.")
                            .cause("An opening bracket was deleted, or a closer was duplicated while editing.")
                            .recommend("Remove the extra bracket — or, if a block lost its opening bracket, add it back.")
                            .steps(&["Use bracket matching to confirm which opener is missing.", "Apply the fix if the closer is simply duplicated."])
                            .edit("Remove the unmatched closing bracket(s)", edits),
                    );
                } else if Self::starts_value(tk.k) {
                    self.diags.push(
                        Diag::new("json.multiple_values", "More than one top-level value", tk.s, tk.e)
                            .explain("A JSON document contains exactly one value. A second value starts here. If each line is a separate record, this is JSON Lines (NDJSON), which needs a different reader and the .jsonl extension.")
                            .cause("Several JSON documents were concatenated, or log/streaming output was saved as .json.")
                            .recommend("Wrap the values in an array [ … ] separated by commas, or rename the file to .jsonl and read it line by line.")
                            .steps(&["Decide whether the consumer expects one document or one record per line.", "For one document: wrap all values in [ ] and separate them with commas.", "For records: rename to .jsonl."]),
                    );
                }
            }
        }
        (self.diags, false)
    }
}

pub struct Diagnosis {
    pub diags: Vec<Diag>,
    pub comments: Vec<(usize, usize)>,
    pub too_deep: bool,
}

/// Run the tolerant lexer + parser. `text` is the decoded document (BOM already removed).
pub fn diagnose(text: &str) -> Diagnosis {
    let lx = Lexer {
        t: text,
        i: 0,
        toks: vec![],
        diags: vec![],
        comments: vec![],
    };
    let (toks, mut diags, comments) = lx.run();
    let p = Parser {
        t: text,
        toks,
        i: 0,
        diags: vec![],
        stack: vec![],
        depth_exceeded: false,
        nls: text
            .bytes()
            .enumerate()
            .filter(|(_, b)| *b == b'\n')
            .map(|(i, _)| i)
            .collect(),
    };
    let (pd, too_deep) = p.run();
    diags.extend(pd);
    diags.sort_by_key(|d| d.start);
    diags.truncate(200);
    Diagnosis {
        diags,
        comments,
        too_deep,
    }
}

/// Merge non-overlapping edits from all diagnostics (for a combined repair).
pub fn combined_edits(diags: &[Diag]) -> Vec<TextEdit> {
    let mut all: Vec<TextEdit> = diags.iter().flat_map(|d| d.edits.iter().cloned()).collect();
    all.sort_by_key(|e| (e.start, e.end));
    let mut out: Vec<TextEdit> = vec![];
    for e in all {
        if let Some(last) = out.last() {
            if e.start < last.end
                || (e.start == last.start && e.end == last.end)
                || (e.start == e.end && e.start == last.end && last.start == last.end)
            {
                continue;
            }
        }
        out.push(e);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rules(t: &str) -> Vec<&'static str> {
        diagnose(t).diags.iter().map(|d| d.rule).collect()
    }
    fn repaired(t: &str) -> String {
        crate::remediation::apply_edits(t, &combined_edits(&diagnose(t).diags)).unwrap()
    }
    fn valid(t: &str) -> bool {
        serde_json::from_str::<serde_json::Value>(t).is_ok()
    }
    #[test]
    fn windows_paths() {
        let t = r#"{"log": "C:\Users\app\logs", "ok": "C:\\x"}"#;
        assert_eq!(rules(t), vec!["json.windows_path_backslash"]);
        assert!(valid(&repaired(t)));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&repaired(t)).unwrap()["log"],
            "C:\\Users\\app\\logs"
        );
        let t = r#"{"cs": "Server=.\SQLEXPRESS;Database=App"}"#;
        assert_eq!(rules(t), vec!["json.windows_path_backslash"]);
        // valid JSON but wrong meaning
        let t = r#"{"dir": "C:\new\temp"}"#;
        assert!(valid(t));
        assert_eq!(rules(t), vec!["json.windows_path_escape_trap"]);
        assert!(rules(r#"{"re": "\\d+\n"}"#).is_empty());
        // A path with both invalid escapes (\U, \S) and a valid-looking one (\n): every
        // separator must be doubled, otherwise "new" silently becomes a line break.
        let t = r#"{"root": "C:\Users\Shop\new\data", "ok": "C:\\x"}"#;
        let v: serde_json::Value = serde_json::from_str(&repaired(t)).unwrap();
        assert_eq!(v["root"], "C:\\Users\\Shop\\new\\data");
        assert_eq!(v["ok"], "C:\\x");
    }
    #[test]
    fn many_errors_in_one_pass_and_full_repair() {
        let t = "{\n  // comment\n  name: 'app',\n  \"debug\": True\n  \"port\": 08080,\n  \"tags\": [1, 2,],\n}\n";
        let r = rules(t);
        for x in [
            "json.unquoted_key",
            "json.single_quotes",
            "json.non_json_literal",
            "json.missing_comma",
            "json.leading_zero",
            "json.trailing_comma",
        ] {
            assert!(r.contains(&x), "{} missing in {:?}", x, r);
        }
        let d = diagnose(t);
        assert_eq!(d.comments.len(), 1);
        let fixed = repaired(t);
        let no_comments = super::super::structured::strip_json_comments(&fixed);
        assert!(valid(&no_comments), "{}", fixed);
    }
    #[test]
    fn unclosed_mismatched_extra() {
        let t = "{\n \"a\": [1, 2,\n \"b\": 3\n";
        let r = rules(t);
        assert!(r.contains(&"json.unclosed"), "{:?}", r);
        assert!(rules("{\"a\": [1, 2}").contains(&"json.mismatched_bracket"));
        assert_eq!(rules("{\"a\": 1}}"), vec!["json.extra_closing_bracket"]);
        assert!(valid(&repaired("{\"a\": 1}}")));
        assert!(valid(&repaired("{\"a\": {\"b\": [1\n")));
        assert_eq!(
            rules("{\"a\": 1}\n{\"a\": 2}\n"),
            vec!["json.multiple_values"]
        );
    }
    #[test]
    fn smart_quotes_literals_numbers_whitespace() {
        assert_eq!(rules("{\u{201C}a\u{201D}: 1}"), vec!["json.smart_quotes"]);
        assert!(valid(&repaired("{\u{201C}a\u{201D}: \u{201C}x\u{201D}}")));
        assert_eq!(
            rules("{\"a\": NaN, \"b\": 0x1F, \"c\": .5, \"d\": +1, \"e\": undefined}").len(),
            5
        );
        assert!(valid(&repaired("{\"a\": 0x1F, \"c\": .5, \"d\": +1}")));
        assert_eq!(
            rules("{\"a\":\u{00A0}1}"),
            vec!["json.invisible_whitespace"]
        );
        assert!(valid(&repaired("{\"a\":\u{00A0}1}")));
        assert_eq!(rules("{\"a\" = 1}"), vec!["json.equals_instead_of_colon"]);
        assert_eq!(rules("{\"a\": \"x\ty\"}"), vec!["json.control_character"]);
        assert!(rules("{\"a\": \"unterminated,\n \"b\": 1}").contains(&"json.unterminated_string"));
        assert!(rules("[1,,2]").contains(&"json.extra_comma"));
    }
    #[test]
    fn valid_documents_produce_nothing() {
        for t in [
            "{}",
            "[]",
            "{\"a\": [1, -2.5e3, true, null, {\"b\": \"\\u00e9\\n\"}]}",
            "\"s\"",
            "  42  ",
        ] {
            assert!(rules(t).is_empty(), "{} -> {:?}", t, rules(t));
        }
    }
    #[test]
    fn dialects() {
        assert_eq!(
            dialect_for("src/appsettings.Development.json"),
            Dialect::DotNet
        );
        assert_eq!(dialect_for("proj/.vscode/launch.json"), Dialect::Jsonc);
        assert_eq!(dialect_for("tsconfig.base.json"), Dialect::Jsonc);
        assert_eq!(dialect_for("package.json"), Dialect::Strict);
    }
}
