//! Analyzer framework: every analyzer implements [`Analyzer`] and is registered in [`registry`].

pub mod code;
pub mod document;
pub mod eventlog;
pub mod hygiene;
pub mod json_doctor;
pub mod log;
pub mod manifest;
pub mod security;
pub mod structured;
pub mod winfiles;

use crate::detect::FileKind;
use crate::input::SourceFile;
use crate::model::Finding;

pub trait Analyzer: Send + Sync {
    /// Stable identifier, e.g. `json`.
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str {
        "1"
    }
    fn supports(&self, file: &SourceFile) -> bool;
    fn analyze(&self, file: &SourceFile) -> Vec<Finding>;
}

pub fn registry() -> Vec<Box<dyn Analyzer>> {
    vec![
        Box::new(structured::JsonAnalyzer),
        Box::new(structured::YamlAnalyzer),
        Box::new(structured::TomlAnalyzer),
        Box::new(structured::XmlAnalyzer),
        Box::new(structured::IniAnalyzer),
        Box::new(structured::CsvAnalyzer),
        Box::new(structured::EnvAnalyzer),
        Box::new(manifest::ManifestAnalyzer),
        Box::new(code::SyntaxAnalyzer),
        Box::new(code::python::PythonAnalyzer),
        Box::new(code::javascript::JsAnalyzer),
        Box::new(security::SecurityAnalyzer),
        Box::new(security::SecretAnalyzer),
        Box::new(eventlog::EventLogAnalyzer),
        Box::new(log::LogAnalyzer),
        Box::new(document::DocumentAnalyzer),
        Box::new(hygiene::HygieneAnalyzer),
        Box::new(winfiles::WinFilesAnalyzer),
    ]
}

/// Support level description per kind, used by FileInfo and the support matrix.
pub fn support_level(kind: FileKind) -> &'static str {
    use crate::detect::Lang::*;
    match kind {
        FileKind::Code(Python)
        | FileKind::Code(JavaScript)
        | FileKind::Code(TypeScript)
        | FileKind::Code(Tsx) => "full-parser+semantic",
        FileKind::Code(_) => "parser+security-rules",
        FileKind::Json | FileKind::Yaml | FileKind::Toml | FileKind::Xml | FileKind::Csv => {
            "parser"
        }
        FileKind::Ini | FileKind::Env => "parser (built-in)",
        FileKind::Log => "log-engine",
        FileKind::Markdown => "structure-checks",
        FileKind::Docx | FileKind::Xlsx => "text-extraction (secret scan only)",
        FileKind::Text => "secret-scan + manifest (if recognised)",
        FileKind::Pdf => "identified only (not analyzed)",
        FileKind::Binary => "identified only (never decoded)",
        FileKind::Unknown => "secret-scan only",
    }
}

/// Helper used by analyzers: attach context lines.
pub fn with_ctx(f: Finding, file: &SourceFile) -> Finding {
    let ctx = file.context(f.line, 2);
    f.context(ctx)
}

/// Strip quoted strings and trailing line comments from a code line so regex rules do not fire
/// on comments. Strings are replaced with `""` placeholders keeping length roughly stable.
pub fn code_only(line: &str, comment: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_str: Option<char> = None;
    let cbytes: Vec<char> = comment.chars().collect();
    let mut buf: Vec<char> = Vec::new();
    while let Some(c) = chars.next() {
        if let Some(q) = in_str {
            if c == '\\' {
                chars.next();
                continue;
            }
            if c == q {
                in_str = None;
                out.push(q);
            }
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            in_str = Some(c);
            out.push(c);
            continue;
        }
        if !cbytes.is_empty() && c == cbytes[0] {
            buf.clear();
            buf.push(c);
            let mut ok = true;
            for &cc in &cbytes[1..] {
                if chars.peek() == Some(&cc) {
                    buf.push(chars.next().unwrap());
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                break;
            }
            out.extend(buf.iter());
            continue;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_only_strips_comments_and_strings() {
        assert_eq!(code_only("x = 'a # b' # c", "#"), "x = '' ");
        assert_eq!(code_only("a / b // c", "//"), "a / b ");
        assert_eq!(code_only("\"esc\\\"aped\" + y", "//"), "\"\" + y");
    }
}
