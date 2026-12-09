//! File-kind detection, binary detection and text decoding. Never executes anything.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Code(Lang),
    Json,
    Yaml,
    Toml,
    Xml,
    Ini,
    Csv,
    Env,
    Log,
    Markdown,
    Text,
    Pdf,
    Docx,
    Xlsx,
    Binary,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lang {
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Html,
    Css,
    Php,
    Java,
    C,
    Cpp,
    CSharp,
    Rust,
    Go,
    Sql,
    Bash,
    PowerShell,
}

impl Lang {
    pub fn name(&self) -> &'static str {
        match self {
            Lang::Python => "Python",
            Lang::JavaScript => "JavaScript",
            Lang::TypeScript => "TypeScript",
            Lang::Tsx => "TSX",
            Lang::Html => "HTML",
            Lang::Css => "CSS",
            Lang::Php => "PHP",
            Lang::Java => "Java",
            Lang::C => "C",
            Lang::Cpp => "C++",
            Lang::CSharp => "C#",
            Lang::Rust => "Rust",
            Lang::Go => "Go",
            Lang::Sql => "SQL",
            Lang::Bash => "Bash",
            Lang::PowerShell => "PowerShell",
        }
    }
    pub fn all() -> &'static [Lang] {
        use Lang::*;
        &[
            Python, JavaScript, TypeScript, Tsx, Html, Css, Php, Java, C, Cpp, CSharp, Rust, Go,
            Sql, Bash, PowerShell,
        ]
    }
    pub fn line_comment(&self) -> &'static str {
        match self {
            Lang::Python | Lang::Bash | Lang::PowerShell => "#",
            Lang::Sql => "--",
            Lang::Html | Lang::Css => "",
            _ => "//",
        }
    }
}

impl FileKind {
    pub fn label(&self) -> String {
        match self {
            FileKind::Code(l) => l.name().to_string(),
            other => format!("{:?}", other).to_uppercase(),
        }
    }
    pub fn is_text(&self) -> bool {
        !matches!(
            self,
            FileKind::Pdf | FileKind::Docx | FileKind::Xlsx | FileKind::Binary
        )
    }
    /// Parse a user-supplied kind hint (used for pasted text).
    pub fn from_hint(s: &str) -> Option<FileKind> {
        let s = s.to_ascii_lowercase();
        let s = s
            .strip_prefix("code(")
            .and_then(|x| x.strip_suffix(')'))
            .map(|x| x.to_string())
            .unwrap_or(s);
        let s = if s == "javascript" {
            "js".to_string()
        } else if s == "typescript" {
            "ts".to_string()
        } else if s == "csharp" {
            "cs".to_string()
        } else if s == "cpp" {
            "cpp".to_string()
        } else if s == "powershell" {
            "ps1".to_string()
        } else {
            s
        };
        Some(match s.as_str() {
            "json" => FileKind::Json,
            "yaml" | "yml" => FileKind::Yaml,
            "toml" => FileKind::Toml,
            "xml" => FileKind::Xml,
            "ini" => FileKind::Ini,
            "csv" => FileKind::Csv,
            "env" => FileKind::Env,
            "log" => FileKind::Log,
            "markdown" | "md" => FileKind::Markdown,
            "text" | "txt" => FileKind::Text,
            other => FileKind::Code(lang_from_ext(other).or_else(|| lang_from_name(other))?),
        })
    }
}

fn lang_from_name(s: &str) -> Option<Lang> {
    Lang::all()
        .iter()
        .copied()
        .find(|l| l.name().eq_ignore_ascii_case(s))
}

pub fn lang_from_ext(ext: &str) -> Option<Lang> {
    Some(match ext {
        "py" | "pyw" | "pyi" => Lang::Python,
        "js" | "mjs" | "cjs" | "jsx" => Lang::JavaScript,
        "ts" | "mts" | "cts" => Lang::TypeScript,
        "tsx" => Lang::Tsx,
        "html" | "htm" => Lang::Html,
        "css" => Lang::Css,
        "php" | "phtml" => Lang::Php,
        "java" => Lang::Java,
        "c" | "h" => Lang::C,
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => Lang::Cpp,
        "cs" => Lang::CSharp,
        "rs" => Lang::Rust,
        "go" => Lang::Go,
        "sql" => Lang::Sql,
        "sh" | "bash" => Lang::Bash,
        "ps1" | "psm1" | "psd1" => Lang::PowerShell,
        _ => return None,
    })
}

/// Returns true when the bytes should be treated as binary.
pub fn looks_binary(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return false; // UTF-16 with BOM
    }
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0) {
        return true;
    }
    if sample.is_empty() {
        return false;
    }
    if std::str::from_utf8(sample).is_ok() {
        return false;
    }
    // Allow a truncated multi-byte sequence at the sample end.
    if let Err(e) = std::str::from_utf8(sample) {
        if e.error_len().is_none() && bytes.len() > sample.len() {
            return false;
        }
    }
    let ctrl = sample
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0D && b < 0x20) || b == 0x7F)
        .count();
    ctrl * 100 / sample.len() > 10
}

pub fn detect(name: &str, bytes: &[u8]) -> FileKind {
    let lower = name.to_ascii_lowercase();
    let base = lower
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&lower)
        .to_string();
    let ext = base
        .rsplit_once('.')
        .map(|(_, e)| e.to_string())
        .unwrap_or_default();

    // Magic bytes first: extension may lie.
    if bytes.starts_with(b"%PDF-") {
        return FileKind::Pdf;
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return match ext.as_str() {
            "docx" => FileKind::Docx,
            "xlsx" => FileKind::Xlsx,
            _ => FileKind::Binary,
        };
    }
    if looks_binary(bytes) {
        return FileKind::Binary;
    }
    if base == ".env" || base.starts_with(".env.") || ext == "env" {
        return FileKind::Env;
    }
    if base == "dockerfile" || base == "makefile" {
        return FileKind::Text;
    }
    if let Some(l) = lang_from_ext(&ext) {
        return FileKind::Code(l);
    }
    match ext.as_str() {
        "json" | "jsonc" => return FileKind::Json,
        "yaml" | "yml" => return FileKind::Yaml,
        "toml" => return FileKind::Toml,
        "xml" | "xsd" | "csproj" | "config" | "plist" | "svg" => return FileKind::Xml,
        "ini" | "cfg" | "conf" | "properties" => return FileKind::Ini,
        "csv" | "tsv" => return FileKind::Csv,
        "log" | "out" | "err" | "trace" | "dmp" => return FileKind::Log,
        "md" | "markdown" => return FileKind::Markdown,
        "txt" => return sniff_text(bytes, FileKind::Text),
        _ => {}
    }
    if base == "requirements.txt" || base.ends_with("requirements.txt") {
        return FileKind::Text;
    }
    sniff_text(bytes, FileKind::Unknown)
}

/// Content sniffing for extension-less or .txt inputs.
fn sniff_text(bytes: &[u8], default: FileKind) -> FileKind {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]);
    let t = head.trim_start();
    if t.starts_with("#!") {
        let first = t.lines().next().unwrap_or("");
        if first.contains("python") {
            return FileKind::Code(Lang::Python);
        }
        if first.contains("bash") || first.ends_with("/sh") {
            return FileKind::Code(Lang::Bash);
        }
        if first.contains("node") {
            return FileKind::Code(Lang::JavaScript);
        }
    }
    if t.starts_with("<?xml") {
        return FileKind::Xml;
    }
    if (t.starts_with('{') || t.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(bytes)).is_ok()
    {
        return FileKind::Json;
    }
    if crate::analyzers::log::looks_like_log(&head) {
        return FileKind::Log;
    }
    default
}

/// Decode text with BOM awareness. Returns (text, encoding label).
pub fn decode(bytes: &[u8]) -> (String, &'static str) {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return (String::from_utf8_lossy(rest).into_owned(), "UTF-8 (BOM)");
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        let le = bytes[0] == 0xFF;
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        return (
            String::from_utf16_lossy(&units),
            if le { "UTF-16LE" } else { "UTF-16BE" },
        );
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_string(), "UTF-8"),
        Err(_) => (
            bytes.iter().map(|&b| b as char).collect(),
            "Latin-1 (fallback)",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_by_extension_and_magic() {
        assert_eq!(detect("a.py", b"print(1)"), FileKind::Code(Lang::Python));
        assert_eq!(detect("x.json", b"{}"), FileKind::Json);
        assert_eq!(detect("fake.txt", b"%PDF-1.7 ..."), FileKind::Pdf);
        assert_eq!(detect("a.bin", &[0, 1, 2, 3, 0, 0]), FileKind::Binary);
        assert_eq!(detect(".env", b"A=1"), FileKind::Env);
        assert_eq!(
            detect("noext", b"#!/usr/bin/env python3\nprint(1)"),
            FileKind::Code(Lang::Python)
        );
        assert_eq!(detect("data", b"{\"a\": 1}"), FileKind::Json);
        assert_eq!(
            detect("evil.png.py", &[0x89, b'P', b'N', b'G', 0, 0, 0]),
            FileKind::Binary
        );
    }
    #[test]
    fn decodes_utf16_and_bom() {
        let (t, e) = decode(&[0xFF, 0xFE, b'h', 0, b'i', 0]);
        assert_eq!(t, "hi");
        assert_eq!(e, "UTF-16LE");
        let (t, e) = decode(&[0xEF, 0xBB, 0xBF, b'x']);
        assert_eq!((t.as_str(), e), ("x", "UTF-8 (BOM)"));
        let (_, e) = decode(&[0xE9, b'a']);
        assert_eq!(e, "Latin-1 (fallback)");
    }
    #[test]
    fn empty_is_not_binary() {
        assert!(!looks_binary(b""));
        assert_eq!(detect("empty.txt", b""), FileKind::Text);
    }
}
