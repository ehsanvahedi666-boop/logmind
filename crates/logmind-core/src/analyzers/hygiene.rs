//! Text hygiene: encoding, line endings and invisible characters — the class of problems that
//! makes a file "look right" in an editor and still fail in the tool that reads it. Most of these
//! come from Windows defaults (PowerShell 5.1 writes UTF-16LE with `>`, Notepad adds a BOM,
//! Git for Windows checks files out with CRLF) or from text pasted out of web pages and chats.

use super::Analyzer;
use crate::detect::{FileKind, Lang};
use crate::input::SourceFile;
use crate::model::*;

pub struct HygieneAnalyzer;

fn ext(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_shell(f: &SourceFile) -> bool {
    f.kind == FileKind::Code(Lang::Bash) || f.text.starts_with("#!")
}
fn is_batch(f: &SourceFile) -> bool {
    matches!(ext(&f.path).as_str(), "bat" | "cmd")
}
fn is_config(f: &SourceFile) -> bool {
    matches!(
        f.kind,
        FileKind::Json | FileKind::Yaml | FileKind::Toml | FileKind::Env | FileKind::Ini
    )
}
fn is_code(f: &SourceFile) -> bool {
    matches!(f.kind, FileKind::Code(_))
}

impl Analyzer for HygieneAnalyzer {
    fn id(&self) -> &'static str {
        "hygiene"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind.is_text()
            && !f.text.is_empty()
            && !matches!(f.kind, FileKind::Docx | FileKind::Xlsx | FileKind::Pdf)
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let mut out = vec![];
        encoding(f, &mut out);
        line_endings(f, &mut out);
        characters(f, &mut out);
        out
    }
}

fn enc_fix(to: &str, why: &str) -> FixProposal {
    let mut p = FixProposal::new(
        format!("Re-save the file as {}", to),
        vec![],
        why.to_string(),
    );
    p.output_encoding = Some(to.to_string());
    p
}

fn encoding(f: &SourceFile, out: &mut Vec<Finding>) {
    let e = ext(&f.path);
    let enc = f.encoding.as_str();
    let non_ascii = !f.text.is_ascii();
    match enc {
        "UTF-16LE" | "UTF-16BE" => {
            // .reg, PowerShell scripts and XML legitimately use UTF-16; data/config/code rarely do.
            if matches!(
                e.as_str(),
                "reg" | "ps1" | "psm1" | "psd1" | "xml" | "config" | "manifest" | "inf"
            ) || f.kind == FileKind::Log
                || f.kind == FileKind::Text
            {
                return;
            }
            let sev = if is_config(f) || is_code(f) || is_shell(f) {
                Severity::High
            } else {
                Severity::Medium
            };
            out.push(
                Finding::new("text.utf16", "hygiene", Category::Configuration, sev, Confidence::Verified, format!("File is encoded as {} — most tools expect UTF-8", enc), &f.path, 1, 1)
                    .evidence(Evidence::new("encoding", format!("Byte-order mark {} at offset 0", if enc == "UTF-16LE" { "FF FE" } else { "FE FF" })))
                    .explain("The file is stored as UTF-16 (two bytes per character). Node.js, Python, Go, Docker, Git diff, YAML/TOML/JSON parsers and most CI tools read UTF-8 and see the file as binary garbage or fail with \"Unexpected token\" / \"invalid start byte\" at the very first character.")
                    .cause("Written by Windows PowerShell 5.1 (`>`, `Out-File`, `Set-Content -Encoding Unicode`) or saved as \"Unicode\" in Notepad.", "Windows PowerShell 5.1 defaults to UTF-16LE for redirection; PowerShell 7 defaults to UTF-8 without BOM.")
                    .impact("The program that reads this file cannot parse it.")
                    .recommend("Convert the file to UTF-8 without BOM (the proposed fix does this losslessly).")
                    .steps([
                        "Apply the fix, or in VS Code: click the encoding in the status bar > Save with Encoding > UTF-8.",
                        "When generating files from PowerShell 5.1 use: Out-File -Encoding utf8 (adds a BOM) or [IO.File]::WriteAllText(path, text) (no BOM); PowerShell 7+: Out-File -Encoding utf8NoBOM.",
                        "Re-run the tool that failed.",
                    ])
                    .fix(enc_fix("UTF-8", "Only the encoding changes; the characters stay the same.")),
            );
        }
        "UTF-8 (BOM)" => {
            let (sev, why) = if is_shell(f) {
                (Severity::High, "The kernel only recognises a shebang (#!) at byte 0; with a BOM before it the script fails with \"#!/bin/bash: not found\" or runs under the wrong shell.")
            } else if f.kind == FileKind::Json {
                (Severity::Medium, "RFC 8259 forbids a BOM in JSON. JSON.parse in Node.js, Python's json.load without utf-8-sig, jq and Go fail with \"Unexpected token \u{FEFF}\" / \"Unexpected UTF-8 BOM\" even though the file looks valid. .NET and VS Code accept it, which is why the problem appears only on some machines.")
            } else if f.kind == FileKind::Env {
                (Severity::Medium, "The first variable name becomes \"\u{FEFF}NAME\", so it silently never gets set (docker compose, dotenv, systemd).")
            } else if matches!(f.kind, FileKind::Yaml | FileKind::Toml)
                || f.kind == FileKind::Code(Lang::Python)
                || f.kind == FileKind::Code(Lang::Php)
            {
                (Severity::Low, "Most parsers accept the BOM, but some (PHP outputs it before headers, older YAML/TOML libraries, string comparisons of the first key) do not.")
            } else {
                return; // CSV/PowerShell/C#/XML: the BOM is useful or harmless.
            };
            out.push(
                Finding::new("text.utf8_bom", "hygiene", Category::Configuration, sev, Confidence::Verified, "UTF-8 byte-order mark (BOM) at the start of the file", &f.path, 1, 1)
                    .evidence(Evidence::new("encoding", "Bytes EF BB BF at offset 0"))
                    .explain(why)
                    .cause("Saved by Notepad (Windows 10 and older), Visual Studio, or PowerShell `-Encoding UTF8`.", "Windows editors and PowerShell 5.1 add a BOM to mark UTF-8.")
                    .recommend("Remove the BOM (save as \"UTF-8\", not \"UTF-8 with BOM\").")
                    .steps(["Apply the fix, or in VS Code: status bar encoding > Save with Encoding > UTF-8.", "In Notepad++: Encoding > UTF-8 (without BOM), then save."])
                    .fix(enc_fix("UTF-8", "Removes the 3 invisible BOM bytes; the content is unchanged.")),
            );
        }
        "Latin-1 (fallback)" => {
            let sev = if is_config(f) || f.kind == FileKind::Xml {
                Severity::High
            } else if is_code(f) {
                Severity::Medium
            } else {
                Severity::Low
            };
            let line = f
                .text
                .char_indices()
                .find(|(_, c)| !c.is_ascii())
                .map(|(i, _)| f.pos(i))
                .unwrap_or((1, 1));
            out.push(
                Finding::new("text.not_utf8", "hygiene", Category::Configuration, sev, Confidence::Verified, "File is not valid UTF-8 (legacy Windows code page)", &f.path, line.0, line.1)
                    .evidence(Evidence::at("first_non_utf8", "First byte that is not valid UTF-8", &f.path, line.0))
                    .explain("The file contains bytes that are not valid UTF-8, so it was saved in a legacy 8-bit code page (Windows-1252 for Western languages, Windows-1256 for Persian/Arabic, 1251 Cyrillic…). UTF-8 readers fail with \"invalid continuation byte\" / \"stream did not contain valid UTF-8\", or show characters such as Ã© or ???.")
                    .cause("Saved as \"ANSI\" in Notepad or by a program using the system code page.", "The system locale's legacy code page was used instead of UTF-8.")
                    .recommend("Re-open the file with its real encoding and save it as UTF-8. LogMind cannot know which code page was meant, so it does not convert automatically.")
                    .steps([
                        "VS Code: status bar encoding > Reopen with Encoding > choose Windows 1252 (or 1256 for Persian) and check that the text now reads correctly.",
                        "Then: Save with Encoding > UTF-8.",
                        "To prevent it: Windows Settings > Time & language > Language & region > Administrative language settings > Change system locale > \"Beta: Use Unicode UTF-8\".",
                    ]),
            );
        }
        "UTF-8" if non_ascii => {
            if matches!(e.as_str(), "ps1" | "psm1") {
                out.push(
                    Finding::new("text.ps1_utf8_no_bom", "hygiene", Category::Runtime, Severity::Low, Confidence::High, "PowerShell script has non-ASCII characters but no BOM", &f.path, 1, 1)
                        .explain("Windows PowerShell 5.1 reads scripts without a BOM in the system ANSI code page, so non-English text in strings is garbled (Persian becomes Ø³Ù„Ø§Ù…) and quotes like ’ can even break parsing. PowerShell 7 reads them correctly.")
                        .recommend("Save the script as UTF-8 with BOM so both PowerShell 5.1 and 7 read it correctly.")
                        .steps(["Apply the fix, or VS Code: Save with Encoding > UTF-8 with BOM."])
                        .fix(enc_fix("UTF-8 (BOM)", "Adds a 3-byte BOM; PowerShell 7, VS Code and Git handle it.")),
                );
            } else if f.kind == FileKind::Csv {
                out.push(
                    Finding::new("text.csv_excel_bom", "hygiene", Category::Data, Severity::Info, Confidence::High, "CSV with non-ASCII text has no BOM: Excel will show it garbled", &f.path, 1, 1)
                        .explain("Excel opens a CSV without a BOM in the legacy code page, so Persian, Arabic or accented text appears as mojibake (e.g. Ø³Ù„Ø§Ù…). Programs other than Excel are unaffected.")
                        .recommend("If the file is meant for Excel, save it as UTF-8 with BOM (\"CSV UTF-8\" in Excel's Save As).")
                        .fix(enc_fix("UTF-8 (BOM)", "Adds a BOM; Excel then detects UTF-8. Some strict CSV parsers keep the BOM in the first header name.")),
                );
            }
        }
        _ => {}
    }
}

fn line_endings(f: &SourceFile, out: &mut Vec<Finding>) {
    let t = &f.text;
    let crlf = t.matches("\r\n").count();
    let lf = t.matches('\n').count() - crlf;
    let first_crlf_line = || t.find("\r\n").map(|i| f.pos(i).0).unwrap_or(1);
    if is_shell(f) && crlf > 0 {
        let mut p = FixProposal::new(
            "Convert line endings to LF",
            vec![TextEdit {
                start: 0,
                end: t.len(),
                replacement: t.replace("\r\n", "\n"),
            }],
            "Only the invisible line terminators change.",
        );
        p.output_encoding = None;
        out.push(
            Finding::new("text.crlf_in_shell_script", "hygiene", Category::Runtime, Severity::High, Confidence::Verified, format!("Shell script has Windows (CRLF) line endings ({} lines)", crlf), &f.path, first_crlf_line(), 1)
                .explain("Bash treats the trailing carriage return as part of each line, so the script fails on Linux, macOS, WSL and in Docker with errors such as \"$'\\r': command not found\", \"/bin/bash^M: bad interpreter\" or \"syntax error near unexpected token $'do\\r'\".")
                .cause("The file was edited on Windows or checked out by Git for Windows with core.autocrlf=true.", "CRLF line endings in a file executed by a Unix shell.")
                .recommend("Convert the file to LF line endings and stop Git from converting it again.")
                .steps([
                    "Apply the fix, or in VS Code click \"CRLF\" in the status bar and choose LF, then save.",
                    "Add to .gitattributes: *.sh text eol=lf",
                    "Inside Docker/WSL as a quick repair: sed -i 's/\\r$//' script.sh",
                ])
                .fix(p),
        );
    } else if is_batch(f) && crlf == 0 && lf > 0 {
        out.push(
            Finding::new("text.lf_in_batch", "hygiene", Category::Runtime, Severity::Medium, Confidence::Verified, "Batch file has Unix (LF) line endings", &f.path, 1, 1)
                .explain("cmd.exe reads batch files in 512-byte chunks and finds labels by seeking; with LF-only endings GOTO and CALL :label jump to the wrong place or report \"The system cannot find the batch label specified\" at random, depending on file size.")
                .cause("The file was created on Linux/macOS or checked out with core.autocrlf=input.", "LF line endings in a cmd.exe script.")
                .recommend("Convert the file to CRLF line endings.")
                .steps(["Apply the fix, or in VS Code click \"LF\" in the status bar and choose CRLF.", "Add to .gitattributes: *.bat text eol=crlf and *.cmd text eol=crlf"])
                .fix(FixProposal::new("Convert line endings to CRLF", vec![TextEdit { start: 0, end: t.len(), replacement: t.replace('\n', "\r\n") }], "Only the invisible line terminators change.")),
        );
    } else if crlf > 0 && lf > 0 && crlf.min(lf) >= 1 && (is_code(f) || is_config(f)) {
        let majority_crlf = crlf >= lf;
        let fixed = if majority_crlf {
            t.replace("\r\n", "\n").replace('\n', "\r\n")
        } else {
            t.replace("\r\n", "\n")
        };
        out.push(
            Finding::new("text.mixed_line_endings", "hygiene", Category::Style, Severity::Low, Confidence::Verified, format!("Mixed line endings ({} CRLF, {} LF)", crlf, lf), &f.path, 1, 1)
                .explain("Some lines end with CRLF and others with LF. Usually harmless, but it produces noisy diffs, can break heredocs and multi-line strings, and some parsers report wrong line numbers.")
                .recommend(format!("Normalise to {}.", if majority_crlf { "CRLF" } else { "LF" }))
                .steps(["Apply the fix, or use the line-ending selector in your editor's status bar.", "Add a .gitattributes file (e.g. * text=auto) so Git keeps endings consistent."])
                .fix(FixProposal::new(format!("Normalise line endings to {}", if majority_crlf { "CRLF" } else { "LF" }), vec![TextEdit { start: 0, end: t.len(), replacement: fixed }], "Only line terminators change.")),
        );
    }
}

fn characters(f: &SourceFile, out: &mut Vec<Finding>) {
    let t = &f.text;
    let mut bidi = vec![];
    let mut zw = vec![];
    let mut nbsp = vec![];
    for (i, c) in t.char_indices() {
        match c {
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => bidi.push((i, c)),
            '\u{200B}' | '\u{2060}' | '\u{FEFF}' => zw.push((i, c)),
            '\u{00A0}' => nbsp.push(i),
            _ => {}
        }
    }
    // Bidirectional controls in source code: "Trojan Source" (CVE-2021-42574). In prose (Persian or
    // Arabic text, logs, markdown) they are normal, so only code and config are checked.
    if !bidi.is_empty() && (is_code(f) || is_config(f) || is_shell(f)) {
        let (i, c) = bidi[0];
        let (l, col) = f.pos(i);
        let edits = bidi
            .iter()
            .map(|&(i, c)| TextEdit {
                start: i,
                end: i + c.len_utf8(),
                replacement: String::new(),
            })
            .collect();
        out.push(
            Finding::new("text.bidi_control", "hygiene", Category::Security, if is_code(f) { Severity::Critical } else { Severity::High }, Confidence::Verified, format!("Hidden bidirectional control character U+{:04X} ({} in file)", c as u32, bidi.len()), &f.path, l, col)
                .explain("Unicode bidirectional override/isolate characters reorder how text is displayed without changing what the compiler reads. Code can look like a comment or a harmless string in the editor and still execute differently (\"Trojan Source\", CVE-2021-42574).")
                .cause("Pasted from a malicious source, or (rarely) copied from right-to-left text.", "Invisible bidi controls inside source or configuration.")
                .impact("Reviewed code may not be the code that runs.")
                .recommend("Remove the characters and review the affected lines with Unicode highlighting turned on.")
                .steps(["Apply the fix to delete the controls.", "Review the affected line in an editor with Unicode highlighting (VS Code: editor.unicodeHighlight.invisibleCharacters).", "If the file came from outside, check where it came from."])
                .fix(FixProposal::new("Remove the bidirectional control characters", edits, "Right-to-left text in comments or strings may display in a different order afterwards.")),
        );
    }
    if f.kind == FileKind::Json {
        return; // json_doctor reports invisible whitespace between tokens precisely.
    }
    let zw: Vec<_> = zw.into_iter().filter(|&(i, _)| i != 0).collect();
    if !zw.is_empty() && (is_code(f) || is_config(f) || is_shell(f)) {
        let (i, c) = zw[0];
        let (l, col) = f.pos(i);
        let edits = zw
            .iter()
            .map(|&(i, c)| TextEdit {
                start: i,
                end: i + c.len_utf8(),
                replacement: String::new(),
            })
            .collect();
        out.push(
            Finding::new("text.zero_width", "hygiene", Category::Syntax, Severity::Medium, Confidence::Verified, format!("Invisible zero-width character U+{:04X} ({} in file)", c as u32, zw.len()), &f.path, l, col)
                .explain("A zero-width space/word joiner/BOM sits inside the text. It is invisible in editors but makes identifiers, keys and values differ (\"name\" ≠ \"na\u{200B}me\"), causing \"undefined variable\", \"invalid character\" or a setting that silently does not apply.")
                .cause("Copied from a web page, chat app (Telegram, WhatsApp, Slack) or a PDF.", "Invisible Unicode format character.")
                .recommend("Delete the invisible characters.")
                .steps(["Apply the fix.", "In VS Code the character is highlighted when editor.unicodeHighlight.invisibleCharacters is on."])
                .fix(FixProposal::new("Remove zero-width characters", edits, "None: the characters are invisible.")),
        );
    }
    if !nbsp.is_empty()
        && (is_code(f)
            || is_shell(f)
            || matches!(
                f.kind,
                FileKind::Yaml | FileKind::Toml | FileKind::Env | FileKind::Ini
            ))
    {
        let (l, col) = f.pos(nbsp[0]);
        let edits = nbsp
            .iter()
            .map(|&i| TextEdit {
                start: i,
                end: i + 2,
                replacement: " ".into(),
            })
            .collect();
        out.push(
            Finding::new("text.nbsp", "hygiene", Category::Syntax, Severity::Medium, Confidence::High, format!("Non-breaking space (U+00A0) instead of a normal space ({} in file)", nbsp.len()), &f.path, l, col)
                .explain("A non-breaking space looks exactly like a space but is a different character. Python reports \"invalid non-printable character U+00A0\", shells treat it as part of a word (\"command not found\"), and YAML indentation breaks.")
                .cause("Copied from a web page, Word document or chat.", "U+00A0 used as whitespace.")
                .recommend("Replace them with ordinary spaces.")
                .steps(["Apply the fix."])
                .fix(FixProposal::new("Replace non-breaking spaces with spaces", edits, "Non-breaking spaces inside strings also become normal spaces.")),
        );
    }
}

/// Windows file-name rules, applied to every path of a project import.
pub fn windows_name_problem(name: &str) -> Option<String> {
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        return Some(format!("\"{}\" is a reserved device name on Windows; it cannot be created or checked out there", name));
    }
    if let Some(c) = name
        .chars()
        .find(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || (*c as u32) < 32)
    {
        return Some(format!(
            "\"{}\" contains '{}', which is not allowed in Windows file names",
            name,
            c.escape_default()
        ));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Some(format!("\"{}\" ends with a dot or space; Windows silently strips it, so the file is renamed or unreachable", name));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(name: &str, bytes: &[u8]) -> Vec<Finding> {
        let f = SourceFile::from_bytes(name, None, bytes.to_vec(), None);
        if !HygieneAnalyzer.supports(&f) {
            return vec![];
        }
        HygieneAnalyzer.analyze(&f)
    }
    fn ids(v: &[Finding]) -> Vec<&str> {
        v.iter().map(|f| f.rule_id.as_str()).collect()
    }
    #[test]
    fn utf16_json_and_bom() {
        let mut b = vec![0xFF, 0xFE];
        for u in "{\"a\": 1}".encode_utf16() {
            b.extend(u.to_le_bytes());
        }
        let r = run("cfg.json", &b);
        assert_eq!(ids(&r), ["text.utf16"]);
        assert_eq!(
            r[0].fix.as_ref().unwrap().output_encoding.as_deref(),
            Some("UTF-8")
        );
        assert_eq!(ids(&run("p.json", b"\xEF\xBB\xBF{}")), ["text.utf8_bom"]);
        assert!(run("p.cs", b"\xEF\xBB\xBFclass A {}").is_empty());
        assert!(run("x.reg", &[0xFF, 0xFE, b'W', 0]).is_empty());
    }
    #[test]
    fn line_endings() {
        let r = run("run.sh", b"#!/bin/bash\r\necho hi\r\n");
        assert_eq!(ids(&r), ["text.crlf_in_shell_script"]);
        assert_eq!(
            r[0].fix.as_ref().unwrap().edits[0].replacement,
            "#!/bin/bash\necho hi\n"
        );
        assert_eq!(
            ids(&run("go.bat", b"@echo off\ngoto end\n:end\n")),
            ["text.lf_in_batch"]
        );
        assert!(run("go.bat", b"@echo off\r\n").is_empty());
    }
    #[test]
    fn characters_and_persian_text_untouched() {
        assert!(ids(&run("a.py", "x = 1 # \u{202E}abc".as_bytes())).contains(&"text.bidi_control"));
        assert_eq!(
            ids(&run("a.py", "na\u{200B}me = 1\n".as_bytes())),
            ["text.zero_width"]
        );
        assert_eq!(
            ids(&run("a.sh", "echo\u{00A0}hi\n".as_bytes())),
            ["text.nbsp"]
        );
        // ZWNJ (U+200C) is a normal part of Persian writing and must not be reported.
        assert!(run("notes.txt", "می\u{200C}خواهم".as_bytes()).is_empty());
        assert!(run("a.py", "s = \"می\u{200C}خواهم\"\n".as_bytes()).is_empty());
    }
    #[test]
    fn windows_names() {
        assert!(windows_name_problem("con.txt").is_some());
        assert!(windows_name_problem("a:b.txt").is_some());
        assert!(windows_name_problem("report.").is_some());
        assert!(windows_name_problem("console.txt").is_none());
    }
}
