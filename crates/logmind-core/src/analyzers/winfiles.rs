//! Windows-specific file formats and traps: registry scripts (.reg), batch files (.bat/.cmd),
//! IIS/ASP.NET web.config, XML entity mistakes, YAML values that silently change type, and the
//! binary Windows diagnostics files (.evtx, .dmp) that need exporting before they can be read.

use super::Analyzer;
use crate::detect::FileKind;
use crate::input::SourceFile;
use crate::model::*;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};

fn ext(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}
fn base(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}
fn ed(start: usize, end: usize, r: impl Into<String>) -> TextEdit {
    TextEdit {
        start,
        end,
        replacement: r.into(),
    }
}

pub struct WinFilesAnalyzer;

impl Analyzer for WinFilesAnalyzer {
    fn id(&self) -> &'static str {
        "winfiles"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        let e = ext(&f.path);
        matches!(e.as_str(), "reg" | "bat" | "cmd" | "evtx" | "dmp" | "etl")
            || matches!(f.kind, FileKind::Xml | FileKind::Yaml)
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let e = ext(&f.path);
        match e.as_str() {
            "evtx" | "dmp" | "etl" if f.text.is_empty() => binary_diag(f, &e),
            "reg" => reg(f),
            "bat" | "cmd" => batch(f),
            _ if f.kind == FileKind::Xml => {
                let mut v = xml_entities(f);
                if base(&f.path) == "web.config"
                    || f.text.contains("<system.web")
                    || f.text.contains("<system.webServer")
                {
                    v.extend(web_config(f));
                }
                v
            }
            _ if f.kind == FileKind::Yaml => yaml_traps(f),
            _ => vec![],
        }
    }
}

fn binary_diag(f: &SourceFile, e: &str) -> Vec<Finding> {
    let (title, expl, steps): (&str, &str, &[&str]) = match e {
        "evtx" => ("Windows Event Log file (.evtx): export it to read it", "This is Event Viewer's binary database. LogMind does not parse .evtx directly; it reads the text, CSV and XML exports, which contain the same events.", &[
            "Open Event Viewer, then Action > Open Saved Log… and choose this file.",
            "Select the events (or Filter Current Log by Critical/Error/Warning), then Action > Save Selected Events… > CSV, or right-click > Copy > Copy details as text.",
            "Or in PowerShell: Get-WinEvent -Path .\\file.evtx | Format-List > events.txt   (or wevtutil qe file.evtx /lf:true /f:text > events.txt)",
            "Import the exported file into LogMind.",
        ]),
        "dmp" => ("Crash dump (.dmp): analyse it with WinDbg, then import the text", "A memory dump written when a program or Windows crashed. Its contents can only be decoded by a debugger with symbols; LogMind explains the resulting text (exception codes, stop codes, faulting modules).", &[
            "Install WinDbg from the Microsoft Store.",
            "File > Open dump file, then run: !analyze -v",
            "Copy the output (BUGCHECK_CODE / EXCEPTION_CODE, MODULE_NAME, IMAGE_NAME, STACK_TEXT) into a .txt file and import it into LogMind.",
            "For blue screens, the dumps are in C:\\Windows\\Minidump; the System event log (event 1001, BugCheck) also records the stop code.",
        ]),
        _ => ("Event trace (.etl): convert it to text", "An Event Tracing for Windows binary trace.", &["Convert it: tracerpt file.etl -o out.xml -of XML  (or open it in Windows Performance Analyzer).", "Import the converted file into LogMind."]),
    };
    vec![Finding::new(
        "win.binary_diagnostics",
        "winfiles",
        Category::Unsupported,
        Severity::Info,
        Confidence::Verified,
        title,
        &f.path,
        1,
        1,
    )
    .explain(expl)
    .recommend(steps[0])
    .steps(steps.iter().copied())]
}

// ───────────────────────────── .reg ─────────────────────────────

const ROOTS: &[(&str, &str)] = &[
    ("HKLM", "HKEY_LOCAL_MACHINE"),
    ("HKCU", "HKEY_CURRENT_USER"),
    ("HKCR", "HKEY_CLASSES_ROOT"),
    ("HKU", "HKEY_USERS"),
    ("HKCC", "HKEY_CURRENT_CONFIG"),
];

fn reg(f: &SourceFile) -> Vec<Finding> {
    let mut out = vec![];
    let first = f.line(1).trim_start_matches('\u{feff}').trim();
    if first != "Windows Registry Editor Version 5.00" && first != "REGEDIT4" {
        let mut fd = Finding::new("reg.header", "winfiles", Category::Syntax, Severity::High, Confidence::Verified, "Registry file does not start with \"Windows Registry Editor Version 5.00\"", &f.path, 1, 1)
            .explain("regedit only imports a .reg file whose first line is exactly \"Windows Registry Editor Version 5.00\" (or REGEDIT4). Otherwise it reports \"The specified file is not a registry script\".")
            .recommend("Make the header the first line.")
            .steps(["Apply the fix (it inserts the header).", "Keep an empty line after the header, then the [key] sections."]);
        if !first.to_ascii_lowercase().contains("registry editor") {
            fd = fd.fix(FixProposal::new(
                "Insert the .reg header",
                vec![ed(0, 0, "Windows Registry Editor Version 5.00\r\n\r\n")],
                "None.",
            ));
        }
        out.push(fd.with_id());
    }
    static KEY: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\[(-?)([^\\\]]+)(.*)\]\s*$").unwrap());
    static VAL: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"^("(?:[^"\\]|\\.)*"|@)\s*=\s*(.*)$"#).unwrap());
    static DWORD: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^dword:([0-9a-f]*)$").unwrap());
    static HEX: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)^hex(\([0-9a-b]\))?:([0-9a-f]{2}(,\s*\\?\s*[0-9a-f]{2})*,?\s*\\?)?$")
            .unwrap()
    });
    let mut in_key = false;
    let mut cont = false;
    let mut bad_lines = vec![];
    for l in 2..=f.line_count() {
        let line = f.line(l);
        let t = line.trim();
        if cont {
            cont = t.ends_with('\\');
            continue;
        }
        if t.is_empty() || t.starts_with(';') {
            continue;
        }
        let start = f.offset(l, 1);
        if let Some(c) = KEY.captures(t) {
            in_key = true;
            let root = &c[2];
            if let Some((short, full)) = ROOTS.iter().find(|(s, _)| s.eq_ignore_ascii_case(root)) {
                let off = start + line.find(root).unwrap_or(1);
                out.push(Finding::new("reg.abbreviated_root", "winfiles", Category::Syntax, Severity::High, Confidence::Verified, format!("Registry root \"{}\" must be written in full ({})", short, full), &f.path, l, 2)
                    .explain("Abbreviations such as HKLM work in reg.exe and PowerShell, but not in .reg files: regedit reports \"Cannot import: Not all data was successfully written to the registry\" and skips the key.")
                    .recommend(format!("Write {} instead of {}.", full, short))
                    .fix(FixProposal::new(format!("Expand {} to {}", short, full), vec![ed(off, off + root.len(), *full)], "None."))
                    .with_id());
            } else if !root.to_ascii_uppercase().starts_with("HKEY_") {
                out.push(Finding::new("reg.unknown_root", "winfiles", Category::Syntax, Severity::High, Confidence::High, format!("Unknown registry root \"{}\"", root), &f.path, l, 2).explain("A .reg key must start with HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT, HKEY_USERS or HKEY_CURRENT_CONFIG.").recommend("Use the full root name.").with_id());
            }
            continue;
        }
        if let Some(c) = VAL.captures(t) {
            if !in_key {
                out.push(Finding::new("reg.value_outside_key", "winfiles", Category::Syntax, Severity::High, Confidence::Verified, "Value appears before any [key] section", &f.path, l, 1).explain("Each value must follow a [HKEY_…\\path] line naming the key it belongs to.").recommend("Add the key line above the value.").with_id());
            }
            let data = c[2].trim();
            cont = data.ends_with('\\');
            if data.starts_with('"') {
                // String value: backslashes and quotes must be escaped.
                let inner =
                    &data[1..data
                        .len()
                        .saturating_sub(if data.len() > 1 && data.ends_with('"') {
                            1
                        } else {
                            0
                        })];
                let bad: Vec<usize> = {
                    let b = inner.as_bytes();
                    let mut v = vec![];
                    let mut i = 0;
                    while i < b.len() {
                        if b[i] == b'\\' {
                            if i + 1 < b.len() && (b[i + 1] == b'\\' || b[i + 1] == b'"') {
                                i += 2;
                                continue;
                            }
                            v.push(i);
                        }
                        i += 1;
                    }
                    v
                };
                if !bad.is_empty() {
                    let base_off = start + line.find(data).unwrap_or(0) + 1;
                    out.push(Finding::new("reg.single_backslash", "winfiles", Category::Syntax, Severity::High, Confidence::Verified, format!("Unescaped backslash in a registry string value ({} occurrence(s))", bad.len()), &f.path, l, 1)
                        .explain("In .reg files a backslash inside a string must be doubled (\"C:\\\\Program Files\\\\App\"). A single backslash is read as an escape: the path is written to the registry corrupted, or the import fails.")
                        .recommend("Double every backslash in the value.")
                        .fix(FixProposal::new("Double the backslashes", bad.iter().map(|&i| ed(base_off + i, base_off + i + 1, "\\\\")).collect(), "None."))
                        .with_id());
                }
                if !data.ends_with('"') || data.len() == 1 {
                    out.push(Finding::new("reg.unterminated_string", "winfiles", Category::Syntax, Severity::High, Confidence::High, "String value is missing its closing quote", &f.path, l, 1).explain("The value must be enclosed in double quotes; an inner quote must be written as \\\".").recommend("Close the quote or escape inner quotes.").with_id());
                }
            } else if let Some(d) = DWORD.captures(data) {
                if d[1].len() != 8 {
                    let digits = &d[1];
                    let fixed = if digits.len() < 8 && !digits.is_empty() {
                        Some(format!("dword:{:0>8}", digits.to_ascii_lowercase()))
                    } else {
                        None
                    };
                    let mut fd = Finding::new("reg.dword_format", "winfiles", Category::Syntax, Severity::High, Confidence::Verified, format!("dword value must have exactly 8 hexadecimal digits (found {})", digits.len()), &f.path, l, 1)
                        .explain("DWORD data in .reg files is written as dword:0000000a (8 hex digits, hexadecimal, no 0x). \"dword:1\" or a decimal number is rejected or stored wrongly.")
                        .recommend("Pad to 8 hexadecimal digits; convert decimal values to hex first (e.g. 10 → 0000000a).");
                    if let Some(x) = fixed {
                        let off = start + line.find(data).unwrap_or(0);
                        fd = fd.fix(FixProposal::new(
                            "Pad the dword to 8 digits",
                            vec![ed(off, off + data.len(), x)],
                            "Assumes the digits were already hexadecimal.",
                        ));
                    }
                    out.push(fd.with_id());
                }
            } else if data.to_ascii_lowercase().starts_with("dword:") {
                out.push(
                    Finding::new(
                        "reg.dword_format",
                        "winfiles",
                        Category::Syntax,
                        Severity::High,
                        Confidence::Verified,
                        "dword value contains non-hexadecimal characters",
                        &f.path,
                        l,
                        1,
                    )
                    .explain("Write dword:XXXXXXXX with 8 hex digits and no 0x prefix.")
                    .recommend("Fix the dword data.")
                    .with_id(),
                );
            } else if data.to_ascii_lowercase().starts_with("hex") {
                // Validate only single-line hex here; multi-line continuations are skipped.
                if !cont && !HEX.is_match(data) {
                    out.push(Finding::new("reg.hex_format", "winfiles", Category::Syntax, Severity::High, Confidence::High, "Malformed hex(...) value", &f.path, l, 1).explain("Binary/expand/multi-string data is written as hex:01,02,ab or hex(2):…, comma-separated byte pairs, with \\ at the end of a line to continue.").recommend("Re-export the key from regedit instead of editing hex by hand.").with_id());
                }
            } else if data != "-" {
                bad_lines.push(l);
            }
            continue;
        }
        bad_lines.push(l);
    }
    if let Some(&l) = bad_lines.first() {
        out.push(Finding::new("reg.unrecognised_line", "winfiles", Category::Syntax, Severity::Medium, Confidence::High, format!("{} line(s) are not valid .reg syntax", bad_lines.len()), &f.path, l, 1)
            .explain("Each line must be a [key], a \"name\"=data / @=data value, a comment starting with ';' or empty. Data types: \"string\", dword:, hex:, hex(N):, or - to delete.")
            .recommend("Fix or remove the line; a value name must be in double quotes.")
            .with_id());
    }
    out
}

// ───────────────────────────── .bat / .cmd ─────────────────────────────

fn batch(f: &SourceFile) -> Vec<Finding> {
    let mut out = vec![];
    static LABEL: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s*:([A-Za-z0-9_\-.$#@]+)").unwrap());
    static JUMP: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)\b(goto|call)\s+:?([A-Za-z0-9_\-.$#@]+)").unwrap());
    static SET: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"(?i)\bset\s+(?:/[ap]\s+)?"?([A-Za-z0-9_]+)="#).unwrap());
    let labels: HashSet<String> = (1..=f.line_count())
        .filter_map(|l| LABEL.captures(f.line(l)).map(|c| c[1].to_ascii_lowercase()))
        .collect();
    let delayed = f
        .text
        .to_ascii_lowercase()
        .contains("enabledelayedexpansion");
    let mut depth: i32 = 0;
    let mut block_start = 0u32;
    let mut set_in_block: HashMap<String, u32> = HashMap::new();
    let mut reported_delay: HashSet<String> = HashSet::new();
    for l in 1..=f.line_count() {
        let line = f.line(l);
        let t = line.trim_start();
        let low = t.to_ascii_lowercase();
        if low.starts_with("rem ") || low == "rem" || t.starts_with("::") || LABEL.is_match(t) {
            continue;
        }
        for c in JUMP.captures_iter(t) {
            let target = c[2].to_ascii_lowercase();
            let is_call = c[1].eq_ignore_ascii_case("call");
            if target == "eof"
                || (is_call && !t[c.get(2).unwrap().start().saturating_sub(1)..].starts_with(':'))
            {
                continue; // `goto :eof` is built in; `call prog.exe` is not a label.
            }
            if !labels.contains(&target) {
                out.push(Finding::new("bat.missing_label", "winfiles", Category::Syntax, Severity::High, Confidence::Verified, format!("{} jumps to label :{} which does not exist", c[1].to_ascii_uppercase(), &c[2]), &f.path, l, 1)
                    .explain("cmd.exe stops the script with \"The system cannot find the batch label specified\" when the jump is executed.")
                    .recommend(format!("Add a line \":{}\" where execution should continue, or fix the spelling.", &c[2]))
                    .with_id());
            }
        }
        // Parentheses (outside quotes) define blocks.
        let mut in_q = false;
        for ch in t.chars() {
            match ch {
                '"' => in_q = !in_q,
                '(' if !in_q => {
                    if depth == 0 {
                        block_start = l;
                        set_in_block.clear();
                    }
                    depth += 1
                }
                ')' if !in_q => depth -= 1,
                '^' => break,
                _ => {}
            }
        }
        if depth > 0 {
            for c in SET.captures_iter(t) {
                set_in_block.entry(c[1].to_ascii_lowercase()).or_insert(l);
            }
            for (v, &set_line) in set_in_block.iter() {
                if l > set_line
                    && !delayed
                    && low.contains(&format!("%{}%", v))
                    && reported_delay.insert(v.clone())
                {
                    out.push(Finding::new("bat.delayed_expansion", "winfiles", Category::Semantic, Severity::High, Confidence::High, format!("%{}% is read inside the same ( ) block where it is set — it still has the old value", v), &f.path, l, 1)
                        .evidence(Evidence::at("set_here", format!("set on line {}", set_line), &f.path, set_line))
                        .explain("cmd.exe expands %variables% once, when it reads the whole parenthesised block (an IF or FOR body). A variable set inside the block therefore shows its value from before the block. This is the most common batch-file bug.")
                        .recommend(format!("Add \"setlocal EnableDelayedExpansion\" at the top and use !{}! inside the block.", v))
                        .steps([format!("Insert setlocal EnableDelayedExpansion after @echo off."), format!("Inside the block, write !{}! instead of %{}%.", v, v), "Note: with delayed expansion on, literal ! characters in text must be escaped as ^^!.".to_string()])
                        .with_id());
                }
            }
        }
        if depth < 0 {
            out.push(Finding::new("bat.unbalanced_parens", "winfiles", Category::Syntax, Severity::High, Confidence::High, "Closing parenthesis without a matching opening one", &f.path, l, 1).explain("cmd.exe reports \") was unexpected at this time.\". An unescaped ) inside an echo in a block also ends the block early — escape it as ^).").recommend("Remove the extra ) or escape it as ^).").with_id());
            depth = 0;
        }
    }
    if depth > 0 {
        out.push(Finding::new("bat.unbalanced_parens", "winfiles", Category::Syntax, Severity::High, Confidence::High, "Block opened with ( is never closed", &f.path, block_start, 1).explain("cmd.exe reads until the end of the file looking for ), then fails or silently skips the rest of the script.").recommend("Add the missing ) or escape a literal ( as ^(.").with_id());
    }
    out
}

// ───────────────────────────── XML / web.config ─────────────────────────────

fn xml_entities(f: &SourceFile) -> Vec<Finding> {
    static AMP: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"&([A-Za-z][A-Za-z0-9]*;|#[0-9]+;|#x[0-9A-Fa-f]+;)?").unwrap());
    static SKIP: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?s)<!\[CDATA\[.*?\]\]>|<!--.*?-->|<!DOCTYPE.*?>").unwrap());
    let skip: Vec<(usize, usize)> = SKIP
        .find_iter(&f.text)
        .map(|m| (m.start(), m.end()))
        .collect();
    let bad: Vec<usize> = AMP
        .captures_iter(&f.text)
        .filter(|c| c.get(1).is_none())
        .map(|c| c.get(0).unwrap().start())
        .filter(|i| !skip.iter().any(|(s, e)| i >= s && i < e))
        .collect();
    if bad.is_empty() {
        return vec![];
    }
    let (l, c) = f.pos(bad[0]);
    vec![Finding::new("xml.unescaped_ampersand", "winfiles", Category::Syntax, Severity::High, Confidence::Verified, format!("Unescaped & in XML ({} occurrence(s))", bad.len()), &f.path, l, c)
        .explain("In XML a bare & starts an entity reference, so values such as connection strings or URLs with query strings (a=1&b=2) make the whole file invalid. IIS reports HTTP 500.19 \"Configuration file is not well-formed XML\"; .NET reports \"An error occurred while parsing EntityName\".")
        .recommend("Write & as &amp; (the proposed fix does it).")
        .steps(["Apply the fix.", "In URLs inside XML always use &amp; between query parameters."])
        .fix(FixProposal::new("Escape & as &amp;", bad.iter().map(|&i| ed(i, i + 1, "&amp;")).collect(), "None: the value read by the program stays the same."))
        .with_id()]
}

fn web_config(f: &SourceFile) -> Vec<Finding> {
    let mut out = vec![];
    static DEBUG: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"(?i)<compilation\b[^>]*\bdebug\s*=\s*"(true)""#).unwrap());
    static CUSTOM: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"(?i)<customErrors\b[^>]*\bmode\s*=\s*"(Off)""#).unwrap());
    static DETAILED: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?i)<httpErrors\b[^>]*\berrorMode\s*=\s*"(Detailed)""#).unwrap()
    });
    static ADD: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"(?i)<add\s+key\s*=\s*"([^"]+)""#).unwrap());
    static APPSET: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?is)<appSettings\b[^>]*>(.*?)</appSettings>").unwrap());
    static STDOUT: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?i)<aspNetCore\b[^>]*\bstdoutLogEnabled\s*=\s*"false""#).unwrap()
    });
    if let Some(m) = DEBUG.captures(&f.text).and_then(|c| c.get(1)) {
        let (l, c) = f.pos(m.start());
        out.push(Finding::new("webconfig.debug_true", "winfiles", Category::Security, Severity::Medium, Confidence::Verified, "ASP.NET compilation debug=\"true\" in web.config", &f.path, l, c)
            .explain("Debug compilation disables batch compilation and request timeouts, uses more memory and can expose detailed error information. It must not be enabled in production.")
            .recommend("Set debug=\"false\" for production (or use a Web.Release.config transform).")
            .fix(FixProposal::new("Set debug=\"false\"", vec![ed(m.start(), m.end(), "false")], "Debugging on this server is no longer possible until switched back."))
            .with_id());
    }
    if let Some(m) = CUSTOM.captures(&f.text).and_then(|c| c.get(1)) {
        let (l, c) = f.pos(m.start());
        out.push(Finding::new("webconfig.custom_errors_off", "winfiles", Category::Security, Severity::Medium, Confidence::Verified, "customErrors mode=\"Off\" shows stack traces to every visitor", &f.path, l, c)
            .explain("With customErrors Off, any unhandled exception shows the full stack trace, file paths and sometimes configuration values to remote users.")
            .recommend("Use mode=\"RemoteOnly\" (details only on the server itself) or \"On\" with an error page.")
            .fix(FixProposal::new("Set mode=\"RemoteOnly\"", vec![ed(m.start(), m.end(), "RemoteOnly")], "Remote visitors see a generic error page; details remain visible on the server."))
            .with_id());
    }
    if let Some(m) = DETAILED.captures(&f.text).and_then(|c| c.get(1)) {
        let (l, c) = f.pos(m.start());
        out.push(Finding::new("webconfig.http_errors_detailed", "winfiles", Category::Security, Severity::Low, Confidence::Verified, "IIS httpErrors errorMode=\"Detailed\"", &f.path, l, c)
            .explain("Detailed IIS error pages are useful while troubleshooting (they show the substatus, module and physical path) but reveal server internals to visitors.")
            .recommend("Use errorMode=\"DetailedLocalOnly\" once the problem is solved.")
            .fix(FixProposal::new("Set errorMode=\"DetailedLocalOnly\"", vec![ed(m.start(), m.end(), "DetailedLocalOnly")], "Remote visitors see generic IIS error pages."))
            .with_id());
    }
    if let Some(sec) = APPSET.captures(&f.text).and_then(|c| c.get(1)) {
        let mut seen: HashMap<String, usize> = HashMap::new();
        for c in ADD.captures_iter(sec.as_str()) {
            let k = c[1].to_string();
            let pos = sec.start() + c.get(1).unwrap().start();
            if let Some(&first) = seen.get(&k) {
                let (l, col) = f.pos(pos);
                out.push(Finding::new("webconfig.duplicate_app_setting", "winfiles", Category::Configuration, Severity::Medium, Confidence::Verified, format!("appSettings key \"{}\" is defined twice", k), &f.path, l, col)
                    .evidence(Evidence::at("first_definition", "first definition", &f.path, f.pos(first).0))
                    .explain("When a key appears twice the last <add> wins, so editing the first one has no effect — a classic \"my setting is ignored\" cause.")
                    .recommend("Remove one of the two definitions.")
                    .with_id());
            } else {
                seen.insert(k, pos);
            }
        }
    }
    if let Some(m) = STDOUT.find(&f.text) {
        let (l, c) = f.pos(m.start());
        out.push(Finding::new("webconfig.ancm_stdout_off", "winfiles", Category::Configuration, Severity::Info, Confidence::Verified, "ASP.NET Core stdout logging is disabled", &f.path, l, c)
            .explain("If the site returns HTTP 500.30 / 502.5 (app failed to start), the startup exception is only visible with stdout logging enabled.")
            .recommend("While troubleshooting a startup failure set stdoutLogEnabled=\"true\" and stdoutLogFile=\".\\logs\\stdout\", create the logs folder, reproduce, then turn it off again.")
            .with_id());
    }
    out
}

// ───────────────────────────── YAML type traps ─────────────────────────────

fn yaml_traps(f: &SourceFile) -> Vec<Finding> {
    static VERSION: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"^(\s*(?:-\s+)?[A-Za-z0-9_-]*(?:version|versions)\s*:\s*|\s*-\s+)(\d+\.\d*0)\s*(#.*)?$").unwrap()
    });
    static PORT: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"^(\s*-\s+)(\d{1,2}:[0-5]\d)\s*(#.*)?$").unwrap());
    let mut out = vec![];
    let mut in_versions_list = false;
    let mut in_ports = false;
    let mut ver_edits = vec![];
    let mut first_ver: Option<(u32, String)> = None;
    let mut port_edits = vec![];
    let mut first_port: Option<(u32, String)> = None;
    for l in 1..=f.line_count() {
        let line = f.line(l);
        let t = line.trim();
        if !t.starts_with('-') && t.ends_with(':') {
            let k = t.trim_end_matches(':').to_ascii_lowercase();
            in_versions_list = k.ends_with("version") || k.ends_with("versions");
            in_ports = k == "ports";
        }
        if let Some(c) = VERSION.captures(line) {
            let is_item = c[1].trim_start().starts_with('-') && !c[1].contains(':');
            if !is_item || in_versions_list {
                let m = c.get(2).unwrap();
                let s = f.offset(l, 1) + m.start();
                ver_edits.push(ed(s, s + m.len(), format!("\"{}\"", m.as_str())));
                first_ver.get_or_insert((l, m.as_str().to_string()));
            }
        }
        if in_ports {
            if let Some(c) = PORT.captures(line) {
                let m = c.get(2).unwrap();
                let s = f.offset(l, 1) + m.start();
                port_edits.push(ed(s, s + m.len(), format!("\"{}\"", m.as_str())));
                first_port.get_or_insert((l, m.as_str().to_string()));
            }
        }
    }
    if let Some((l, v)) = first_ver {
        let shown = v.trim_end_matches('0').trim_end_matches('.');
        out.push(Finding::new("yaml.version_float", "winfiles", Category::Semantic, Severity::Medium, Confidence::High, format!("Version {} is read as the number {} ({} occurrence(s))", v, if shown.contains('.') { shown.to_string() } else { format!("{}.0", shown) }, ver_edits.len()), &f.path, l, 1)
            .explain("Unquoted, a value like 3.10 is a floating-point number in YAML, so it becomes 3.1. GitHub Actions setup-python then installs Python 3.1 (or fails with \"Version 3.1 was not found\"); the same happens with Node 18.10, Go 1.20 and others.")
            .recommend("Quote version numbers: \"3.10\".")
            .fix(FixProposal::new("Quote the version numbers", ver_edits, "None: the values become strings, which is what version inputs expect."))
            .with_id());
    }
    if let Some((l, v)) = first_port {
        out.push(Finding::new("yaml.port_sexagesimal", "winfiles", Category::Semantic, Severity::Medium, Confidence::High, format!("Port mapping {} is unquoted and can be read as a base-60 number", v), &f.path, l, 1)
            .explain("In YAML 1.1 (PyYAML, docker-compose v1 and many other tools) xx:yy with yy below 60 is a sexagesimal number: 22:22 becomes 1342. Docker documentation recommends always quoting port mappings.")
            .recommend("Quote port mappings: \"22:22\".")
            .fix(FixProposal::new("Quote the port mappings", port_edits, "None."))
            .with_id());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(name: &str, t: &str) -> Vec<Finding> {
        let f = SourceFile::from_text(name, t, None);
        assert!(WinFilesAnalyzer.supports(&f), "{}", name);
        WinFilesAnalyzer.analyze(&f)
    }
    fn ids(v: &[Finding]) -> Vec<&str> {
        v.iter().map(|f| f.rule_id.as_str()).collect()
    }
    #[test]
    fn reg_file() {
        let r = run("x.reg", "Windows Registry Editor Version 5.00\r\n\r\n[HKLM\\SOFTWARE\\Shop]\r\n\"Path\"=\"C:\\Program Files\\Shop\"\r\n\"Ok\"=\"C:\\\\Shop\"\r\n\"Port\"=dword:1f90\r\n\"Bin\"=hex:01,02\r\n");
        assert_eq!(
            ids(&r),
            [
                "reg.abbreviated_root",
                "reg.single_backslash",
                "reg.dword_format"
            ]
        );
        assert_eq!(
            r[2].fix.as_ref().unwrap().edits[0].replacement,
            "dword:00001f90"
        );
        assert_eq!(
            ids(&run("y.reg", "[HKEY_CURRENT_USER\\A]\n")),
            ["reg.header"]
        );
    }
    #[test]
    fn batch_file() {
        let t = "@echo off\r\nset n=0\r\nif exist a.txt (\r\n  set n=5\r\n  echo %n%\r\n)\r\ngoto done\r\ncall :sub\r\ngoto :eof\r\n:sub\r\nexit /b\r\n";
        let r = run("go.bat", t);
        assert_eq!(ids(&r), ["bat.delayed_expansion", "bat.missing_label"]);
        assert!(run("ok.bat", "@echo off\r\nsetlocal EnableDelayedExpansion\r\nif 1==1 (\r\n set n=5\r\n echo !n! %n%\r\n)\r\n").is_empty());
        assert_eq!(
            ids(&run("p.cmd", "if 1==1 (\r\necho x\r\n")),
            ["bat.unbalanced_parens"]
        );
    }
    #[test]
    fn web_config_and_xml() {
        let t = "<configuration><appSettings><add key=\"A\" value=\"1\"/><add key=\"A\" value=\"2\"/></appSettings><connectionStrings><add name=\"x\" connectionString=\"a=1&b=2\"/></connectionStrings><system.web><compilation debug=\"true\"/><customErrors mode=\"Off\"/></system.web><!-- & ok --></configuration>";
        let r = run("web.config", t);
        assert_eq!(
            ids(&r),
            [
                "xml.unescaped_ampersand",
                "webconfig.debug_true",
                "webconfig.custom_errors_off",
                "webconfig.duplicate_app_setting"
            ]
        );
        assert!(run("a.xml", "<a>&amp; &#10; &lt;</a>").is_empty());
    }
    #[test]
    fn yaml_traps() {
        let t = "jobs:\n  t:\n    strategy:\n      matrix:\n        python-version:\n          - 3.9\n          - 3.10\n    steps:\n      - uses: actions/setup-python@v5\n        with:\n          python-version: 3.10\nservices:\n  ssh:\n    ports:\n      - 22:22\n      - \"80:80\"\n      - 8080:80\n";
        let r = run("ci.yml", t);
        assert_eq!(ids(&r), ["yaml.version_float", "yaml.port_sexagesimal"]);
        assert_eq!(r[0].fix.as_ref().unwrap().edits.len(), 2);
        assert_eq!(r[1].fix.as_ref().unwrap().edits.len(), 1);
    }
}
