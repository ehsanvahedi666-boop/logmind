//! Windows Event Log exports and IIS (W3C) access logs.
//!
//! Event Viewer cannot be read from its binary .evtx files without Windows APIs, so LogMind reads
//! the export formats people actually have: Event Viewer "Save Selected Events" as CSV or
//! tab-separated text, `wevtutil qe /f:text`, "Copy details as text", `Get-WinEvent | Format-List`,
//! and XML (`wevtutil /f:xml`, Event Viewer XML). Each event becomes a record (time, level, source,
//! id, message); identical events are grouped, and documented Windows events/codes are explained
//! through [`crate::wincodes`].

use super::Analyzer;
use crate::detect::FileKind;
use crate::input::SourceFile;
use crate::knowledge;
use crate::model::*;
use crate::redact;
use crate::wincodes::{self, WinEntry};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Delimited(u8),
    Blocks,
    FormatList,
    Xml,
    W3c,
}

pub fn detect_format(f: &SourceFile) -> Option<Format> {
    let mut cut = f.text.len().min(8192);
    while !f.text.is_char_boundary(cut) {
        cut -= 1;
    }
    let head = &f.text[..cut];
    let first = head
        .lines()
        .next()
        .unwrap_or("")
        .trim_start_matches('\u{feff}');
    if head.contains("#Fields:") && (head.contains("sc-status") || head.contains("cs-uri-stem")) {
        return Some(Format::W3c);
    }
    if first.contains("Event ID") && (first.contains("Source") || first.contains("Level")) {
        if first.contains('\t') {
            return Some(Format::Delimited(b'\t'));
        }
        if first.contains(',') {
            return Some(Format::Delimited(b','));
        }
        if first.contains(';') {
            return Some(Format::Delimited(b';'));
        }
    }
    if head.contains("<Event xmlns") && head.contains("<EventID") {
        return Some(Format::Xml);
    }
    if BLOCK_KEY
        .find_iter(head)
        .filter(|m| m.as_str().contains("Event ID"))
        .count()
        >= 1
        && head.contains("Source:")
    {
        return Some(Format::Blocks);
    }
    if head.lines().any(|l| l.starts_with("ProviderName "))
        && head
            .lines()
            .any(|l| l.starts_with("Id ") || l.starts_with("Id  "))
    {
        return Some(Format::FormatList);
    }
    None
}

static BLOCK_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^\s*(Log Name|Source|Date|Event ID|Level|Task Category|Description):").unwrap()
});

#[derive(Debug, Clone, Default)]
struct Rec {
    line: u32,
    ts: Option<String>,
    raw_ts: String,
    level: String,
    source: String,
    id: String,
    message: String,
}

pub struct EventLogAnalyzer;

impl Analyzer for EventLogAnalyzer {
    fn id(&self) -> &'static str {
        "eventlog"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        matches!(
            f.kind,
            FileKind::Log | FileKind::Text | FileKind::Unknown | FileKind::Csv | FileKind::Xml
        ) && detect_format(f).is_some()
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        match detect_format(f) {
            Some(Format::W3c) => w3c(f),
            Some(fmt) => {
                let mut recs = match fmt {
                    Format::Delimited(d) => parse_delimited(f, d),
                    Format::Blocks => parse_blocks(f),
                    Format::FormatList => parse_format_list(f),
                    Format::Xml => parse_xml(f),
                    Format::W3c => unreachable!(),
                };
                // Event Viewer and Get-WinEvent list newest first; restore chronological order.
                let parsed: Vec<&String> = recs.iter().filter_map(|r| r.ts.as_ref()).collect();
                let newest_first = if parsed.len() >= 2 {
                    parsed.first() > parsed.last()
                } else {
                    matches!(fmt, Format::Delimited(_) | Format::FormatList)
                };
                if newest_first {
                    recs.reverse();
                }
                events(f, recs, fmt)
            }
            None => vec![],
        }
    }
}

fn level_name(s: &str) -> String {
    let l = s.trim().to_ascii_lowercase();
    match l.as_str() {
        "1" | "critical" | "kritisch" | "critique" | "بحرانی" => "Critical",
        "2" | "error" | "fehler" | "erreur" | "خطا" => "Error",
        "3" | "warning" | "warnung" | "avertissement" | "هشدار" => "Warning",
        "4" | "0" | "information" | "informationen" | "اطلاعات" => "Information",
        "5" | "verbose" => "Verbose",
        x if x.contains("audit failure") || x.contains("failure audit") => "Audit Failure",
        x if x.contains("audit success") || x.contains("success audit") => "Audit Success",
        _ => "Information",
    }
    .to_string()
}

/// Normalise the timestamps of the export formats to `YYYY-MM-DD HH:MM:SS`.
fn norm_ts(s: &str) -> Option<String> {
    static ISO: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})").unwrap());
    static US: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)^(\d{1,2})/(\d{1,2})/(\d{4}),? (\d{1,2}):(\d{2}):(\d{2})\s*(AM|PM)?")
            .unwrap()
    });
    static DOT: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"^(\d{1,2})\.(\d{1,2})\.(\d{4}),? (\d{1,2}):(\d{2}):(\d{2})").unwrap()
    });
    let s = s.trim();
    if let Some(c) = ISO.captures(s) {
        let y: u32 = c[1].parse().ok()?;
        if y < 1900 {
            return None; // Solar Hijri or other calendars: keep file order.
        }
        return Some(format!(
            "{}-{}-{} {}:{}:{}",
            &c[1], &c[2], &c[3], &c[4], &c[5], &c[6]
        ));
    }
    if let Some(c) = US.captures(s) {
        let (a, b): (u32, u32) = (c[1].parse().ok()?, c[2].parse().ok()?);
        let mut h: u32 = c[4].parse().ok()?;
        let (m, d) = if c.get(7).is_none() && a > 12 {
            (b, a)
        } else {
            (a, b)
        };
        if let Some(ap) = c.get(7) {
            let pm = ap.as_str().eq_ignore_ascii_case("PM");
            if pm && h < 12 {
                h += 12;
            }
            if !pm && h == 12 {
                h = 0;
            }
        }
        return Some(format!(
            "{}-{:02}-{:02} {:02}:{}:{}",
            &c[3], m, d, h, &c[5], &c[6]
        ));
    }
    if let Some(c) = DOT.captures(s) {
        let (d, m, h): (u32, u32, u32) =
            (c[1].parse().ok()?, c[2].parse().ok()?, c[4].parse().ok()?);
        return Some(format!(
            "{}-{:02}-{:02} {:02}:{}:{}",
            &c[3], m, d, h, &c[5], &c[6]
        ));
    }
    None
}

fn parse_delimited(f: &SourceFile, delim: u8) -> Vec<Rec> {
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delim)
        .flexible(true)
        .has_headers(true)
        .from_reader(f.text.trim_start_matches('\u{feff}').as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map(|h| h.iter().map(|x| x.trim().to_string()).collect())
        .unwrap_or_default();
    let col = |names: &[&str]| {
        headers
            .iter()
            .position(|h| names.iter().any(|n| h.eq_ignore_ascii_case(n)))
    };
    let (li, di, si, ii) = (
        col(&["Level", "Keywords"]),
        col(&["Date and Time", "TimeCreated", "Date"]),
        col(&["Source", "ProviderName"]),
        col(&["Event ID", "Id", "EventID"]),
    );
    // Event Viewer CSV exports have no header for the description: it is the extra last column.
    let mi = col(&["Message", "Description", "General"]).or(Some(headers.len()));
    let mut out = vec![];
    for rec in rdr.records().flatten().take(200_000) {
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("").to_string();
        // Message is the last column in Event Viewer exports and may itself contain the delimiter.
        let message = match mi {
            Some(i) if i < rec.len() => rec
                .iter()
                .skip(i)
                .collect::<Vec<_>>()
                .join(if delim == b'\t' { "\t" } else { "," }),
            _ => String::new(),
        };
        let raw_ts = get(di);
        out.push(Rec {
            line: rec.position().map(|p| p.line() as u32).unwrap_or(1),
            ts: norm_ts(&raw_ts),
            raw_ts,
            level: level_name(&get(li)),
            source: get(si),
            id: get(ii),
            message,
        });
    }
    out
}

fn parse_blocks(f: &SourceFile) -> Vec<Rec> {
    let mut out = vec![];
    let mut cur: Option<Rec> = None;
    let mut in_desc = false;
    for (i, raw) in f.text.lines().enumerate() {
        let line = raw.trim_end();
        let t = line.trim_start();
        let starts_event =
            t.starts_with("Log Name:") || (t.starts_with("Event[") && t.ends_with("]:"));
        if starts_event {
            if let Some(r) = cur.take() {
                if !r.id.is_empty() || !r.message.is_empty() {
                    out.push(r);
                }
            }
            cur = Some(Rec {
                line: i as u32 + 1,
                level: "Information".into(),
                ..Default::default()
            });
            in_desc = false;
            if t.starts_with("Event[") {
                continue;
            }
        }
        let Some(r) = cur.as_mut() else { continue };
        if in_desc {
            if !r.message.is_empty() {
                r.message.push('\n');
            }
            r.message.push_str(t);
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            let v = v.trim();
            match k.trim() {
                "Source" => r.source = v.to_string(),
                "Date" => {
                    r.raw_ts = v.to_string();
                    r.ts = norm_ts(v);
                }
                "Event ID" => r.id = v.to_string(),
                "Level" => r.level = level_name(v),
                "Keywords" if v.contains("Audit Failure") => r.level = "Audit Failure".into(),
                "Description" => {
                    in_desc = true;
                    r.message = v.to_string();
                }
                _ => {}
            }
        }
    }
    if let Some(r) = cur {
        if !r.id.is_empty() || !r.message.is_empty() {
            out.push(r);
        }
    }
    for r in out.iter_mut() {
        r.message = r.message.trim().to_string();
    }
    out
}

fn parse_format_list(f: &SourceFile) -> Vec<Rec> {
    let mut out = vec![];
    let mut cur: Option<Rec> = None;
    let mut in_msg = false;
    for (i, raw) in f.text.lines().enumerate() {
        let kv = raw.split_once(" : ").map(|(k, v)| (k.trim(), v.trim()));
        match kv {
            Some(("TimeCreated", v)) => {
                if let Some(r) = cur.take() {
                    out.push(r);
                }
                cur = Some(Rec {
                    line: i as u32 + 1,
                    raw_ts: v.into(),
                    ts: norm_ts(v),
                    level: "Information".into(),
                    ..Default::default()
                });
                in_msg = false;
            }
            Some((k, v)) if !k.contains(' ') && !k.is_empty() && raw.starts_with(k) => {
                let r = cur.get_or_insert_with(|| Rec {
                    line: i as u32 + 1,
                    level: "Information".into(),
                    ..Default::default()
                });
                in_msg = false;
                match k {
                    "ProviderName" => r.source = v.into(),
                    "Id" => r.id = v.into(),
                    "LevelDisplayName" | "Level" => r.level = level_name(v),
                    "Message" => {
                        r.message = v.into();
                        in_msg = true;
                    }
                    _ => {}
                }
            }
            _ => {
                if in_msg {
                    if let Some(r) = cur.as_mut() {
                        r.message.push('\n');
                        r.message.push_str(raw.trim());
                    }
                }
            }
        }
    }
    if let Some(r) = cur {
        out.push(r);
    }
    out
}

fn parse_xml(f: &SourceFile) -> Vec<Rec> {
    static EVENT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?s)<Event\b.*?</Event>").unwrap());
    static PROV: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"<Provider\s+Name=['"]([^'"]+)['"]"#).unwrap());
    static ID: Lazy<Regex> = Lazy::new(|| Regex::new(r"<EventID[^>]*>(\d+)</EventID>").unwrap());
    static LVL: Lazy<Regex> = Lazy::new(|| Regex::new(r"<Level>(\d+)</Level>").unwrap());
    static TIME: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"<TimeCreated\s+SystemTime=['"]([^'"]+)['"]"#).unwrap());
    static MSG: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?s)<Message>(.*?)</Message>").unwrap());
    static DATA: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"(?s)<Data(?:\s+Name=['"]([^'"]+)['"])?>(.*?)</Data>"#).unwrap());
    let mut out = vec![];
    for m in EVENT.find_iter(&f.text).take(100_000) {
        let x = m.as_str();
        let message = MSG
            .captures(x)
            .map(|c| c[1].to_string())
            .unwrap_or_else(|| {
                DATA.captures_iter(x)
                    .map(|c| {
                        format!(
                            "{}{}",
                            c.get(1)
                                .map(|n| format!("{}: ", n.as_str()))
                                .unwrap_or_default(),
                            &c[2]
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        let raw_ts = TIME
            .captures(x)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        out.push(Rec {
            line: f.pos(m.start()).0,
            ts: norm_ts(&raw_ts),
            raw_ts,
            level: level_name(
                LVL.captures(x)
                    .map(|c| c[1].to_string())
                    .as_deref()
                    .unwrap_or("4"),
            ),
            source: PROV
                .captures(x)
                .map(|c| c[1].to_string())
                .unwrap_or_default(),
            id: ID.captures(x).map(|c| c[1].to_string()).unwrap_or_default(),
            message: xml_unescape(&message),
        });
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Pick the most specific Windows entry for a record (crash events prefer the exception code).
fn win_for(text: &str) -> (Option<&'static WinEntry>, Option<&'static WinEntry>) {
    let all = wincodes::find(text);
    let event = all.iter().find(|e| e.family == "Windows Event").copied();
    let specific = all.iter().find(|e| e.family != "Windows Event").copied();
    match (event, specific) {
        (Some(ev), Some(sp)) => (Some(sp), Some(ev)),
        (Some(ev), None) => (Some(ev), None),
        (None, Some(sp)) => (Some(sp), None),
        _ => (None, None),
    }
}

fn events(f: &SourceFile, recs: Vec<Rec>, fmt: Format) -> Vec<Finding> {
    let mut out = vec![];
    let mut groups: Vec<(String, Vec<usize>)> = vec![];
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut levels: BTreeMap<String, usize> = BTreeMap::new();
    for (i, r) in recs.iter().enumerate() {
        *levels.entry(r.level.clone()).or_default() += 1;
        let first = r.message.lines().next().unwrap_or("");
        let key = format!("{}|{}|{}", r.source, r.id, super::log::template(first));
        match index.get(&key) {
            Some(&g) => groups[g].1.push(i),
            None => {
                index.insert(key.clone(), groups.len());
                groups.push((key, vec![i]));
            }
        }
    }
    static FAULT_MOD: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)Faulting module name: ([^,\r\n]+)").unwrap());
    static FAULT_APP: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)Faulting application name: ([^,\r\n]+)").unwrap());
    static EXC_INFO: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)Exception Info: ([\w.]+(?:Exception|Error))").unwrap());
    for (seq, (_, members)) in groups.iter().enumerate().take(400) {
        let r = &recs[members[0]];
        let last = &recs[*members.last().unwrap()];
        let text = format!("{} {} {}\n{}", r.source, r.id, r.level, r.message);
        let (win, event_entry) = win_for(&text);
        let noteworthy = matches!(
            r.level.as_str(),
            "Critical" | "Error" | "Warning" | "Audit Failure"
        ) || win.is_some_and(|w| w.severity >= Severity::Medium);
        if !noteworthy {
            continue;
        }
        let level_sev = match r.level.as_str() {
            "Critical" => Severity::Critical,
            "Error" => Severity::High,
            "Warning" | "Audit Failure" => Severity::Medium,
            _ => Severity::Low,
        };
        let sigs = knowledge::match_signatures(&text);
        let sev = match win {
            Some(w) if w.severity == Severity::Info => Severity::Info,
            Some(w) => w.severity.max(level_sev.min(Severity::High)),
            None => sigs
                .iter()
                .map(|s| s.severity)
                .max()
                .map(|s| s.max(level_sev))
                .unwrap_or(level_sev)
                .min(if r.level == "Warning" {
                    Severity::Medium
                } else {
                    Severity::Critical
                }),
        };
        let first_line: String = r
            .message
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(150)
            .collect();
        let count = members.len();
        let base_title = format!(
            "{} {}{}",
            if r.source.is_empty() {
                "Event"
            } else {
                r.source.trim_start_matches("Microsoft-Windows-")
            },
            if r.id.is_empty() {
                String::new()
            } else {
                format!("{}: ", r.id)
            },
            redact::redact(&first_line)
        );
        let title = format!(
            "{}{}",
            win.map(|w| format!(
                "{} — ",
                if w.family == "Windows Event" {
                    w.name.to_string()
                } else {
                    w.headline()
                }
            ))
            .unwrap_or_default(),
            base_title
        );
        let title = if count > 1 {
            format!("{} (×{})", title, count)
        } else {
            title
        };
        let rule = win.map(|w| format!("log.win.{}", w.id)).unwrap_or_else(|| {
            format!(
                "evt.{}.{}",
                r.source.to_ascii_lowercase().replace([' ', '/'], "-"),
                if r.id.is_empty() { "x" } else { &r.id }
            )
        });
        let mut fd = Finding::new(
            &rule,
            "log",
            Category::Runtime,
            sev,
            if win.is_some() || !sigs.is_empty() {
                Confidence::High
            } else {
                Confidence::Medium
            },
            title,
            &f.path,
            r.line,
            1,
        );
        fd.code_context =
            redact::redact(&r.message.lines().take(14).collect::<Vec<_>>().join("\n"));
        fd = fd.evidence(Evidence::at(
            "occurrences",
            format!(
                "{} occurrence(s); first at {}, last at {}",
                count,
                if r.raw_ts.is_empty() { "?" } else { &r.raw_ts },
                if last.raw_ts.is_empty() {
                    "?"
                } else {
                    &last.raw_ts
                }
            ),
            &f.path,
            r.line,
        ));
        fd = fd.evidence(Evidence::new(
            "event",
            format!(
                "Source: {} · Event ID: {} · Level: {}",
                r.source, r.id, r.level
            ),
        ));
        if let Some(ts) = &r.ts {
            fd = fd.evidence(Evidence::new("first_seen", ts.clone()));
        }
        if let Some(ts) = &last.ts {
            fd = fd.evidence(Evidence::new("last_seen", ts.clone()));
        }
        fd = fd.evidence(Evidence::new("seq", format!("{:08}", seq)));
        if let Some(t0) =
            r.ts.as_deref()
                .and_then(|t| crate::timeparse::find(t, None))
        {
            let t1 = last
                .ts
                .as_deref()
                .and_then(|t| crate::timeparse::find(t, None))
                .map(|t| t.ms)
                .unwrap_or(t0.ms);
            fd.time = Some(crate::model::EventTime {
                first_ms: t0.ms.min(t1),
                last_ms: t0.ms.max(t1),
                precise: t0.precise,
            });
        }
        for s in &sigs {
            fd = fd.evidence(Evidence::new("signature", s.id));
        }
        let mut extra = vec![];
        if let Some(c) = FAULT_APP.captures(&r.message) {
            extra.push(format!("Faulting application: {}", c[1].trim()));
        }
        if let Some(c) = FAULT_MOD.captures(&r.message) {
            extra.push(format!("Faulting module: {}", c[1].trim()));
        }
        if let Some(c) = EXC_INFO.captures(&r.message) {
            extra.push(format!("Exception type: {}", &c[1]));
        }
        for x in &extra {
            fd = fd.evidence(Evidence::new("detail", x.clone()));
        }
        match win {
            Some(w) => {
                if !w.sig.is_empty() && !sigs.iter().any(|s| s.id == w.sig) {
                    fd = fd.evidence(Evidence::new("signature", w.sig));
                }
                if let Some(ev) = event_entry {
                    if !ev.sig.is_empty() && ev.sig != w.sig {
                        fd = fd.evidence(Evidence::new("signature", ev.sig));
                    }
                    fd = fd.evidence(Evidence::new("windows_event", ev.headline()));
                }
                fd = fd.evidence(Evidence::new("windows_code", w.headline()));
                let mut expl = w.meaning.to_string();
                if !extra.is_empty() {
                    expl = format!("{} Details from the event: {}.", expl, extra.join("; "));
                }
                fd = fd
                    .explain(expl)
                    .cause(w.name, w.causes)
                    .recommend(w.steps[0])
                    .steps(w.steps.iter().copied());
                fd.impact = sigs
                    .first()
                    .map(|s| s.impact.to_string())
                    .unwrap_or_else(|| {
                        "See the explanation; the affected component is named in the event.".into()
                    });
            }
            None => {
                fd = match sigs.first() {
                    Some(s) => fd.explain(s.explanation).cause(s.title, s.root_cause).impact(s.impact).recommend(s.fix),
                    None => fd.explain(format!("Windows logged a {} event from {}. LogMind has no specific knowledge of this event ID; its description is shown as context.", r.level.to_lowercase(), if r.source.is_empty() { "an unknown source" } else { &r.source })).recommend("Read the event description; search the source and event ID in Microsoft documentation if the meaning is unclear."),
                };
                fd = fd.steps([format!("Open Event Viewer and filter the log on Source '{}' and Event ID {}.", r.source, r.id), "Check what else was logged at the same time (other sources) to find the trigger.".to_string()]);
            }
        }
        fd.verification_method = "After the fix, reproduce the scenario and export the same log again: the event must no longer appear.".into();
        out.push(fd.with_id());
    }
    let total = recs.len();
    let summary = levels
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join(", ");
    let fmt_name = match fmt {
        Format::Delimited(b'\t') => "Event Viewer text export (tab-separated)",
        Format::Delimited(_) => "Event Viewer CSV export",
        Format::Blocks => "wevtutil / event details text",
        Format::FormatList => "Get-WinEvent | Format-List",
        Format::Xml => "Event Log XML",
        Format::W3c => "W3C",
    };
    out.push(
        Finding::new(
            "log.summary",
            "log",
            Category::Runtime,
            Severity::Info,
            Confidence::Verified,
            format!(
                "Windows event log: {} events in {} distinct groups ({})",
                total,
                groups.len(),
                fmt_name
            ),
            &f.path,
            1,
            1,
        )
        .explain(format!(
            "Levels: {}.",
            if summary.is_empty() {
                "none".into()
            } else {
                summary
            }
        )),
    );
    out
}

// ───────────────────────────── IIS / W3C ─────────────────────────────

fn iis_status_text(status: u32, sub: u32) -> (&'static str, Option<&'static str>) {
    match (status, sub) {
        (500, 19) => ("Configuration data is invalid", Some("iis.500_19")),
        (500, 21) => (
            "Module not recognized (ASP.NET Core Module / Hosting Bundle missing)",
            Some("iis.500_21"),
        ),
        (500, 30) => ("ASP.NET Core app failed to start", Some("iis.500_30")),
        (500, 31) => ("Failed to load ASP.NET Core runtime", Some("iis.500_31")),
        (500, 32) => (
            "ANCM failed to load: application bitness does not match the worker process",
            None,
        ),
        (500, 33) => ("ANCM request handler load failure", None),
        (500, 34) => ("ANCM mixed hosting models not supported", None),
        (500, 35) => (
            "ANCM multiple in-process applications in the same process",
            None,
        ),
        (500, 37) => ("ANCM failed to start within the startup time limit", None),
        (500, 13) => ("Web server is too busy", None),
        (500, 100) => ("Internal ASP error", None),
        (500, _) => (
            "Internal server error (unhandled application exception or module error)",
            None,
        ),
        (502, 3) => (
            "Bad gateway: the backend (ARR/ANCM out-of-process) timed out or reset the connection",
            None,
        ),
        (502, 5) => ("ANCM out-of-process startup failure", Some("iis.502_5")),
        (502, _) => ("Bad gateway", None),
        (503, 0) => (
            "Application pool unavailable (stopped or rapid-fail protection)",
            Some("iis.503"),
        ),
        (503, 2) => ("Concurrent request limit exceeded", None),
        (503, _) => ("Service unavailable", Some("iis.503")),
        (504, _) => ("Gateway timeout", None),
        (401, 1) => ("Logon failed (wrong credentials)", None),
        (401, 2) => (
            "Logon failed due to server configuration (no enabled authentication method)",
            None,
        ),
        (401, 3) => ("Unauthorized due to ACL on the resource", None),
        (401, _) => ("Unauthorized", None),
        (403, 14) => ("Directory listing denied", Some("iis.403_14")),
        (403, _) => ("Forbidden", None),
        (404, 3) => ("MIME type not configured", None),
        (404, 17) => ("Dynamic content mapped to the static file handler", None),
        (404, _) => ("Not found", None),
        _ => ("", None),
    }
}

fn win32_text(code: u32) -> &'static str {
    match code {
        0 => "",
        2 => "file not found",
        3 => "path not found",
        5 => "access denied",
        13 => "invalid data (malformed web.config or missing module)",
        64 => "the client disconnected (network name no longer available)",
        121 => "semaphore timeout (network)",
        995 => "I/O aborted — usually the client disconnected",
        1236 => "connection aborted by the local system",
        1460 => "timeout",
        _ => "Win32 error",
    }
}

fn w3c(f: &SourceFile) -> Vec<Finding> {
    let mut fields: Vec<String> = vec![];
    let mut combos: BTreeMap<(u32, u32, u32), (usize, u32, String, HashMap<String, usize>)> =
        BTreeMap::new();
    let mut total = 0usize;
    let mut status_counts: BTreeMap<u32, usize> = BTreeMap::new();
    let mut slow: Vec<(u64, u32, String)> = vec![];
    let mut first_ts: Option<String> = None;
    for (i, line) in f.text.lines().enumerate() {
        if let Some(h) = line.strip_prefix("#Fields:") {
            fields = h.split_whitespace().map(|s| s.to_string()).collect();
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() || fields.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        let get = |n: &str| {
            fields
                .iter()
                .position(|x| x == n)
                .and_then(|i| cols.get(i))
                .copied()
        };
        let Some(status) = get("sc-status").and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        total += 1;
        *status_counts.entry(status).or_default() += 1;
        let sub = get("sc-substatus")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let w32 = get("sc-win32-status")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let uri = get("cs-uri-stem").unwrap_or("-").to_string();
        let ts = match (get("date"), get("time")) {
            (Some(d), Some(t)) => Some(format!("{} {}", d, t)),
            _ => None,
        };
        if first_ts.is_none() {
            first_ts = ts.clone();
        }
        if let Some(ms) = get("time-taken").and_then(|s| s.parse::<u64>().ok()) {
            if ms >= 5000 {
                slow.push((ms, i as u32 + 1, uri.clone()));
            }
        }
        if status >= 500 || status == 401 || status == 403 {
            let e = combos.entry((status, sub, w32)).or_insert((
                0,
                i as u32 + 1,
                ts.clone().unwrap_or_default(),
                HashMap::new(),
            ));
            e.0 += 1;
            *e.3.entry(uri).or_default() += 1;
        }
    }
    let mut out = vec![];
    for ((status, sub, w32), (n, line, ts, uris)) in &combos {
        let (desc, entry) = iis_status_text(*status, *sub);
        let w = entry.and_then(wincodes::get).or_else(|| {
            if *w32 != 0 {
                wincodes::find(&format!("0x{:08X}", 0x8007_0000u32 | w32))
                    .into_iter()
                    .next()
            } else {
                None
            }
        });
        let mut top: Vec<(&String, &usize)> = uris.iter().collect();
        top.sort_by(|a, b| b.1.cmp(a.1));
        let sev = if *status >= 500 {
            if *n >= 10 {
                Severity::High
            } else {
                Severity::Medium
            }
        } else if *n >= 20 {
            Severity::Medium
        } else {
            Severity::Low
        };
        let code = if *sub != 0 {
            format!("{}.{}", status, sub)
        } else {
            status.to_string()
        };
        let mut fd = Finding::new(
            &format!("iis.status.{}", code),
            "log",
            Category::Runtime,
            sev,
            Confidence::High,
            format!(
                "IIS: HTTP {} {} — {} request(s){}",
                code,
                desc,
                n,
                if *w32 != 0 {
                    format!(", win32 {} ({})", w32, win32_text(*w32))
                } else {
                    String::new()
                }
            ),
            &f.path,
            *line,
            1,
        )
        .evidence(Evidence::at(
            "occurrences",
            format!("{} request(s); first at {}", n, ts),
            &f.path,
            *line,
        ))
        .evidence(Evidence::new(
            "top_urls",
            top.iter()
                .take(5)
                .map(|(u, c)| format!("{} ×{}", u, c))
                .collect::<Vec<_>>()
                .join(", "),
        ));
        if !ts.is_empty() {
            fd = fd.evidence(Evidence::new("first_seen", ts.clone()));
            if let Some(t0) = crate::timeparse::find(ts, None) {
                fd.time = Some(crate::model::EventTime {
                    first_ms: t0.ms,
                    last_ms: t0.ms,
                    precise: t0.precise,
                });
            }
        }
        if *status >= 500 {
            fd = fd.evidence(Evidence::new("signature", "http.5xx"));
        }
        if *status == 401 || *status == 403 {
            fd = fd.evidence(Evidence::new("signature", "auth.failed"));
        }
        fd = match w {
            Some(w) => {
                if !w.sig.is_empty() {
                    fd = fd.evidence(Evidence::new("signature", w.sig));
                }
                fd.explain(format!("{} {}", desc, w.meaning)).cause(w.name, w.causes).recommend(w.steps[0]).steps(w.steps.iter().copied())
            }
            None => fd.explain(format!("IIS answered {} request(s) with HTTP {} ({}). The substatus and win32 status pinpoint the IIS component that failed.", n, code, desc)).recommend("Enable Failed Request Tracing for this status code in IIS Manager to see which module produced it.").steps([
                "IIS Manager > site > Failed Request Tracing Rules > Add: status code = the code above.",
                "Reproduce one request and open the trace in %SystemDrive%\\inetpub\\logs\\FailedReqLogFiles.",
                "Check the Application event log for errors at the same time.",
            ]),
        };
        out.push(fd.with_id());
    }
    if !slow.is_empty() {
        slow.sort_by(|a, b| b.0.cmp(&a.0));
        let (ms, line, uri) = &slow[0];
        out.push(Finding::new("iis.slow_requests", "log", Category::Performance, if *ms >= 30_000 { Severity::Medium } else { Severity::Low }, Confidence::Verified, format!("IIS: {} request(s) took ≥ 5 s (slowest {} ms: {})", slow.len(), ms, uri), &f.path, *line, 1)
            .evidence(Evidence::new("signature", "perf.slow"))
            .explain("time-taken in the IIS log includes network time to the client, so isolated slow entries can be slow clients; many slow requests to the same URL point to the application or its dependencies.")
            .recommend("Profile the slowest URLs; check database queries and external calls they make.")
            .steps(["Group the slow requests by URL (the slowest is shown).", "Check whether they coincide with 5xx errors or database warnings.", "Use Application Insights/MiniProfiler or SQL Server Query Store to find the slow dependency."]));
    }
    let dist = status_counts
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join(", ");
    out.push(
        Finding::new(
            "log.summary",
            "log",
            Category::Runtime,
            Severity::Info,
            Confidence::Verified,
            format!("IIS access log: {} requests", total),
            &f.path,
            1,
            1,
        )
        .explain(format!(
            "Status codes: {}.",
            if dist.is_empty() { "none".into() } else { dist }
        )),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(name: &str, t: &str) -> Vec<Finding> {
        let f = SourceFile::from_text(name, t, None);
        assert!(
            EventLogAnalyzer.supports(&f),
            "{} not supported (kind {:?})",
            name,
            f.kind
        );
        EventLogAnalyzer.analyze(&f)
    }
    #[test]
    fn event_viewer_csv_newest_first() {
        let t = "Level,Date and Time,Source,Event ID,Task Category\nError,11/30/2026 9:15:00 AM,Application Error,1000,(100),\"Faulting application name: shop.exe, version: 1.0.0.0\nFaulting module name: ntdll.dll, version: 10.0\nException code: 0xc0000374\"\nError,11/30/2026 9:10:00 AM,Disk,7,None,\"The device, \\Device\\Harddisk0\\DR0, has a bad block.\"\nInformation,11/30/2026 9:00:00 AM,Service Control Manager,7036,None,The Print Spooler service entered the running state.\n";
        let r = run("app.csv", t);
        let crash = r
            .iter()
            .find(|f| f.rule_id == "log.win.ntstatus.heap_corruption")
            .expect("crash");
        assert!(crash.evidence.iter().any(|e| e.text.contains("ntdll.dll")));
        let disk = r
            .iter()
            .find(|f| f.rule_id == "log.win.event.disk_bad_block")
            .expect("disk");
        assert_eq!(disk.severity, Severity::Critical);
        assert!(
            !r.iter().any(|f| f.title.contains("7036")),
            "information events are not findings"
        );
        let seq = |f: &Finding| {
            f.evidence
                .iter()
                .find(|e| e.kind == "seq")
                .unwrap()
                .text
                .clone()
        };
        assert!(seq(disk) < seq(crash), "disk event happened first");
    }
    #[test]
    fn wevtutil_text_and_dcom_is_benign() {
        let t = "Event[0]:\n  Log Name: System\n  Source: Microsoft-Windows-Kernel-Power\n  Date: 2026-11-30T09:12:41.551\n  Event ID: 41\n  Level: Critical\n  Description: \nThe system has rebooted without cleanly shutting down first.\n\nEvent[1]:\n  Log Name: System\n  Source: Microsoft-Windows-DistributedCOM\n  Date: 2026-11-30T09:13:00.000\n  Event ID: 10016\n  Level: Error\n  Description: \nThe application-specific permission settings do not grant Local Activation permission for the COM Server application\n";
        let r = run("system.txt", t);
        assert!(r
            .iter()
            .any(|f| f.rule_id == "log.win.event.kernel_power_41"
                && f.severity == Severity::Critical));
        assert!(r
            .iter()
            .any(|f| f.rule_id == "log.win.event.dcom_10016" && f.severity == Severity::Info));
    }
    #[test]
    fn iis_w3c() {
        let t = "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken\n2026-11-30 09:00:01 10.0.0.1 GET /api/orders - 443 - 10.0.0.9 Mozilla/5.0 500 30 0 15\n2026-11-30 09:00:02 10.0.0.1 GET /api/orders - 443 - 10.0.0.9 Mozilla/5.0 500 30 0 12\n2026-11-30 09:00:03 10.0.0.1 GET / - 443 - 10.0.0.9 Mozilla/5.0 200 0 0 7200\n";
        let r = run("u_ex261130.log", t);
        let f = r
            .iter()
            .find(|f| f.rule_id == "iis.status.500.30")
            .expect("500.30");
        assert!(f.title.contains("failed to start"));
        assert!(!f.fix_steps.is_empty());
        assert!(r.iter().any(|f| f.rule_id == "iis.slow_requests"));
    }
    #[test]
    fn timestamps() {
        assert_eq!(
            norm_ts("11/30/2026 9:12:41 PM").unwrap(),
            "2026-11-30 21:12:41"
        );
        assert_eq!(
            norm_ts("30.11.2026 09:12:41").unwrap(),
            "2026-11-30 09:12:41"
        );
        assert_eq!(
            norm_ts("2026-11-30T09:12:41.5513Z").unwrap(),
            "2026-11-30 09:12:41"
        );
        assert!(norm_ts("1405/09/09 10:00:00").is_none());
    }
}
