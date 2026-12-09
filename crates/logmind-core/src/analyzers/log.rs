//! Log analysis: level/timestamp parsing, multi-language stack trace extraction, message-template
//! clustering, failure-signature matching, latency and error-burst detection.

use super::Analyzer;
use crate::detect::FileKind;
use crate::input::SourceFile;
use crate::knowledge::{self, Signature};
use crate::model::*;
use crate::redact;
use crate::wincodes;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};

static TS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?|^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})|\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\s[+-]\d{4})\]|^(\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)").unwrap()
});
static LEVEL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(FATAL|CRITICAL|CRIT|EMERG|ALERT|ERROR|ERR|SEVERE|WARN|WARNING|NOTICE|INFO|DEBUG|TRACE)\b|"level"\s*:\s*"(\w+)""#).unwrap()
});
static PY_TB: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^Traceback \(most recent call last\):").unwrap());
static PY_FRAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s+File "([^"]+)", line (\d+)(?:, in (\S+))?"#).unwrap());
static PY_EXC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt|Warning|Failure|Fault)|[a-z_][\w.]*\.[A-Z]\w+): ?(.*)$").unwrap()
});
static JAVA_EXC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:^|Exception in thread "[^"]+" |^Unhandled exception\. )([a-zA-Z_$][\w$]*(?:\.[\w$]+)+(?:Exception|Error|Throwable)|[A-Z]\w*(?:Error|Exception))(?::\s*(.*))?$"#).unwrap()
});
static JAVA_FRAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s+at ([\w$.<>/]+)\(([^:()]+)(?::(\d+))?\)").unwrap());
static CAUSED_BY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*(?:Caused by: |---> )([\w$.]+)(?::\s*(.*))?$").unwrap());
static DOTNET_FRAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s+at (.+?) in (.+?):line (\d+)").unwrap());
static JS_FRAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s+at (?:(.+?) \()?((?:[A-Za-z]:)?[^():]+):(\d+):(\d+)\)?\s*$").unwrap()
});
static RUST_PANIC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"thread '([^']+)' panicked at ([^:\s]+):(\d+):(\d+):?\s*(.*)$").unwrap()
});
static GO_PANIC: Lazy<Regex> = Lazy::new(|| Regex::new(r"^panic: (.*)$").unwrap());
static GO_FRAME: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\t(.+\.go):(\d+)").unwrap());
static DURATION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)\b(took|duration|elapsed|latency|response_time|time)[=: ]+(\d+(?:\.\d+)?)\s?(ms|s)\b",
    )
    .unwrap()
});
static NORM: Lazy<Vec<(Regex, &'static str)>> = Lazy::new(|| {
    vec![
        (
            Regex::new(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            )
            .unwrap(),
            "<uuid>",
        ),
        (Regex::new(r"\b0x[0-9a-fA-F]+\b").unwrap(), "<hex>"),
        (
            Regex::new(r"\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b").unwrap(),
            "<ip>",
        ),
        (Regex::new(r"'[^']{0,80}'").unwrap(), "'<*>'"),
        (Regex::new(r#""[^"]{0,80}""#).unwrap(), "\"<*>\""),
        (Regex::new(r"\b\d+(\.\d+)?\b").unwrap(), "<n>"),
    ]
});

pub fn looks_like_log(head: &str) -> bool {
    let lines: Vec<&str> = head.lines().take(20).collect();
    if lines.len() < 2 {
        return false;
    }
    let hits = lines
        .iter()
        .filter(|l| {
            TS.is_match(l)
                || LEVEL.find(l).map(|m| m.start() < 60).unwrap_or(false)
                || PY_TB.is_match(l)
                || JAVA_FRAME.is_match(l)
        })
        .count();
    hits * 2 >= lines.len() && hits >= 2
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

fn parse_level(line: &str) -> Option<Level> {
    let c = LEVEL.captures(line)?;
    let m = c.get(1).or(c.get(2))?;
    if c.get(1).is_some() && m.start() > 80 {
        return None;
    }
    Some(match m.as_str().to_ascii_uppercase().as_str() {
        "FATAL" | "CRITICAL" | "CRIT" | "EMERG" | "ALERT" => Level::Fatal,
        "ERROR" | "ERR" | "SEVERE" => Level::Error,
        "WARN" | "WARNING" => Level::Warn,
        "NOTICE" | "INFO" => Level::Info,
        "DEBUG" => Level::Debug,
        "TRACE" => Level::Trace,
        _ => return None,
    })
}

fn timestamp(line: &str) -> Option<String> {
    TS.captures(line).and_then(|c| {
        c.iter()
            .skip(1)
            .flatten()
            .next()
            .map(|m| m.as_str().to_string())
    })
}

/// Strip timestamp, level, and logger prefix to get the message.
fn message(line: &str) -> String {
    let mut s = line;
    if let Some(m) = TS.find(s) {
        if m.start() == 0 {
            s = &s[m.end()..];
        }
    }
    if let Some(m) = LEVEL.find(s) {
        if m.start() < 40 {
            s = &s[m.end()..];
        }
    }
    s.trim_start_matches([' ', ']', ':', '-', '|', '\t'])
        .trim()
        .to_string()
}

pub fn template(msg: &str) -> String {
    let mut t = msg.chars().take(240).collect::<String>();
    for (re, rep) in NORM.iter() {
        t = re.replace_all(&t, *rep).into_owned();
    }
    t
}

#[derive(Debug, Clone)]
struct Frame {
    file: String,
    line: u32,
    func: String,
}

#[derive(Debug, Clone)]
struct Event {
    line: u32,
    end_line: u32,
    ts: Option<String>,
    level: Level,
    title: String,
    wrapped_by: Vec<String>,
    frames: Vec<Frame>,
    chained_from: Option<usize>,
    sample: String,
    lang: &'static str,
}

pub struct LogAnalyzer;

impl Analyzer for LogAnalyzer {
    fn id(&self) -> &'static str {
        "log"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        if super::eventlog::detect_format(f).is_some() {
            return false; // Event Viewer exports and IIS logs have a dedicated parser.
        }
        let head = &f.text[..floor_char(&f.text, 4096)];
        f.kind == FileKind::Log
            || (matches!(f.kind, FileKind::Text | FileKind::Unknown)
                && (looks_like_log(head)
                    || head
                        .lines()
                        .take(60)
                        .any(|l| l.len() < 2000 && wincodes::any(l))))
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        analyze_log(f)
    }
}

fn analyze_log(f: &SourceFile) -> Vec<Finding> {
    let mut events: Vec<Event> = vec![];
    let mut level_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut durations: Vec<(f64, u32)> = vec![];
    let mut minute_buckets: BTreeMap<String, usize> = BTreeMap::new();
    let mut current: Option<usize> = None; // event accepting frames
    let mut in_py_tb: Option<usize> = None;
    let mut pending_py_chain = false;
    let mut last_ts: Option<String> = None;
    let mut prev_line_event: Option<usize> = None;

    for (i, raw) in f.text.lines().enumerate() {
        let lno = i as u32 + 1;
        if raw.len() > 10_000 {
            continue;
        }
        if let Some(t) = timestamp(raw) {
            last_ts = Some(t);
        }
        let level = parse_level(raw);
        if let Some(l) = level {
            *level_counts
                .entry(match l {
                    Level::Fatal => "fatal",
                    Level::Error => "error",
                    Level::Warn => "warn",
                    Level::Info => "info",
                    Level::Debug => "debug",
                    Level::Trace => "trace",
                })
                .or_default() += 1;
        }
        if let Some(c) = DURATION.captures(raw) {
            let v: f64 = c[2].parse().unwrap_or(0.0);
            let ms = if c[3].eq_ignore_ascii_case("s") {
                v * 1000.0
            } else {
                v
            };
            durations.push((ms, lno));
        }

        // Python traceback state machine
        if PY_TB.is_match(raw.trim_start()) || raw.contains("Traceback (most recent call last):") {
            // A traceback printed right after a levelled message ("ERROR Unhandled exception") is
            // the same event: the exception becomes its title, the message is kept as context.
            if !pending_py_chain {
                if let Some(e) = prev_line_event.filter(|&e| {
                    events[e].end_line + 1 == lno
                        && events[e].frames.is_empty()
                        && events[e].lang == "log"
                }) {
                    let msg = std::mem::replace(&mut events[e].title, "Python exception".into());
                    events[e].wrapped_by.push(msg);
                    events[e].lang = "python";
                    events[e].end_line = lno;
                    in_py_tb = Some(e);
                    current = in_py_tb;
                    continue;
                }
            }
            let chained = if pending_py_chain {
                events.len().checked_sub(1)
            } else {
                None
            };
            events.push(Event {
                line: lno,
                end_line: lno,
                ts: last_ts.clone(),
                level: Level::Error,
                title: "Python exception".into(),
                wrapped_by: vec![],
                frames: vec![],
                chained_from: chained,
                sample: raw.to_string(),
                lang: "python",
            });
            in_py_tb = Some(events.len() - 1);
            current = in_py_tb;
            pending_py_chain = false;
            continue;
        }
        if let Some(ei) = in_py_tb {
            if let Some(c) = PY_FRAME.captures(raw) {
                events[ei].frames.push(Frame {
                    file: c[1].to_string(),
                    line: c[2].parse().unwrap_or(0),
                    func: c.get(3).map(|m| m.as_str().to_string()).unwrap_or_default(),
                });
                events[ei].end_line = lno;
                continue;
            }
            if raw.starts_with(' ')
                || raw.starts_with('\t')
                || raw.trim().starts_with('^')
                || raw.trim().starts_with('~')
            {
                events[ei].end_line = lno;
                continue;
            }
            if let Some(c) = PY_EXC.captures(raw.trim()) {
                events[ei].title =
                    format!("{}: {}", &c[1], c.get(2).map(|m| m.as_str()).unwrap_or(""))
                        .trim_end_matches([':', ' '])
                        .to_string();
                events[ei].sample = raw.to_string();
                events[ei].end_line = lno;
            }
            in_py_tb = None;
            current = None;
            continue;
        }
        if raw.contains("During handling of the above exception")
            || raw.contains("The above exception was the direct cause")
        {
            pending_py_chain = true;
            continue;
        }

        // Frames for JVM/.NET/JS/Go traces
        let frame = if let Some(c) = DOTNET_FRAME.captures(raw) {
            Some(Frame {
                file: c[2].to_string(),
                line: c[3].parse().unwrap_or(0),
                func: c[1].to_string(),
            })
        } else if let Some(c) = JAVA_FRAME.captures(raw) {
            Some(Frame {
                file: c[2].to_string(),
                line: c.get(3).and_then(|m| m.as_str().parse().ok()).unwrap_or(0),
                func: c[1].to_string(),
            })
        } else if let Some(c) = JS_FRAME.captures(raw) {
            Some(Frame {
                file: c[2].to_string(),
                line: c[3].parse().unwrap_or(0),
                func: c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default(),
            })
        } else if let Some(c) = GO_FRAME.captures(raw) {
            Some(Frame {
                file: c[1].to_string(),
                line: c[2].parse().unwrap_or(0),
                func: String::new(),
            })
        } else {
            None
        };
        if let Some(fr) = frame {
            let target = current
                .or(prev_line_event)
                .filter(|&e| lno.saturating_sub(events[e].end_line) <= 3);
            match target {
                Some(e) => {
                    events[e].frames.push(fr);
                    events[e].end_line = lno;
                    current = Some(e);
                }
                None => {
                    // Orphan frame: create an event from the previous line (exception header without level).
                    let prev = if lno > 1 { f.line(lno - 1) } else { "" };
                    events.push(Event {
                        line: lno.saturating_sub(1).max(1),
                        end_line: lno,
                        ts: last_ts.clone(),
                        level: Level::Error,
                        title: header_title(prev).unwrap_or_else(|| template(&message(prev))),
                        wrapped_by: vec![],
                        frames: vec![fr],
                        chained_from: None,
                        sample: prev.to_string(),
                        lang: "trace",
                    });
                    current = Some(events.len() - 1);
                }
            }
            continue;
        }
        if raw.trim_start().starts_with("... ") && raw.trim_end().ends_with("more") {
            continue;
        }
        if let Some(c) = CAUSED_BY.captures(raw) {
            if let Some(e) = current.or(prev_line_event) {
                let prev_title = std::mem::replace(
                    &mut events[e].title,
                    format!("{}: {}", &c[1], c.get(2).map(|m| m.as_str()).unwrap_or(""))
                        .trim_end_matches([':', ' '])
                        .to_string(),
                );
                events[e].wrapped_by.push(prev_title);
                events[e].end_line = lno;
                current = Some(e);
                continue;
            }
        }
        if let Some(c) = RUST_PANIC.captures(raw) {
            let mut msg = c[5].to_string();
            if msg.is_empty() {
                msg = f.line(lno + 1).trim().to_string();
            }
            events.push(Event {
                line: lno,
                end_line: lno,
                ts: last_ts.clone(),
                level: Level::Fatal,
                title: format!("panic: {}", msg),
                wrapped_by: vec![],
                frames: vec![Frame {
                    file: c[2].to_string(),
                    line: c[3].parse().unwrap_or(0),
                    func: String::new(),
                }],
                chained_from: None,
                sample: raw.to_string(),
                lang: "rust",
            });
            current = Some(events.len() - 1);
            prev_line_event = current;
            continue;
        }
        if let Some(c) = GO_PANIC.captures(raw) {
            events.push(Event {
                line: lno,
                end_line: lno,
                ts: last_ts.clone(),
                level: Level::Fatal,
                title: format!("panic: {}", &c[1]),
                wrapped_by: vec![],
                frames: vec![],
                chained_from: None,
                sample: raw.to_string(),
                lang: "go",
            });
            current = Some(events.len() - 1);
            prev_line_event = current;
            continue;
        }
        if raw.trim_start().starts_with("goroutine ") {
            continue;
        }

        let msg = message(raw);
        // Performance: INFO/DEBUG/TRACE lines are not matched against failure signatures.
        let sigs = if matches!(level, Some(Level::Info | Level::Debug | Level::Trace)) {
            vec![]
        } else {
            knowledge::match_signatures(raw)
        };
        let error_level = matches!(level, Some(Level::Error | Level::Fatal));
        let warn_with_sig =
            matches!(level, Some(Level::Warn)) && sigs.iter().any(|s| s.id != "perf.slow");
        let header = header_title(raw.trim());
        let unlevelled_sig = level.is_none()
            && (sigs.iter().any(|s| !matches!(s.id, "perf.slow" | "retry"))
                || (raw.len() < 2000 && wincodes::any(raw)));
        if let (Some(h), None, Some(e)) = (&header, level, prev_line_event) {
            // Exception header printed right after a levelled error line: same event.
            if events[e].end_line + 1 == lno && events[e].frames.is_empty() {
                events[e].title = h.clone();
                events[e].end_line = lno;
                current = Some(e);
                continue;
            }
        }
        if error_level || warn_with_sig || unlevelled_sig || (header.is_some() && level.is_none()) {
            let title = header
                .clone()
                .unwrap_or_else(|| msg.chars().take(200).collect());
            let lvl = level.unwrap_or(Level::Error);
            events.push(Event {
                line: lno,
                end_line: lno,
                ts: last_ts.clone(),
                level: lvl,
                title,
                wrapped_by: vec![],
                frames: vec![],
                chained_from: None,
                sample: raw.to_string(),
                lang: "log",
            });
            if matches!(lvl, Level::Error | Level::Fatal) {
                if let Some(ts) = &last_ts {
                    *minute_buckets
                        .entry(ts.chars().take(16).collect())
                        .or_default() += 1;
                }
            }
            current = Some(events.len() - 1);
            prev_line_event = current;
        } else {
            prev_line_event = None;
            if !raw.starts_with(' ') && !raw.starts_with('\t') {
                current = None;
            }
        }
    }

    // ── Clustering ──
    let mut clusters: Vec<(String, Vec<usize>)> = vec![];
    let mut index: HashMap<String, usize> = HashMap::new();
    for (i, e) in events.iter().enumerate() {
        let key = template(&e.title);
        match index.get(&key) {
            Some(&c) => clusters[c].1.push(i),
            None => {
                index.insert(key.clone(), clusters.len());
                clusters.push((key, vec![i]));
            }
        }
    }

    let mut out = vec![];
    let mut cluster_ids: HashMap<usize, String> = HashMap::new();
    for (ci, (tpl, members)) in clusters.iter().enumerate().take(300) {
        let first = &events[members[0]];
        let last = &events[*members.last().unwrap()];
        let sig_text = format!(
            "{}\n{}\n{}",
            first.title,
            first.sample,
            first.wrapped_by.join("\n")
        );
        let sigs: Vec<&Signature> = knowledge::match_signatures(&sig_text);
        let level_sev = match first.level {
            Level::Fatal => Severity::Critical,
            Level::Error => Severity::High,
            Level::Warn => Severity::Medium,
            _ => Severity::Low,
        };
        let sig = sigs.iter().min_by_key(|s| knowledge::rank(s.kind)).copied();
        let win = windows_entry(f, first, &sig_text);
        let mut sev = match win {
            Some(w) if w.severity == Severity::Info => Severity::Info,
            Some(w) => w.severity.max(level_sev.min(Severity::High)),
            None => sig
                .map(|s| s.severity.max(level_sev.min(Severity::High)))
                .unwrap_or(level_sev),
        };
        if first.level == Level::Warn {
            sev = sev.min(Severity::Medium);
        }
        let title = redact::redact(&first.title);
        let count = members.len();
        let rule = match (win, sig) {
            (Some(w), _) => format!("log.win.{}", w.id),
            (None, Some(s)) => format!("log.{}", s.id),
            _ => "log.error".to_string(),
        };
        let shown = match win {
            Some(w) if !title.contains(w.name) => format!("{} — {}", w.headline(), title),
            _ => title.clone(),
        };
        let mut fd = Finding::new(
            &rule,
            "log",
            Category::Runtime,
            sev,
            if sig.is_some() || win.is_some() {
                Confidence::High
            } else {
                Confidence::Medium
            },
            if count > 1 {
                format!("{} (×{})", shown, count)
            } else {
                shown
            },
            &f.path,
            first.line,
            1,
        )
        .end(first.end_line, 1);
        fd.code_context = redact::redact(
            &f.text
                .lines()
                .skip(first.line as usize - 1)
                .take((first.end_line - first.line + 1).min(12) as usize)
                .collect::<Vec<_>>()
                .join("\n"),
        );
        fd = fd.evidence(Evidence::at(
            "occurrences",
            format!(
                "{} occurrence(s); first on line {}, last on line {}",
                count, first.line, last.line
            ),
            &f.path,
            first.line,
        ));
        if let Some(ts) = &first.ts {
            fd = fd.evidence(Evidence::new("first_seen", ts.clone()));
        }
        if let Some(ts) = &last.ts {
            fd = fd.evidence(Evidence::new("last_seen", ts.clone()));
        }
        for s in &sigs {
            fd = fd.evidence(Evidence::new("signature", s.id));
        }
        for w in &first.wrapped_by {
            fd = fd.evidence(Evidence::new("wrapped_by", redact::redact(w)));
        }
        for fr in first.frames.iter().take(30) {
            fd = fd.evidence(Evidence {
                kind: "frame".into(),
                text: format!(
                    "{}{}:{}",
                    if fr.func.is_empty() {
                        String::new()
                    } else {
                        format!("{} @ ", fr.func)
                    },
                    fr.file,
                    fr.line
                ),
                file: Some(fr.file.clone()),
                line: Some(fr.line),
            });
        }
        if let Some(c) = first.chained_from {
            fd = fd.evidence(Evidence::new(
                "chained_from_line",
                events[c].line.to_string(),
            ));
        }
        fd = fd
            .evidence(Evidence::new("template", tpl.clone()))
            .evidence(Evidence::new("trace_lang", first.lang));
        if let Some(w) = win {
            if !w.sig.is_empty() && !sigs.iter().any(|s| s.id == w.sig) {
                fd = fd.evidence(Evidence::new("signature", w.sig));
            }
            fd = fd.evidence(Evidence::new("windows_code", w.headline()));
        }
        match (win, sig) {
            (Some(w), _) => {
                fd = fd
                    .explain(w.meaning)
                    .cause(w.name, w.causes)
                    .impact(sig.map(|s| s.impact).unwrap_or(
                        "See the explanation; the failing component is named in the log line.",
                    ))
                    .recommend(w.steps[0])
                    .steps(w.steps.iter().copied());
            }
            (None, Some(s)) => {
                fd = fd
                    .explain(s.explanation)
                    .cause(s.title, s.root_cause)
                    .impact(s.impact)
                    .recommend(s.fix);
            }
            (None, None) => {
                fd = fd.explain("An error was logged. No known failure signature matched, so LogMind cannot classify it further without more context.").cause("Logged error.", "Unknown — inspect the surrounding log lines and stack frames.").impact("Depends on the failing component.").recommend("Open the referenced source location (if any) and check the preceding log lines.");
            }
        }
        if !first.wrapped_by.is_empty() {
            fd.explanation = format!(
                "{} The innermost cause in the exception chain is reported; it was wrapped by: {}.",
                fd.explanation,
                first.wrapped_by.join(" → ")
            );
        }
        fd.verification_method = "Reproduce the scenario after the fix and confirm the log no longer contains this signature.".into();
        fd.verification_status = VerificationStatus::NotVerified;
        cluster_ids.insert(ci, fd.id.clone());
        out.push(fd.with_id());
    }
    if clusters.len() > 300 {
        out.push(Finding::new(
            "log.clusters_truncated",
            "log",
            Category::Runtime,
            Severity::Info,
            Confidence::Verified,
            format!(
                "{} additional distinct error messages not listed",
                clusters.len() - 300
            ),
            &f.path,
            1,
            1,
        ));
    }

    // ── Latency ──
    let slow: Vec<&(f64, u32)> = durations.iter().filter(|d| d.0 >= 1000.0).collect();
    if !slow.is_empty() {
        let mut all: Vec<f64> = durations.iter().map(|d| d.0).collect();
        all.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p95 = all[((all.len() as f64 * 0.95) as usize).min(all.len() - 1)];
        let max = slow.iter().map(|d| d.0).fold(0.0, f64::max);
        let worst = slow
            .iter()
            .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap())
            .unwrap();
        out.push(
            Finding::new("log.perf.slow_operations", "log", Category::Performance, if max >= 10_000.0 { Severity::Medium } else { Severity::Low }, Confidence::Verified, format!("{} slow operation(s) ≥ 1 s (max {:.0} ms, p95 {:.0} ms of {} timed)", slow.len(), max, p95, all.len()), &f.path, worst.1, 1)
                .evidence(Evidence::at("worst", format!("{:.0} ms", max), &f.path, worst.1))
                .explain("Durations reported in the log exceed one second.")
                .impact("Higher latency; may lead to client timeouts.")
                .recommend("Profile the slowest operations; check for missing indexes, lock contention or resource pressure."),
        );
    }

    // ── Error bursts ──
    if minute_buckets.len() >= 2 {
        let mut counts: Vec<usize> = minute_buckets.values().copied().collect();
        counts.sort();
        let median = counts[counts.len() / 2].max(1);
        if let Some((minute, &n)) = minute_buckets.iter().max_by_key(|(_, &v)| v) {
            if n >= 10 && n >= median * 5 {
                out.push(Finding::new("log.error_burst", "log", Category::Reliability, Severity::Medium, Confidence::Verified, format!("Error burst: {} errors in minute {}", n, minute), &f.path, 1, 1).explain(format!("Errors per minute peaked at {} (median {}). Bursts usually point to a single triggering event just before the burst.", n, median)).recommend("Look at the first error in that minute; it is the most likely trigger."));
            }
        }
    }

    let total: usize = level_counts.values().sum();
    if total > 0 || !events.is_empty() {
        let summary = level_counts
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
                format!(
                    "Log summary: {} lines, {} error events in {} distinct groups",
                    f.line_count(),
                    events.len(),
                    clusters.len()
                ),
                &f.path,
                1,
                1,
            )
            .explain(format!(
                "Level counts: {}.",
                if summary.is_empty() {
                    "no levels detected".into()
                } else {
                    summary
                }
            )),
        );
    }
    out
}

fn floor_char(s: &str, max: usize) -> usize {
    let mut i = s.len().min(max);
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// The most specific Windows code/event for a log event. Crash reports (event 1000) put the
/// exception code a few lines below the headline, and MSI logs put the failing action's error
/// above "Return value 3", so those two look at the neighbouring lines.
fn windows_entry(f: &SourceFile, ev: &Event, own: &str) -> Option<&'static wincodes::WinEntry> {
    let found = wincodes::find(own);
    let best = found.first().copied()?;
    let lines: Vec<&str> = f.text.lines().collect();
    let window =
        |from: usize, to: usize| lines[from.min(lines.len())..to.min(lines.len())].join("\n");
    let neighbour = if best.family == "Windows Event" {
        Some(window(ev.line as usize - 1, ev.end_line as usize + 20))
    } else if best.id == "msi.return_value_3" {
        Some(window(
            (ev.line as usize).saturating_sub(16),
            ev.line as usize,
        ))
    } else {
        None
    };
    if let Some(ctx) = neighbour {
        if let Some(sp) = wincodes::find(&ctx)
            .into_iter()
            .find(|e| e.family != best.family && e.severity != Severity::Info)
        {
            return Some(sp);
        }
    }
    Some(best)
}

fn header_title(line: &str) -> Option<String> {
    let line = line.trim();
    if let Some(c) = JAVA_EXC.captures(line) {
        return Some(
            format!("{}: {}", &c[1], c.get(2).map(|m| m.as_str()).unwrap_or(""))
                .trim_end_matches([':', ' '])
                .to_string(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(text: &str) -> Vec<Finding> {
        LogAnalyzer.analyze(&SourceFile::from_text("app.log", text, None))
    }
    #[test]
    fn python_traceback_is_one_event_with_frames() {
        let r = run("2024-01-01 10:00:00 INFO start\nTraceback (most recent call last):\n  File \"/srv/app/main.py\", line 12, in handler\n    pritn(x)\nNameError: name 'pritn' is not defined\n2024-01-01 10:00:01 INFO next\n");
        let e: Vec<_> = r.iter().filter(|f| f.rule_id != "log.summary").collect();
        assert_eq!(
            e.len(),
            1,
            "{:?}",
            r.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        assert!(e[0].title.starts_with("NameError"));
        assert!(e[0]
            .evidence
            .iter()
            .any(|x| x.kind == "frame" && x.line == Some(12)));
        assert_eq!(e[0].rule_id, "log.name.error");
    }
    #[test]
    fn levelled_message_followed_by_traceback_is_one_event() {
        let e = run("2026-01-01 10:00:00 ERROR srv Unhandled exception\nTraceback (most recent call last):\n  File \"/x/app.py\", line 3, in h\n    c()\nConnectionRefusedError: [Errno 111] Connection refused\n");
        let errs: Vec<_> = e.iter().filter(|f| f.rule_id != "log.summary").collect();
        assert_eq!(
            errs.len(),
            1,
            "{:?}",
            errs.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        assert!(errs[0].title.starts_with("ConnectionRefusedError"));
        assert_eq!(errs[0].line, 1);
        assert!(errs[0]
            .evidence
            .iter()
            .any(|x| x.kind == "wrapped_by" && x.text.contains("Unhandled exception")));
    }
    #[test]
    fn java_caused_by_reports_innermost() {
        let r = run("2024-01-01 10:00:00 ERROR Request failed\norg.springframework.web.util.NestedServletException: Request processing failed\n\tat org.x.A.b(A.java:10)\nCaused by: java.sql.SQLException: Connection refused to database db:5432\n\tat org.x.Dao.q(Dao.java:42)\n\t... 3 more\n");
        let e: Vec<_> = r.iter().filter(|f| f.rule_id != "log.summary").collect();
        assert_eq!(
            e.len(),
            1,
            "{:?}",
            r.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        assert!(e[0].title.contains("SQLException"));
        assert!(e[0].evidence.iter().any(|x| x.kind == "wrapped_by"));
        assert!(e[0]
            .evidence
            .iter()
            .any(|x| x.kind == "signature" && x.text == "db.connection_refused"));
    }
    #[test]
    fn clustering_and_templates() {
        let r = run("2024-01-01 10:00:00 ERROR user 17 failed id=0x1f\n2024-01-01 10:00:01 ERROR user 99 failed id=0xff\n2024-01-01 10:00:02 INFO ok\n");
        let e: Vec<_> = r.iter().filter(|f| f.rule_id != "log.summary").collect();
        assert_eq!(e.len(), 1);
        assert!(e[0].title.ends_with("(×2)"));
    }
    #[test]
    fn detects_log_shape() {
        assert!(looks_like_log(
            "2024-01-01 10:00:00 INFO a\n2024-01-01 10:00:01 WARN b\n"
        ));
        assert!(!looks_like_log("hello\nworld\n"));
    }
    #[test]
    fn slow_ops_and_rust_panic() {
        let r = run("10:00:00 INFO GET /a took 2500ms\n10:00:01 INFO GET /b took 20ms\nthread 'main' panicked at src/main.rs:10:5:\nindex out of bounds\n");
        assert!(r.iter().any(|f| f.rule_id == "log.perf.slow_operations"));
        assert!(r.iter().any(|f| f.title.contains("index out of bounds")
            && f.evidence
                .iter()
                .any(|e| e.file.as_deref() == Some("src/main.rs"))));
    }
}
