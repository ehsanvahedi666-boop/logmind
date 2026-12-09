//! Report generation: HTML (self-contained), JSON, TXT, PDF. All formats pass through redaction,
//! never contain absolute paths, and code context is optional.

use crate::model::*;
use crate::redact::redact;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ReportOptions {
    pub include_code_context: bool,
    pub include_info: bool,
    pub min_severity: Option<Severity>,
}

impl Default for ReportOptions {
    fn default() -> Self {
        ReportOptions {
            include_code_context: true,
            include_info: true,
            min_severity: None,
        }
    }
}

/// A sanitised copy safe to export.
pub fn sanitize(r: &AnalysisResult, o: &ReportOptions) -> AnalysisResult {
    let mut c = r.clone();
    c.roots = c
        .roots
        .iter()
        .map(|p| crate::input::file_name(std::path::Path::new(p)))
        .collect();
    for f in c.files.iter_mut() {
        f.abs_path = None;
    }
    c.findings.retain(|f| {
        (o.include_info || f.severity > Severity::Info)
            && o.min_severity.map(|m| f.severity >= m).unwrap_or(true)
    });
    for f in c.findings.iter_mut() {
        f.title = redact(&f.title);
        f.code_context = if o.include_code_context {
            redact(&f.code_context)
        } else {
            String::new()
        };
        for e in f.evidence.iter_mut() {
            e.text = redact(&e.text);
        }
        if let Some(fx) = f.fix.as_mut() {
            for ed in fx.edits.iter_mut() {
                ed.replacement = redact(&ed.replacement);
            }
        }
    }
    c.recompute_summary();
    c
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn date(ts: i64) -> String {
    // UTC civil date from unix time (no external crate).
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        secs / 3600,
        secs % 3600 / 60
    )
}

fn conf(c: Confidence) -> &'static str {
    match c {
        Confidence::Verified => "verified",
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

fn role(r: Role) -> &'static str {
    match r {
        Role::RootCause => "ROOT CAUSE",
        Role::Primary => "PRIMARY",
        Role::Secondary => "SECONDARY",
        Role::Symptom => "SYMPTOM",
        Role::Independent => "INDEPENDENT",
    }
}

fn vstatus(v: VerificationStatus) -> &'static str {
    match v {
        VerificationStatus::Verified => "verified by parser/rule",
        VerificationStatus::FixVerified => "fix verified",
        VerificationStatus::FixFailed => "fix verification failed",
        VerificationStatus::NotApplicable => "n/a",
        VerificationStatus::NotVerified => "not verified",
    }
}

pub fn json(r: &AnalysisResult, o: &ReportOptions) -> String {
    serde_json::to_string_pretty(&serde_json::json!({"format": "logmind-report", "format_version": 1, "generated_at": now_unix(), "analysis": sanitize(r, o)})).unwrap_or_default()
}

pub fn text(r: &AnalysisResult, o: &ReportOptions) -> String {
    let r = sanitize(r, o);
    let mut s = String::new();
    s.push_str(&format!("LOGMIND DIAGNOSTIC REPORT\n{}\n\nAnalysis:   {}\nCreated:    {}\nEngine:     {}\nDuration:   {} ms\n\n", "=".repeat(60), r.title, date(r.created_at), r.engine_version, r.duration_ms));
    s.push_str(&format!("SUMMARY\n  Critical {}  High {}  Medium {}  Low {}  Info {}\n  Root causes identified: {}   Fixable automatically: {}\n\n", r.summary.critical, r.summary.high, r.summary.medium, r.summary.low, r.summary.info, r.summary.root_causes, r.summary.fixable));
    s.push_str("FILES\n");
    for f in &r.files {
        s.push_str(&format!(
            "  {}  [{}]  {} bytes, {} lines, {}  sha256:{}\n",
            f.path,
            f.kind,
            f.size,
            f.lines,
            f.support_level,
            &f.sha256[..16.min(f.sha256.len())]
        ));
    }
    if !r.chains.is_empty() {
        s.push_str("\nROOT CAUSE CHAINS\n");
        for c in &r.chains {
            s.push_str(&format!(
                "  [{}] {} (confidence {}, {} related)\n",
                c.id,
                c.title,
                conf(c.confidence),
                c.members.len()
            ));
            for x in &c.reasoning {
                s.push_str(&format!("      - {}\n", x));
            }
        }
    }
    s.push_str("\nFINDINGS\n");
    for f in &r.findings {
        s.push_str(&format!("\n[{}] {} — {}\n  Location:   {}:{}:{}\n  Rule:       {} ({})\n  Confidence: {}   Role: {}   Verification: {}\n", f.id, f.severity.as_str().to_uppercase(), f.title, f.file, f.line, f.column, f.rule_id, f.analyzer, conf(f.confidence), role(f.role), vstatus(f.verification_status)));
        for (k, v) in [
            ("Explanation", &f.explanation),
            ("Cause", &f.direct_cause),
            ("Root cause", &f.root_cause),
            ("Impact", &f.impact),
            ("Fix", &f.recommended_fix),
        ] {
            if !v.is_empty() {
                s.push_str(&format!("  {:<11} {}\n", format!("{}:", k), v));
            }
        }
        for e in f.evidence.iter().take(8) {
            s.push_str(&format!("  Evidence:   ({}) {}\n", e.kind, e.text));
        }
        if !f.code_context.is_empty() {
            for l in f.code_context.lines() {
                s.push_str(&format!("    {}\n", l));
            }
        }
    }
    if !r.notices.is_empty() {
        s.push_str("\nNOTICES\n");
        for n in &r.notices {
            s.push_str(&format!("  - {}\n", n));
        }
    }
    s.push_str("\nSeverity and confidence are independent. 'verified' confidence means a parser or exact rule established the finding; all other levels are pattern- or correlation-based and require review.\n");
    s
}

pub fn html(r: &AnalysisResult, o: &ReportOptions) -> String {
    let r = sanitize(r, o);
    let mut h = String::new();
    h.push_str(r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>LogMind report</title><style>
body{font:14px/1.5 system-ui,Segoe UI,sans-serif;margin:0;color:#11151a;background:#f6f7f9}main{max-width:1000px;margin:0 auto;padding:32px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 8px;border-bottom:1px solid #dde2e9;padding-bottom:6px}.meta{color:#4a5462}
.tiles{display:flex;gap:8px;margin:16px 0}.tile{background:#fff;border:1px solid #dde2e9;border-radius:10px;padding:10px 14px;min-width:90px}.tile b{display:block;font-size:22px}
.f{background:#fff;border:1px solid #dde2e9;border-left:4px solid var(--c);border-radius:8px;padding:12px 16px;margin:10px 0}.f h3{margin:0 0 6px;font-size:14px}
.sev{font:600 11px/1 system-ui;text-transform:uppercase;color:#fff;background:var(--c);padding:3px 6px;border-radius:4px;margin-right:6px}.tag{font-size:11px;border:1px solid #c8ced6;border-radius:4px;padding:1px 5px;margin-left:4px;color:#4a5462}
.critical{--c:#d1173a}.high{--c:#c85a0c}.medium{--c:#9a7400}.low{--c:#1f6fc4}.info{--c:#6b7685}
pre{background:#11151a;color:#e8ecf1;padding:10px;border-radius:6px;overflow:auto;font:12px/1.45 ui-monospace,Consolas,monospace}dl{display:grid;grid-template-columns:120px 1fr;gap:2px 12px;margin:6px 0}dt{color:#6b7685}dd{margin:0}
table{border-collapse:collapse;width:100%;background:#fff}td,th{border:1px solid #dde2e9;padding:4px 8px;text-align:left;font-size:12px}code{font:12px ui-monospace,Consolas,monospace}
.chain{background:#fff;border:1px solid #dde2e9;border-radius:8px;padding:10px 16px;margin:8px 0}footer{color:#6b7685;font-size:12px;margin-top:40px}</style></head><body><main>"#);
    h.push_str(&format!(
        "<h1>LogMind diagnostic report</h1><div class=meta>{} · {} · engine {} · {} ms</div>",
        esc(&r.title),
        date(r.created_at),
        esc(&r.engine_version),
        r.duration_ms
    ));
    h.push_str("<div class=tiles>");
    for (n, v, c) in [
        ("Critical", r.summary.critical, "critical"),
        ("High", r.summary.high, "high"),
        ("Medium", r.summary.medium, "medium"),
        ("Low", r.summary.low, "low"),
        ("Info", r.summary.info, "info"),
        ("Root causes", r.summary.root_causes, "info"),
    ] {
        h.push_str(&format!(
            "<div class=\"tile {}\"><b style=\"color:var(--c)\">{}</b>{}</div>",
            c, v, n
        ));
    }
    h.push_str("</div><h2>Files</h2><table><tr><th>File</th><th>Type</th><th>Size</th><th>Lines</th><th>Support</th><th>SHA-256</th></tr>");
    for f in &r.files {
        h.push_str(&format!("<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}…</code></td></tr>", esc(&f.path), esc(&f.kind), f.size, f.lines, esc(&f.support_level), esc(&f.sha256[..16.min(f.sha256.len())])));
    }
    h.push_str("</table>");
    if !r.chains.is_empty() {
        h.push_str("<h2>Root cause chains</h2>");
        for c in &r.chains {
            h.push_str(&format!("<div class=chain><b>{} — {}</b> <span class=tag>confidence {}</span> <span class=tag>{} related</span><ul>", esc(&c.id), esc(&c.title), conf(c.confidence), c.members.len()));
            for x in &c.reasoning {
                h.push_str(&format!("<li>{}</li>", esc(x)));
            }
            h.push_str("</ul></div>");
        }
    }
    h.push_str("<h2>Findings</h2>");
    if r.findings.is_empty() {
        h.push_str("<p>No findings.</p>");
    }
    for f in &r.findings {
        h.push_str(&format!("<div class=\"f {}\"><h3><span class=sev>{}</span>{}<span class=tag>{}</span><span class=tag>confidence {}</span></h3>", f.severity.as_str(), f.severity.as_str(), esc(&f.title), role(f.role), conf(f.confidence)));
        h.push_str(&format!("<dl><dt>Location</dt><dd><code>{}:{}:{}</code></dd><dt>Finding ID</dt><dd><code>{}</code> · rule <code>{}</code></dd>", esc(&f.file), f.line, f.column, esc(&f.id), esc(&f.rule_id)));
        for (k, v) in [
            ("Explanation", &f.explanation),
            ("Direct cause", &f.direct_cause),
            ("Root cause", &f.root_cause),
            ("Impact", &f.impact),
            ("Recommended fix", &f.recommended_fix),
            ("Verification", &f.verification_method),
        ] {
            if !v.is_empty() {
                h.push_str(&format!("<dt>{}</dt><dd>{}</dd>", k, esc(v)));
            }
        }
        h.push_str(&format!(
            "<dt>Status</dt><dd>{}</dd>",
            vstatus(f.verification_status)
        ));
        for e in f.evidence.iter().take(10) {
            h.push_str(&format!(
                "<dt>Evidence</dt><dd><span class=tag>{}</span> {}</dd>",
                esc(&e.kind),
                esc(&e.text)
            ));
        }
        h.push_str("</dl>");
        if !f.code_context.is_empty() {
            h.push_str(&format!("<pre>{}</pre>", esc(&f.code_context)));
        }
        h.push_str("</div>");
    }
    h.push_str("<footer>Generated offline by LogMind. Severity and confidence are independent: only \"verified\" findings were established by a parser or exact rule. Secrets are masked; absolute paths are omitted.</footer></main></body></html>");
    h
}

pub fn pdf(r: &AnalysisResult, o: &ReportOptions) -> Vec<u8> {
    crate::pdf::from_text("LogMind diagnostic report", &text(r, o))
}

pub fn render(r: &AnalysisResult, format: &str, o: &ReportOptions) -> anyhow::Result<Vec<u8>> {
    Ok(match format {
        "html" => html(r, o).into_bytes(),
        "json" => json(r, o).into_bytes(),
        "txt" => text(r, o).into_bytes(),
        "pdf" => pdf(r, o),
        _ => anyhow::bail!("unsupported report format"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> AnalysisResult {
        let mut f = Finding::new(
            "x",
            "y",
            Category::Secret,
            Severity::High,
            Confidence::High,
            "<script>alert(1)</script>",
            "a.py",
            3,
            1,
        );
        f.code_context = "token = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789AB'".into();
        let fi = FileInfo {
            path: "proj/a.py".into(),
            abs_path: Some("/home/me/proj/a.py".into()),
            display_name: "a.py".into(),
            kind: "code".into(),
            language: None,
            size: 1,
            sha256: "ab".repeat(32),
            lines: 1,
            encoding: "UTF-8".into(),
            analyzed: true,
            support_level: "x".into(),
            notes: vec![],
        };
        let mut r = AnalysisResult {
            model_version: 1,
            engine_version: "0".into(),
            id: "a".into(),
            title: "t".into(),
            created_at: 1_700_000_000,
            duration_ms: 1,
            roots: vec!["/home/me/proj".into()],
            files: vec![fi],
            findings: vec![f],
            chains: vec![],
            summary: Default::default(),
            notices: vec![],
        };
        r.recompute_summary();
        r
    }
    #[test]
    fn reports_escape_redact_and_hide_paths() {
        let r = sample();
        for fmt in ["html", "json", "txt"] {
            let out =
                String::from_utf8(render(&r, fmt, &ReportOptions::default()).unwrap()).unwrap();
            assert!(!out.contains("/home/me"), "{} leaks abs path", fmt);
            assert!(
                !out.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"),
                "{} leaks secret",
                fmt
            );
        }
        let h = html(&r, &ReportOptions::default());
        assert!(!h.contains("<script>alert"));
        let no_ctx = text(
            &r,
            &ReportOptions {
                include_code_context: false,
                ..Default::default()
            },
        );
        assert!(!no_ctx.contains("token ="));
        assert_eq!(date(1_700_000_000), "2023-11-14 22:13 UTC");
    }
    #[test]
    fn pdf_is_structurally_valid() {
        let p = pdf(&sample(), &ReportOptions::default());
        assert!(p.starts_with(b"%PDF-1.4"));
        assert!(p.ends_with(b"%%EOF\n"));
        let s = String::from_utf8_lossy(&p);
        assert!(s.contains("/Type /Catalog") && s.contains("startxref"));
    }
}
