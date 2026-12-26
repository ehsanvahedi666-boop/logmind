//! Root cause analysis: builds an evidence graph between findings and classifies each finding as
//! root cause, primary, secondary, symptom or independent. Every link records its reasoning and a
//! confidence; links derived from domain knowledge are hypotheses (Medium/Low), links derived from
//! exact source positions are High.

use crate::knowledge::{self, Kind};
use crate::model::*;
use std::collections::HashMap;

#[derive(Debug, Clone)]
struct Link {
    parent: usize,
    child: usize,
    confidence: Confidence,
    reason: String,
}

fn sigs(f: &Finding) -> Vec<&str> {
    let v: Vec<&str> = f
        .evidence
        .iter()
        .filter(|e| e.kind == "signature")
        .map(|e| e.text.as_str())
        .collect();
    if v.is_empty()
        && f.analyzer == "log"
        && f.severity >= Severity::Medium
        && f.category == Category::Runtime
    {
        return vec!["generic.error"];
    }
    v
}

fn first_seen(f: &Finding) -> Option<&str> {
    f.evidence
        .iter()
        .find(|e| e.kind == "first_seen")
        .map(|e| e.text.as_str())
}

/// Ordering of two log findings: Some(true) if a happened before b.
/// Parsed event times win when they can be compared (both carry a full date, or both come from
/// the same file); event-log exports list newest first, so line order lies there. Then ISO
/// `first_seen` strings, then the parser's sequence number, then line order within one file.
fn before(a: &Finding, b: &Finding) -> Option<bool> {
    if let (Some(x), Some(y)) = (a.time, b.time) {
        if ((x.precise && y.precise) || a.file == b.file) && x.first_ms != y.first_ms {
            return Some(x.first_ms < y.first_ms);
        }
    }
    let iso = |x: &str| {
        x.as_bytes().get(4) == Some(&b'-') && x.is_char_boundary(19.min(x.len())) && x.len() >= 19
    };
    if let (Some(x), Some(y)) = (first_seen(a), first_seen(b)) {
        if iso(x) && iso(y) && x[..19] != y[..19] {
            return Some(x[..19] < y[..19]);
        }
    }
    if a.file == b.file {
        let seq = |f: &Finding| {
            f.evidence
                .iter()
                .find(|e| e.kind == "seq")
                .map(|e| e.text.clone())
        };
        if let (Some(x), Some(y)) = (seq(a), seq(b)) {
            return Some(x < y);
        }
        return Some(a.line < b.line);
    }
    None
}

/// How long after the cause's last occurrence the effect started (0 while the cause is ongoing).
/// None when the two times cannot be compared.
fn gap_ms(cause: &Finding, effect: &Finding) -> Option<i64> {
    let (x, y) = (cause.time?, effect.time?);
    if !((x.precise && y.precise) || cause.file == effect.file) {
        return None;
    }
    Some((y.first_ms - x.last_ms).max(0))
}

/// An effect more than this long after its cause's last occurrence is not linked to it.
pub const INCIDENT_WINDOW_MS: i64 = 60 * crate::timeparse::MINUTE;
/// Time constant of the proximity weight: after a five-minute gap the weight is e^-1 ≈ 0.37.
const PROXIMITY_TAU_MS: f64 = 5.0 * 60_000.0;

/// Score of the hypothesis "a caused b" in 0..1, with its parts for the explanation.
/// prior: how often this kind of failure is an upstream cause (root 1.0, intermediate 0.7,
/// symptom 0.4); proximity: e^(−gap/5 min), or 0.5 when only the line order is known;
/// specificity: 0.5 when the effect is an unclassified error.
fn score(kind_a: Kind, gap: Option<i64>, effect_sig: &str) -> (f64, f64, f64) {
    let prior = match kind_a {
        Kind::Root => 1.0,
        Kind::Intermediate => 0.7,
        Kind::Symptom => 0.4,
    };
    let proximity = match gap {
        Some(g) => (-(g as f64) / PROXIMITY_TAU_MS).exp(),
        None => 0.5,
    };
    let spec = if effect_sig == "generic.error" {
        0.5
    } else {
        1.0
    };
    (prior * (0.4 + 0.6 * proximity) * spec, prior, proximity)
}

/// (score, prior, proximity, gap, cause index, cause signature, effect signature)
type Candidate<'a> = (f64, f64, f64, Option<i64>, usize, &'a str, &'a str);

fn kind_of(s: &str) -> Kind {
    knowledge::get(s).map(|x| x.kind).unwrap_or(Kind::Symptom)
}

pub fn investigate(r: &mut AnalysisResult) {
    let n = r.findings.len();
    let mut links: Vec<Link> = vec![];
    let id_index: HashMap<String, usize> = r
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| (f.id.clone(), i))
        .collect();

    // 1. Syntax cascades inside one file.
    let mut by_file: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, f) in r.findings.iter().enumerate() {
        if f.category == Category::Syntax && f.analyzer != "log" {
            by_file.entry(f.file.as_str()).or_default().push(i);
        }
    }
    let mut syntax_files: Vec<String> = vec![];
    for (file, mut idx) in by_file {
        idx.sort_by_key(|&i| (r.findings[i].line, r.findings[i].column));
        syntax_files.push(file.to_string());
        for &c in idx.iter().skip(1) {
            links.push(Link { parent: idx[0], child: c, confidence: Confidence::Medium, reason: format!("Parser error recovery: syntax errors after the first one (line {}) are frequently consequences of it. Fix the first error and re-analyze.", r.findings[idx[0]].line) });
        }
    }
    // Semantic results in files that do not parse are less reliable.
    for f in r.findings.iter_mut() {
        if syntax_files.contains(&f.file)
            && f.category != Category::Syntax
            && f.analyzer != "log"
            && f.source != Source::Correlation
        {
            f.confidence = match f.confidence {
                Confidence::Verified | Confidence::High => Confidence::Medium,
                _ => Confidence::Low,
            };
            f.evidence.push(Evidence::new("reliability", "File contains syntax errors; this result was computed on a partially recovered parse tree."));
        }
    }

    // 2. Log stack frame → code finding at the same location.
    for (li, lf) in r
        .findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.analyzer == "log")
    {
        for e in lf.evidence.iter().filter(|e| e.kind == "source_link") {
            let (Some(file), Some(line)) = (&e.file, e.line) else {
                continue;
            };
            for (ci, cf) in r.findings.iter().enumerate() {
                if cf.analyzer != "log"
                    && &cf.file == file
                    && cf.line.abs_diff(line) <= 1
                    && matches!(
                        cf.category,
                        Category::Syntax
                            | Category::Semantic
                            | Category::Import
                            | Category::Reliability
                            | Category::Security
                    )
                {
                    links.push(Link { parent: ci, child: li, confidence: Confidence::High, reason: format!("The runtime stack trace passes through {}:{}, exactly where static analysis found \"{}\".", file, line, cf.title) });
                }
            }
        }
    }

    // 3. Correlation findings that explain a log finding.
    for (pi, pf) in r.findings.iter().enumerate() {
        for e in pf.evidence.iter().filter(|e| e.kind == "explains") {
            if let Some(&ci) = id_index.get(&e.text) {
                links.push(Link {
                    parent: pi,
                    child: ci,
                    confidence: Confidence::Medium,
                    reason: format!(
                        "\"{}\" explains the runtime failure \"{}\".",
                        pf.title, r.findings[ci].title
                    ),
                });
            }
        }
    }

    // 4. Causal chains between log events using the knowledge base.
    let logs: Vec<usize> = (0..n)
        .filter(|&i| r.findings[i].analyzer == "log" && !sigs(&r.findings[i]).is_empty())
        .collect();
    let has_parent: Vec<bool> = {
        let mut v = vec![false; n];
        for l in &links {
            v[l.child] = true;
        }
        v
    };
    for &b in &logs {
        if has_parent[b] {
            continue;
        }
        let fb = &r.findings[b];
        let sb = sigs(fb);
        let mut best: Option<Candidate> = None;
        for &a in &logs {
            if a == b {
                continue;
            }
            let fa = &r.findings[a];
            if before(fa, fb) != Some(true) {
                continue;
            }
            let gap = gap_ms(fa, fb);
            if gap.is_some_and(|g| g > INCIDENT_WINDOW_MS) {
                continue;
            }
            for sa in sigs(fa) {
                for &s in &sb {
                    if !knowledge::can_cause(sa, s) {
                        continue;
                    }
                    let (sc, prior, prox) = score(kind_of(sa), gap, s);
                    let better = match best {
                        None => true,
                        Some((bs, _, _, _, bi, _, _)) => {
                            sc > bs + 1e-9
                                || ((sc - bs).abs() <= 1e-9
                                    && before(fa, &r.findings[bi]) == Some(true))
                        }
                    };
                    if better {
                        best = Some((sc, prior, prox, gap, a, sa, s));
                    }
                }
            }
        }
        if let Some((sc, prior, prox, gap, a, sa, s)) = best {
            let fa = &r.findings[a];
            let conf = if s == "generic.error" || sc < 0.45 {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            let sig_a = knowledge::get(sa).map(|x| x.title).unwrap_or(sa);
            let sig_b = knowledge::get(s)
                .map(|x| x.title)
                .unwrap_or("an unclassified error");
            let cause = format!("\"{}\" ({}:{})", fa.title, fa.file, fa.line);
            let when = match gap {
                Some(0) => format!("while {} was still occurring", cause),
                Some(g) => format!("{} after {}", crate::timeparse::human_gap(g), cause),
                None => format!("after {} in the same file", cause),
            };
            links.push(Link {
                parent: a,
                child: b,
                confidence: conf,
                reason: format!(
                    "\"{}\" ({}:{}) started {}. Known failure pattern: {} can cause {}. Score {:.2} (cause prior {:.1} × time proximity {:.2}).",
                    fb.title, fb.file, fb.line, when, sig_a, sig_b, sc, prior, prox
                ),
            });
        }
    }

    // Deduplicate: keep the strongest link per child.
    let mut parent_of: HashMap<usize, Link> = HashMap::new();
    for l in links {
        if l.parent == l.child {
            continue;
        }
        match parent_of.get(&l.child) {
            Some(p) if p.confidence >= l.confidence => {}
            _ => {
                parent_of.insert(l.child, l);
            }
        }
    }
    // Break cycles by walking up with a bound.
    let root_of = |mut i: usize| -> usize {
        let mut steps = 0;
        while let Some(l) = parent_of.get(&i) {
            i = l.parent;
            steps += 1;
            if steps > n {
                break;
            }
        }
        i
    };
    let mut chains: HashMap<usize, Vec<usize>> = HashMap::new();
    for &c in parent_of.keys() {
        chains.entry(root_of(c)).or_default().push(c);
    }

    let mut out_chains = vec![];
    let mut roots: Vec<usize> = chains.keys().copied().collect();
    roots.sort_by_key(|&i| {
        (
            std::cmp::Reverse(r.findings[i].severity),
            r.findings[i].file.clone(),
            r.findings[i].line,
        )
    });
    for (k, root) in roots.into_iter().enumerate() {
        let mut members = chains.remove(&root).unwrap_or_default();
        members.sort_by_key(|&i| (r.findings[i].file.clone(), r.findings[i].line));
        let chain_id = format!("C{}", k + 1);
        let mut conf = Confidence::High;
        let mut reasoning = vec![];
        let mut links = vec![];
        let mut timeline = None;
        for &m in &members {
            let mut cur = m;
            let mut guard = 0;
            while let Some(l) = parent_of.get(&cur) {
                conf = conf.min(l.confidence);
                cur = l.parent;
                guard += 1;
                if guard > n {
                    break;
                }
            }
            let reason = parent_of.get(&m).map(|l| l.reason.clone());
            links.push(reason.clone().unwrap_or_default());
            reasoning.extend(reason);
        }
        let times: Vec<EventTime> = std::iter::once(root)
            .chain(members.iter().copied())
            .filter_map(|i| r.findings[i].time)
            .collect();
        if times.len() >= 2 {
            let precise = times.iter().all(|t| t.precise);
            let t0 = times.iter().map(|t| t.first_ms).min().unwrap_or(0);
            let t1 = times.iter().map(|t| t.last_ms).max().unwrap_or(t0);
            if precise
                || members
                    .iter()
                    .all(|&m| r.findings[m].file == r.findings[root].file)
            {
                let line = format!(
                    "Incident timeline: {} to {} ({}), {} related findings.",
                    crate::timeparse::show(t0, precise),
                    crate::timeparse::show(t1, precise),
                    crate::timeparse::human_gap(t1 - t0),
                    members.len() + 1
                );
                reasoning.insert(0, line.clone());
                timeline = Some(line);
            }
        }
        let root_sig_kind = sigs(&r.findings[root]).first().map(|s| kind_of(s));
        let is_code = r.findings[root].analyzer != "log";
        let root_role = if is_code
            || r.findings[root].source == Source::Correlation
            || root_sig_kind == Some(Kind::Root)
        {
            Role::RootCause
        } else {
            Role::Primary
        };
        let root_title = r.findings[root].title.clone();
        let root_line = r.findings[root].line;
        let root_file = r.findings[root].file.clone();
        let root_id = r.findings[root].id.clone();
        {
            let rf = &mut r.findings[root];
            rf.role = root_role;
            rf.chain_id = Some(chain_id.clone());
        }
        let member_ids: Vec<String> = members.iter().map(|&m| r.findings[m].id.clone()).collect();
        r.findings[root].related = member_ids.clone();
        for &m in &members {
            let parent = parent_of.get(&m).map(|l| l.parent).unwrap_or(root);
            let parent_id = r.findings[parent].id.clone();
            let f = &mut r.findings[m];
            let sig_kind = sigs(f)
                .iter()
                .map(|s| kind_of(s))
                .min_by_key(|k| knowledge::rank(*k));
            f.role = match (f.analyzer.as_str(), sig_kind) {
                ("log", Some(Kind::Symptom)) | ("log", None) => Role::Symptom,
                ("log", _) if sigs(f) == vec!["generic.error"] => Role::Symptom,
                _ => Role::Secondary,
            };
            f.chain_id = Some(chain_id.clone());
            f.related = vec![parent_id];
            f.root_cause = format!(
                "Probably caused by \"{}\" ({}:{}) — see root-cause chain {}.",
                root_title, root_file, root_line, chain_id
            );
        }
        let title = match root_role {
            Role::RootCause => format!("Root cause: {}", root_title),
            _ => format!("First observed failure: {}", root_title),
        };
        out_chains.push(Chain {
            id: chain_id,
            title,
            root_finding: root_id,
            members: member_ids,
            confidence: conf,
            reasoning,
            timeline,
            links,
        });
    }
    r.chains = out_chains;
    r.recompute_summary();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::{log::LogAnalyzer, Analyzer};
    use crate::input::SourceFile;

    fn result(findings: Vec<Finding>) -> AnalysisResult {
        AnalysisResult {
            model_version: 1,
            engine_version: "t".into(),
            id: "a".into(),
            title: "t".into(),
            created_at: 0,
            duration_ms: 0,
            roots: vec![],
            files: vec![],
            findings,
            chains: vec![],
            summary: Default::default(),
            notices: vec![],
        }
    }

    #[test]
    fn database_outage_is_root_and_5xx_are_symptoms() {
        let log = "2024-05-01 10:00:00 INFO service up\n2024-05-01 10:00:05 ERROR psycopg2.OperationalError: could not connect to server: Connection refused (db:5432)\n2024-05-01 10:00:06 ERROR QueuePool limit of size 5 overflow 10 reached, connection timed out\n2024-05-01 10:00:07 ERROR GET /api/orders 503 Service Unavailable\n2024-05-01 10:00:08 ERROR GET /api/users 503 Service Unavailable\n";
        let f = SourceFile::from_text("app.log", log, None);
        let mut r = result(LogAnalyzer.analyze(&f));
        investigate(&mut r);
        let db = r
            .findings
            .iter()
            .find(|f| f.rule_id == "log.db.connection_refused")
            .unwrap();
        let pool = r
            .findings
            .iter()
            .find(|f| f.rule_id == "log.db.pool_exhausted")
            .unwrap();
        let http = r
            .findings
            .iter()
            .find(|f| f.rule_id == "log.http.5xx")
            .unwrap();
        assert_eq!(
            db.role,
            Role::Primary,
            "db is intermediate kind: first observed failure"
        );
        assert_eq!(pool.role, Role::Secondary);
        assert_eq!(http.role, Role::Symptom);
        assert_eq!(r.chains.len(), 1);
        assert_eq!(r.chains[0].root_finding, db.id);
    }

    #[test]
    fn disk_full_is_root_cause() {
        let log = "2024-05-01 10:00:00 ERROR could not write to file \"pg_wal/0001\": No space left on device\n2024-05-01 10:00:03 ERROR database connection refused: is the server running on host db port 5432\n2024-05-01 10:00:04 ERROR 500 Internal Server Error\n";
        let mut r = result(LogAnalyzer.analyze(&SourceFile::from_text("x.log", log, None)));
        investigate(&mut r);
        let disk = r
            .findings
            .iter()
            .find(|f| f.rule_id == "log.disk.full")
            .unwrap();
        assert_eq!(disk.role, Role::RootCause);
        assert_eq!(r.chains[0].members.len(), 2);
    }

    #[test]
    fn syntax_cascade() {
        let mk = |l| {
            Finding::new(
                "syntax.error",
                "syntax",
                Category::Syntax,
                Severity::High,
                Confidence::High,
                format!("e{}", l),
                "a.py",
                l,
                1,
            )
        };
        let mut r = result(vec![mk(3), mk(1), mk(9)]);
        investigate(&mut r);
        let first = r.findings.iter().find(|f| f.line == 1).unwrap();
        assert_eq!(first.role, Role::RootCause);
        assert!(
            r.findings
                .iter()
                .filter(|f| f.role == Role::Secondary)
                .count()
                == 2
        );
    }

    fn analyze(files: &[(&str, &str)]) -> AnalysisResult {
        let mut v = vec![];
        for (name, text) in files {
            v.extend(LogAnalyzer.analyze(&SourceFile::from_text(name, text, None)));
        }
        let mut r = result(v);
        investigate(&mut r);
        r
    }

    #[test]
    fn causes_far_outside_the_incident_window_are_not_linked() {
        let r = analyze(&[(
            "x.log",
            "2024-05-01 08:00:00 ERROR write failed: No space left on device\n2024-05-01 17:00:00 ERROR GET /a 500 Internal Server Error\n",
        )]);
        assert!(r.chains.is_empty(), "{:?}", r.chains);
        let r = analyze(&[(
            "x.log",
            "2024-05-01 08:00:00 ERROR write failed: No space left on device\n2024-05-01 08:20:00 ERROR GET /a 500 Internal Server Error\n",
        )]);
        assert_eq!(r.chains.len(), 1);
        assert!(
            r.chains[0]
                .reasoning
                .iter()
                .any(|x| x.contains("20 min 0 s after")),
            "{:?}",
            r.chains[0].reasoning
        );
        assert!(r.chains[0].reasoning[0]
            .starts_with("Incident timeline: 2024-05-01 08:00:00 to 2024-05-01 08:20:00"));
    }

    #[test]
    fn root_cause_found_across_files_by_time() {
        // The database log is listed second, but its disk-full error happened first.
        let r = analyze(&[
            (
                "app.log",
                "2024-05-01T10:00:05Z ERROR could not connect to server: Connection refused (db:5432)\n2024-05-01T10:00:06Z ERROR GET /orders 500 Internal Server Error\n",
            ),
            (
                "postgres.log",
                "2024-05-01 12:00:00.100 +0200 PANIC could not write to file \"pg_wal/xlogtemp.31\": No space left on device\n",
            ),
        ]);
        let disk = r
            .findings
            .iter()
            .find(|f| f.rule_id == "log.disk.full")
            .unwrap();
        assert_eq!(disk.role, Role::RootCause);
        assert_eq!(r.chains.len(), 1, "{:?}", r.chains);
        assert_eq!(r.chains[0].members.len(), 2);
        assert!(r.chains[0]
            .reasoning
            .iter()
            .any(|x| x.contains("postgres.log")));
    }

    #[test]
    fn closer_cause_of_the_same_kind_wins() {
        let r = analyze(&[(
            "x.log",
            "2024-05-01 10:00:00 ERROR getaddrinfo ENOTFOUND api.partner.example\n2024-05-01 10:29:00 ERROR SSLHandshakeException: PKIX path building failed\n2024-05-01 10:30:00 ERROR GET /pay 502 Bad Gateway\n",
        )]);
        let http = r
            .findings
            .iter()
            .find(|f| f.rule_id == "log.http.5xx")
            .unwrap();
        let tls = r
            .findings
            .iter()
            .find(|f| f.rule_id == "log.tls.failure")
            .unwrap();
        assert_eq!(http.related, vec![tls.id.clone()]);
    }

    #[test]
    fn independent_findings_stay_independent() {
        let mut r = result(vec![Finding::new(
            "x",
            "python",
            Category::Style,
            Severity::Low,
            Confidence::High,
            "t",
            "a.py",
            1,
            1,
        )]);
        investigate(&mut r);
        assert_eq!(r.findings[0].role, Role::Independent);
        assert!(r.chains.is_empty());
    }
}
