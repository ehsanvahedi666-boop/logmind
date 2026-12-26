//! Exhaustive engine tests:
//!  * every machine-applicable fix found in the corpora must pass its own pre-apply verification
//!    (the target problem disappears and no new problem appears);
//!  * mutation fuzzing of every corpus file must never crash an analyzer, report positions
//!    outside the file, or propose an edit that cannot be applied;
//!  * results are deterministic and independent of the thread count;
//!  * timestamp parsing agrees across formats for random dates.
//!
//! The fuzz budget is `LM_FUZZ_ITERS` mutations per file (default 25) with seed `LM_FUZZ_SEED`;
//! release testing raises it.
use logmind_core::engine::{Engine, Progress};
use logmind_core::input::SourceFile;
use logmind_core::model::{Finding, Severity};
use logmind_core::remediation;
use logmind_core::timeparse;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut v: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    v.sort();
    for p in v {
        if p.is_dir() {
            walk(&p, out);
        } else if p.file_name().and_then(|n| n.to_str()) != Some("expect.json") {
            out.push(p);
        }
    }
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut paths = vec![];
    for d in ["tests/dataset", "tests/corpus", "testdata"] {
        walk(&root().join(d), &mut paths);
    }
    paths
        .into_iter()
        .map(|p| {
            let name = p
                .strip_prefix(root())
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (name, std::fs::read(&p).unwrap())
        })
        .collect()
}

fn sf(name: &str, bytes: Vec<u8>) -> SourceFile {
    SourceFile::from_bytes(name, None, bytes, None)
}

#[test]
fn every_fix_in_the_corpora_passes_its_own_verification() {
    let engine = Engine::new(2);
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = vec![];
    for (name, bytes) in corpus() {
        let file = sf(&name, bytes);
        for f in engine.analyze_files(std::slice::from_ref(&file)) {
            if f.fix
                .as_ref()
                .is_none_or(|x| x.edits.is_empty() && x.output_encoding.is_none())
            {
                continue;
            }
            match remediation::preview(&engine, &file, &f) {
                Ok(p) if p.verification.status == "PASS" => {
                    *by_rule.entry(f.rule_id.clone()).or_default() += 1;
                }
                Ok(p) => failures.push(format!(
                    "{} {} line {}: resolved={} new={:?}",
                    name,
                    f.rule_id,
                    f.line,
                    p.verification.target_resolved,
                    p.verification.new_findings
                )),
                Err(e) => failures.push(format!("{} {} line {}: {}", name, f.rule_id, f.line, e)),
            }
        }
    }
    println!("verified fixes by rule ({} rules):", by_rule.len());
    for (r, n) in &by_rule {
        println!("  {:<36} {}", r, n);
    }
    assert!(
        failures.is_empty(),
        "fixes that do not verify:\n{}",
        failures.join("\n")
    );
    assert!(
        by_rule.len() >= 25,
        "fix coverage dropped: {} rules",
        by_rule.len()
    );
}

const TOKENS: &[&str] = &[
    ",",
    "}",
    "{",
    "]",
    "[",
    "\"",
    "'",
    "\\",
    "\n",
    "\r\n",
    "\r",
    "\t",
    "\u{feff}",
    "\u{202e}",
    "\u{2066}",
    "\u{200b}",
    "\u{00a0}",
    "\0",
    "é",
    "😀",
    "€",
    "ﷺ",
    "::",
    "<",
    ">",
    "&",
    "%",
    "${",
    "  ",
    "#",
    "//",
    "/*",
    "*/",
    "<!--",
    "]]>",
    "=",
    ":",
    "-",
    "Traceback (most recent call last):\n",
    "\tat a.B.c(B.java:1)\n",
    "ERROR ",
    "2024-02-30 25:61:00 ",
    "0x",
    "C:\\new\\",
    "@echo off\n",
    "[HKLM\\x]\n",
    "<?xml",
    "---\n",
    "true",
    "True",
    "nan",
    "1e999",
    "\u{10ffff}",
];

fn mutate(rng: &mut StdRng, src: &[u8]) -> Vec<u8> {
    let mut b = src.to_vec();
    for _ in 0..rng.gen_range(1..=4) {
        let len = b.len();
        match rng.gen_range(0..7) {
            0 if len > 0 => {
                let s = rng.gen_range(0..len);
                let e = (s + rng.gen_range(1..=16)).min(len);
                b.drain(s..e);
            }
            1 if len > 0 => {
                let s = rng.gen_range(0..len);
                let e = (s + rng.gen_range(1..=64)).min(len);
                let chunk = b[s..e].to_vec();
                let at = rng.gen_range(0..=b.len());
                b.splice(at..at, chunk);
            }
            2 => {
                let t = TOKENS[rng.gen_range(0..TOKENS.len())].as_bytes();
                let at = rng.gen_range(0..=len);
                b.splice(at..at, t.iter().copied());
            }
            3 if len > 0 => {
                let i = rng.gen_range(0..len);
                b[i] = rng.gen();
            }
            4 if len > 1 => b.truncate(rng.gen_range(0..len)),
            5 => {
                let at = rng.gen_range(0..=len);
                let long = vec![b'x'; rng.gen_range(1..20_000)];
                b.splice(at..at, long);
            }
            _ => {
                let at = rng.gen_range(0..=len);
                let line = b"\n2024-05-01 10:00:00 ERROR could not connect to server: Connection refused\n";
                b.splice(at..at, line.iter().copied());
            }
        }
    }
    b
}

fn check(name: &str, file: &SourceFile, findings: &[Finding]) -> Vec<String> {
    let mut bad = vec![];
    let lines = file.line_count().max(1) + 1;
    for f in findings {
        if f.rule_id == "engine.analyzer_failure" {
            bad.push(format!("{}: {}", name, f.title));
        }
        if f.file == file.path && (f.line == 0 || f.line > lines) {
            bad.push(format!(
                "{}: {} at line {} of {}",
                name, f.rule_id, f.line, lines
            ));
        }
        if let Some(fix) = &f.fix {
            if let Err(e) = remediation::apply_edits(&file.text, &fix.edits) {
                bad.push(format!(
                    "{}: {} fix cannot be applied: {}",
                    name, f.rule_id, e
                ));
            }
        }
    }
    bad
}

#[test]
fn mutation_fuzzing_never_crashes_or_misplaces() {
    let iters: usize = std::env::var("LM_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25);
    let engine = Engine::new(1);
    let seed: u64 = std::env::var("LM_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x10_6d_1d);
    let mut rng = StdRng::seed_from_u64(seed);
    let mut bad = vec![];
    let (mut runs, mut slowest) = (0usize, (Duration::ZERO, String::new()));
    for (name, bytes) in corpus() {
        for k in 0..iters {
            let m = mutate(&mut rng, &bytes);
            // Also exercise decoding: UTF-16 and BOM-prefixed variants of a few mutants.
            let m = match k % 10 {
                7 => {
                    let mut v = vec![0xFF, 0xFE];
                    for u in String::from_utf8_lossy(&m).encode_utf16() {
                        v.extend(u.to_le_bytes());
                    }
                    v
                }
                8 => [&[0xEF, 0xBB, 0xBF][..], &m].concat(),
                _ => m,
            };
            let file = sf(&name, m);
            let t = Instant::now();
            let found = engine.analyze_files(std::slice::from_ref(&file));
            let el = t.elapsed();
            if el > slowest.0 {
                slowest = (el, format!("{} #{}", name, k));
            }
            bad.extend(check(&name, &file, &found));
            runs += 1;
        }
    }
    println!(
        "{} mutated inputs analysed; slowest {:?} ({})",
        runs, slowest.0, slowest.1
    );
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(
        slowest.0 < Duration::from_secs(20),
        "pathological input: {:?} {}",
        slowest.0,
        slowest.1
    );
}

#[test]
fn random_bytes_with_every_extension() {
    let exts = [
        "json", "yaml", "yml", "toml", "xml", "config", "ini", "env", "csv", "log", "txt", "py",
        "js", "ts", "java", "c", "cpp", "cs", "rs", "go", "sh", "ps1", "bat", "cmd", "reg", "sql",
        "php", "html", "css", "md", "evtx", "dmp", "pdf", "docx", "xlsx", "zip",
    ];
    let engine = Engine::new(1);
    let mut rng = StdRng::seed_from_u64(7);
    let mut bad = vec![];
    for ext in exts
        .iter()
        .chain(["Dockerfile", "package.json", "requirements.txt", ".env"].iter())
    {
        for _ in 0..8 {
            let n = rng.gen_range(0..4096);
            let bytes: Vec<u8> = (0..n).map(|_| rng.gen()).collect();
            let name = if ext.contains('.') || ext.starts_with('D') {
                ext.to_string()
            } else {
                format!("f.{}", ext)
            };
            let file = sf(&name, bytes);
            bad.extend(check(
                &name,
                &file,
                &engine.analyze_files(std::slice::from_ref(&file)),
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn results_are_deterministic_and_thread_independent() {
    let paths = vec![
        root().join("tests/corpus").to_string_lossy().into_owned(),
        root()
            .join("testdata/demo-project")
            .to_string_lossy()
            .into_owned(),
    ];
    let digest = |threads: usize| {
        let (r, _) = Engine::new(threads)
            .analyze_paths(&paths, &Progress::default())
            .unwrap();
        let f: Vec<String> = r
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{}|{}|{}|{:?}|{:?}|{:?}",
                    f.id, f.rule_id, f.line, f.severity, f.role, f.chain_id
                )
            })
            .collect();
        let c: Vec<String> = r
            .chains
            .iter()
            .map(|c| format!("{}|{}|{}", c.id, c.root_finding, c.members.len()))
            .collect();
        (f, c)
    };
    let a = digest(1);
    assert!(!a.0.is_empty());
    assert_eq!(a, digest(1), "two runs differ");
    assert_eq!(a, digest(3), "result depends on the thread count");
}

#[test]
fn clean_files_stay_clean_under_harmless_edits() {
    // Appending a newline or trailing spaces to a clean file must not create problems above Low.
    let engine = Engine::new(1);
    let mut bad = vec![];
    for (name, bytes) in corpus().into_iter().filter(|(n, _)| n.contains("_clean")) {
        for suffix in [&b"\n"[..], b"\n\n", b"  \n"] {
            let file = sf(&name, [&bytes[..], suffix].concat());
            for f in engine.analyze_files(std::slice::from_ref(&file)) {
                if f.severity > Severity::Low {
                    bad.push(format!(
                        "{} (+{:?}): {} {}",
                        name, suffix, f.rule_id, f.title
                    ));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn timestamp_formats_agree_for_random_dates() {
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut rng = StdRng::seed_from_u64(42);
    for _ in 0..5000 {
        let ms = rng.gen_range(946_684_800_000i64..4_102_444_800_000); // 2000..2100
        let ms = ms - ms % 1000;
        let iso = timeparse::iso(ms);
        let (y, mo, d) = (&iso[0..4], &iso[5..7], &iso[8..10]);
        let (h, mi, s) = (&iso[11..13], &iso[14..16], &iso[17..19]);
        let mon = MON[mo.parse::<usize>().unwrap() - 1];
        let h24: u32 = h.parse().unwrap();
        let (h12, ampm) = match h24 {
            0 => (12, "AM"),
            1..=11 => (h24, "AM"),
            12 => (12, "PM"),
            _ => (h24 - 12, "PM"),
        };
        let forms = [
            format!("{}-{}-{}T{}:{}:{}Z", y, mo, d, h, mi, s),
            format!("{}-{}-{} {}:{}:{}.000 ERROR x", y, mo, d, h, mi, s),
            format!("{}/{}/{}:{}:{}:{} +0000", d, mon, y, h, mi, s),
            format!(
                "{}/{}/{} {}:{}:{} {}",
                mo.trim_start_matches('0'),
                d,
                y,
                h12,
                mi,
                s,
                ampm
            ),
            format!("{}.{}.{} {}:{}:{}", d, mo, y, h, mi, s),
            format!("Mon, {} {} {} {}:{}:{} GMT", d, mon, y, h, mi, s),
            format!("{{\"ts\":{}}}", ms / 1000),
            format!("{}-{}-{}T{}:{}:{}+05:30", y, mo, d, h, mi, s),
        ];
        for (i, f) in forms.iter().enumerate() {
            let got = timeparse::find(f, None).unwrap_or_else(|| panic!("not parsed: {}", f));
            let want = if i == 7 { ms - 330 * 60_000 } else { ms };
            assert_eq!(got.ms, want, "{}", f);
            assert!(got.precise);
        }
    }
}

#[test]
fn large_log_is_analysed_within_budget() {
    // 120 000 lines with 20 000 error events of 40 distinct shapes.
    let mut log = String::with_capacity(12 << 20);
    for i in 0..120_000u32 {
        let (m, s) = (i / 60 % 60, i % 60);
        if i % 6 == 0 {
            log.push_str(&format!(
                "2024-05-01 1{}:{:02}:{:02},{:03} ERROR worker-{} job {} failed: upstream {} timed out after {} ms\n",
                i / 36_000, m, s, i % 1000, i % 40, i, i % 7, 1000 + i % 500
            ));
        } else {
            log.push_str(&format!(
                "2024-05-01 1{}:{:02}:{:02},{:03} INFO request {} served in {} ms\n",
                i / 36_000,
                m,
                s,
                i % 1000,
                i,
                i % 90
            ));
        }
    }
    let engine = Engine::new(2);
    let t = Instant::now();
    let (r, _) = engine
        .analyze_text("big.log", &log, None, &Progress::default())
        .unwrap();
    let el = t.elapsed();
    println!("120k-line log: {:?}, {} findings", el, r.findings.len());
    let groups: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("log.net"))
        .collect();
    assert!(
        groups.len() <= 8,
        "template mining should group worker/job variants: {}",
        groups.len()
    );
    let limit = if cfg!(debug_assertions) { 60 } else { 10 };
    assert!(el < Duration::from_secs(limit), "too slow: {:?}", el);
}

#[test]
fn extreme_nesting_does_not_overflow_the_stack() {
    let engine = Engine::new(1);
    let n = 50_000;
    let cases = [
        ("deep.json", "[".repeat(n)),
        ("deep2.json", format!("{}1{}", "[".repeat(n), "]".repeat(n))),
        ("deep.yaml", "- ".repeat(n) + "x\n"),
        ("deep.yml", "{a: ".repeat(n)),
        ("deep.xml", "<a>".repeat(n)),
        (
            "deep.py",
            format!("x = {}1{}\n", "(".repeat(n), ")".repeat(n)),
        ),
        (
            "deep.js",
            format!("let x = {}1{};\n", "[".repeat(n), "]".repeat(n)),
        ),
        (
            "deep.toml",
            format!("a = {}1{}\n", "[".repeat(n), "]".repeat(n)),
        ),
        ("deep.html", "<div>".repeat(n)),
        ("deep.log", "Caused by: java.lang.X: y\n".repeat(n)),
    ];
    let mut bad = vec![];
    for (name, text) in cases {
        let file = sf(name, text.into_bytes());
        bad.extend(check(
            name,
            &file,
            &engine.analyze_files(std::slice::from_ref(&file)),
        ));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
