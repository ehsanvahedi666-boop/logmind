//! Negative, boundary and security tests for the engine as a whole.
use logmind_core::detect::FileKind;
use logmind_core::engine::{Engine, Progress};
use logmind_core::input::SourceFile;
use logmind_core::model::Severity;
use std::path::PathBuf;

fn eng() -> Engine {
    Engine::new(2)
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("lm-rb-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn no_process_execution_anywhere_in_the_product_code() {
    // The product must never execute analyzed input; it does not spawn processes at all.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut offenders = vec![];
    for dir in [
        "crates/logmind-core/src",
        "crates/logmind-cli/src",
        "src-tauri/src",
    ] {
        for e in walk(&root.join(dir)) {
            let t = std::fs::read_to_string(&e).unwrap();
            for pat in [
                "Command::new",
                "std::process::Command",
                "libc::exec",
                "ShellExecute",
            ] {
                if t.contains(pat) {
                    offenders.push(format!("{} contains {}", e.display(), pat));
                }
            }
        }
    }
    assert!(offenders.is_empty(), "{:?}", offenders);
}

fn walk(d: &std::path::Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(d).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
            out.push(p);
        }
    }
    out
}

#[test]
fn empty_and_whitespace_inputs_are_handled() {
    for (name, text) in [
        ("a.py", ""),
        ("a.json", "   \n"),
        ("a.log", "\n\n"),
        ("a.yaml", ""),
        ("x", ""),
    ] {
        let r = eng().analyze_text(name, text, None, &Progress::default());
        assert!(r.is_ok(), "{} failed: {:?}", name, r.err());
    }
}

#[test]
fn binary_input_is_identified_not_decoded() {
    let d = tmp("bin");
    let mut bytes = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
    bytes.extend((0..4096).map(|i| (i % 251) as u8));
    std::fs::write(d.join("tool.exe"), &bytes).unwrap();
    let (r, files) = eng()
        .analyze_paths(&[d.to_string_lossy().into()], &Progress::default())
        .unwrap();
    assert_eq!(files.len(), 1);
    assert!(!files[0].kind.is_text());
    assert!(
        r.findings.iter().all(|f| f.severity <= Severity::Info),
        "{:?}",
        r.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn invalid_utf8_and_utf16_are_decoded_safely() {
    let latin1 = SourceFile::from_bytes("a.txt", None, vec![b'c', b'a', b'f', 0xe9, b'\n'], None);
    assert!(latin1.text.contains("caf"));
    let mut u16 = vec![0xff, 0xfe];
    for c in "{\"a\": 1,}".encode_utf16() {
        u16.extend(c.to_le_bytes());
    }
    let f = SourceFile::from_bytes("b.json", None, u16, None);
    assert_eq!(f.kind, FileKind::Json);
    let found = eng().analyze_files(std::slice::from_ref(&f));
    assert!(
        found.iter().any(|x| x.rule_id == "json.trailing_comma"),
        "UTF-16 JSON must be parsed"
    );
}

#[test]
fn pathological_inputs_finish_quickly() {
    let deep = "[".repeat(100_000);
    let long_line = format!("x = '{}'\n", "a".repeat(2_000_000));
    let many_errors = "def (:\n".repeat(20_000);
    let t0 = std::time::Instant::now();
    for (name, text) in [
        ("deep.json", deep.as_str()),
        ("long.py", long_line.as_str()),
        ("errs.py", many_errors.as_str()),
        ("deep.xml", &"<a>".repeat(50_000)),
    ] {
        let (r, _) = eng()
            .analyze_text(name, text, None, &Progress::default())
            .unwrap();
        assert!(
            r.findings.len() <= 2_100,
            "{}: findings must be capped, got {}",
            name,
            r.findings.len()
        );
    }
    assert!(t0.elapsed().as_secs() < 30, "took {:?}", t0.elapsed());
}

#[test]
fn oversized_paste_is_rejected() {
    let big = "a".repeat(65 * 1024 * 1024);
    assert!(eng()
        .analyze_text("big.txt", &big, None, &Progress::default())
        .is_err());
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed_out_of_the_project() {
    let d = tmp("sym");
    let outside = tmp("sym-outside");
    std::fs::write(
        outside.join("secret.env"),
        "API_KEY=sk_live_abcdefghijklmnop1234\n",
    )
    .unwrap();
    std::fs::write(d.join("ok.py"), "x = 1\n").unwrap();
    std::os::unix::fs::symlink(&outside, d.join("link")).unwrap();
    let (_, files) = eng()
        .analyze_paths(&[d.to_string_lossy().into()], &Progress::default())
        .unwrap();
    assert!(
        files.iter().all(|f| !f.path.contains("secret.env")),
        "{:?}",
        files.iter().map(|f| &f.path).collect::<Vec<_>>()
    );
}

#[test]
fn ignored_directories_are_skipped() {
    let d = tmp("ign");
    std::fs::create_dir_all(d.join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(d.join(".git")).unwrap();
    std::fs::write(d.join("node_modules/pkg/index.js"), "function (\n").unwrap();
    std::fs::write(d.join(".git/config"), "[core\n").unwrap();
    std::fs::write(d.join("main.js"), "export const a = 1;\n").unwrap();
    let (_, files) = eng()
        .analyze_paths(&[d.to_string_lossy().into()], &Progress::default())
        .unwrap();
    assert_eq!(
        files.len(),
        1,
        "{:?}",
        files.iter().map(|f| &f.path).collect::<Vec<_>>()
    );
}

#[test]
fn secrets_never_appear_in_findings_or_reports() {
    // Fake key, assembled at runtime so repository secret scanners do not flag the test source.
    let key = format!(
        "{}_{}_{}",
        "sk", "live", "51HxQkLmNoPqRsTuVwXyZ0123456789abcd"
    );
    let text = format!("const stripe = \"{}\";\nexport default stripe;\n", key);
    let (r, _) = eng()
        .analyze_text("pay.js", &text, None, &Progress::default())
        .unwrap();
    assert!(r
        .findings
        .iter()
        .any(|f| f.category == logmind_core::model::Category::Secret));
    let all = serde_json::to_string(&r).unwrap();
    assert!(
        !all.contains(&key),
        "secret leaked into the analysis result"
    );
    for fmt in ["html", "json", "txt", "pdf"] {
        let b = logmind_core::report::render(&r, fmt, &Default::default()).unwrap();
        assert!(
            !String::from_utf8_lossy(&b).contains(&key),
            "secret leaked into {} report",
            fmt
        );
    }
}

#[test]
fn zip_bomb_docx_is_bounded() {
    use std::io::Write;
    let mut buf = std::io::Cursor::new(vec![]);
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        z.start_file::<_, ()>(
            "word/document.xml",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )
        .unwrap();
        let chunk = vec![b'a'; 1 << 20];
        for _ in 0..300 {
            z.write_all(&chunk).unwrap();
        }
        z.finish().unwrap();
    }
    let bytes = buf.into_inner();
    assert!(bytes.len() < 2 << 20, "compressed size {}", bytes.len());
    let t0 = std::time::Instant::now();
    let r = logmind_core::analyzers::document::extract_office_text(&bytes, FileKind::Docx);
    assert!(r.is_err() || r.unwrap().len() <= 64 << 20);
    assert!(t0.elapsed().as_secs() < 10);
}

#[test]
fn cancellation_stops_analysis() {
    let d = tmp("cancel");
    for i in 0..200 {
        std::fs::write(
            d.join(format!("f{}.py", i)),
            "def f():\n    return 1\n".repeat(200),
        )
        .unwrap();
    }
    let p = Progress::default();
    p.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    let r = eng().analyze_paths(&[d.to_string_lossy().into()], &p);
    assert!(r.is_err());
}

#[test]
fn xml_entities_are_reported_and_never_expanded() {
    let lol = "<?xml version=\"1.0\"?>\n<!DOCTYPE lolz [\n<!ENTITY lol \"lol\">\n<!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n<!ENTITY xxe SYSTEM \"file:///etc/passwd\">\n]>\n<lolz>&lol2;&xxe;</lolz>\n";
    let (r, _) = eng()
        .analyze_text("evil.xml", lol, None, &Progress::default())
        .unwrap();
    assert!(r
        .findings
        .iter()
        .any(|f| f.rule_id == "xml.entity_declaration"));
    let all = serde_json::to_string(&r).unwrap();
    assert!(
        !all.contains("root:x:0:0"),
        "external entity must never be resolved"
    );
}
