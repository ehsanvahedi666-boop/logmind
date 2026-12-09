//! CLI behaviour: exit codes, formats, refusal to overwrite inputs.
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_logmind"))
}
fn demo() -> String {
    format!("{}/../../testdata/demo-project", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn version_and_matrix() {
    let o = bin().arg("--version").output().unwrap();
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains(env!("CARGO_PKG_VERSION")));
    let m = bin().arg("matrix").output().unwrap();
    assert!(m.status.success());
    assert!(String::from_utf8_lossy(&m.stdout).contains("Python"));
}

#[test]
fn analyze_json_report_is_valid_and_has_no_absolute_paths() {
    let o = bin()
        .args(["analyze", &demo(), "--format", "json"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v.is_object());
    let abs = std::fs::canonicalize(demo()).unwrap();
    assert!(!out.contains(abs.to_str().unwrap()));
}

#[test]
fn fail_on_threshold_sets_exit_code() {
    let ok = bin()
        .args([
            "analyze",
            &demo(),
            "--format",
            "txt",
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    let bad = bin()
        .args(["analyze", &demo(), "--format", "txt", "--fail-on", "high"])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    assert_ne!(bad.status.code(), Some(0));
}

#[test]
fn unknown_command_and_missing_path_fail() {
    assert!(!bin().arg("frobnicate").status().unwrap().success());
    assert!(!bin()
        .args(["analyze", "/definitely/not/here"])
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn out_file_is_written_and_pdf_is_valid() {
    let dir = std::env::temp_dir().join(format!("lm-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("r.pdf");
    let o = bin()
        .args([
            "analyze",
            &demo(),
            "--format",
            "pdf",
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let b = std::fs::read(&out).unwrap();
    assert!(
        b.starts_with(b"%PDF-") && b.ends_with(b"%%EOF\n") || b.windows(5).any(|w| w == b"%%EOF")
    );
}
