//! End-to-end diagnostic scenarios on the fixtures in testdata/ (acceptance criteria AC-3, AC-4).
use logmind_core::engine::{Engine, Progress};
use logmind_core::model::Role;
use std::path::PathBuf;

fn testdata(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(p)
        .to_string_lossy()
        .into_owned()
}

#[test]
fn db_outage_log_heads_the_chain_and_http_errors_are_symptoms() {
    let (r, _) = Engine::new(2)
        .analyze_paths(&[testdata("logs/db-outage.log")], &Progress::default())
        .unwrap();
    let db = r
        .findings
        .iter()
        .find(|f| f.title.contains("could not connect"))
        .expect("db finding");
    // The DB outage is the first observed failure; the reason the DB is down is not in the evidence,
    // so it is reported as PRIMARY (probable cause), not as a verified root cause.
    assert_eq!(db.role, Role::Primary);
    let http: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.title.contains("500 Internal Server Error"))
        .collect();
    // Template mining groups "GET /orders" and "GET /orders/17"; POST /checkout stays separate.
    assert_eq!(
        http.len(),
        2,
        "{:?}",
        http.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(http.iter().any(|f| f.title.ends_with("(×3)")));
    assert!(http
        .iter()
        .all(|f| f.role == Role::Symptom && f.chain_id == db.chain_id));
    assert_eq!(r.chains.len(), 1);
    assert_eq!(r.chains[0].root_finding, db.id);
}

#[test]
fn demo_project_links_runtime_error_to_config_and_frames_to_code() {
    let (r, _) = Engine::new(2)
        .analyze_paths(&[testdata("demo-project")], &Progress::default())
        .unwrap();
    let env = r
        .findings
        .iter()
        .find(|f| f.rule_id == "project.env_missing_key")
        .expect("env finding");
    assert_eq!(env.role, Role::RootCause);
    let refused = r
        .findings
        .iter()
        .find(|f| f.title.starts_with("ConnectionRefusedError"))
        .expect("traceback event");
    assert!(refused.evidence.iter().any(|e| e.kind == "source_link"
        && e.file.as_deref() == Some("demo-project/app/main.py")
        && e.line == Some(14)));
    assert!(r
        .findings
        .iter()
        .any(|f| f.rule_id == "py.undefined_name" && f.line == 21));
    assert!(r
        .findings
        .iter()
        .any(|f| f.rule_id == "sec.py.sql_format" && f.line == 18));
    assert!(r
        .findings
        .iter()
        .any(|f| f.rule_id == "json.trailing_comma" && f.fix.is_some()));
}
