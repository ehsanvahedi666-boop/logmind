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

/// Two services, two clocks: the database logs local time (+02:00), the application logs UTC.
/// The disk-full panic in postgres.log must be found as the root cause of the application's
/// connection errors 400 ms later, the error burst must be found against the quiet half hour
/// before it, and the varying user name must not name the login-failure group.
#[test]
fn cross_file_incident_on_two_clocks() {
    let (r, _) = Engine::new(2)
        .analyze_paths(&[testdata("incident")], &Progress::default())
        .unwrap();
    let find = |rule: &str| {
        r.findings
            .iter()
            .find(|f| f.rule_id == rule)
            .unwrap_or_else(|| panic!("{} missing", rule))
    };
    let disk = find("log.disk.full");
    assert!(disk.file.ends_with("postgres.log"));
    assert_eq!(disk.role, Role::RootCause);
    assert!(!disk.title.starts_with("+0200"), "{}", disk.title);
    let db = find("log.db.connection_refused");
    assert!(db.file.ends_with("app.log"));
    assert_ne!(db.role, Role::Independent);
    let chain = r
        .chains
        .iter()
        .find(|c| c.reasoning.iter().any(|x| x.contains("postgres.log")))
        .expect("cross-file chain");
    assert!(chain.reasoning[0].starts_with("Incident timeline: 2024-05-01 10:00:00"));
    assert!(chain
        .reasoning
        .iter()
        .any(|x| x.contains("started 400 ms after")));
    let burst = find("log.error_burst");
    assert!(
        burst.title.contains("60 errors") && burst.title.contains("10:00:00"),
        "{}",
        burst.title
    );
    assert_eq!(
        find("log.win.sql.18456").title,
        "Login failed for user <*> (×8)"
    );
    assert!(find("log.perf.slow_operations")
        .title
        .contains("max 12400 ms"));
}
