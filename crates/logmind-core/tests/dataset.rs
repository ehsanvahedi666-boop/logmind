//! Labelled dataset regression: measures true positives, false positives and false negatives
//! per file against tests/dataset/expect.json. Clean files must produce no findings above Info.
use logmind_core::engine::Engine;
use logmind_core::input::SourceFile;
use logmind_core::model::Severity;
use std::collections::BTreeSet;
use std::path::PathBuf;

#[test]
fn dataset_precision_recall() {
    measure("tests/dataset");
}

/// Windows and broken-file corpus (event logs, IIS, .reg/.bat, web.config, encodings, Trojan Source).
#[test]
fn corpus_precision_recall() {
    measure("tests/corpus");
}

fn measure(set: &str) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(set);
    let expect: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("expect.json")).unwrap()).unwrap();
    let engine = Engine::new(1);
    let (mut tp, mut fp, mut fn_) = (0usize, 0usize, 0usize);
    let mut report = vec![];
    for (name, rules) in &expect {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        let sf = SourceFile::from_bytes(name, None, bytes, None);
        let got: BTreeSet<String> = engine
            .analyze_files(std::slice::from_ref(&sf))
            .into_iter()
            .filter(|f| f.severity > Severity::Info)
            .map(|f| f.rule_id)
            .collect();
        let want: BTreeSet<String> = rules
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let t = got.intersection(&want).count();
        let p = got.difference(&want).cloned().collect::<Vec<_>>();
        let n = want.difference(&got).cloned().collect::<Vec<_>>();
        tp += t;
        fp += p.len();
        fn_ += n.len();
        report.push(format!(
            "{:<20} TP {:>2}  FP {:<40} FN {}",
            name,
            t,
            format!("{:?}", p),
            format!("{:?}", n)
        ));
    }
    let precision = tp as f64 / (tp + fp).max(1) as f64;
    let recall = tp as f64 / (tp + fn_).max(1) as f64;
    println!(
        "{}\n\n{}: files {}  TP {}  FP {}  FN {}  precision {:.3}  recall {:.3}",
        report.join("\n"),
        set,
        expect.len(),
        tp,
        fp,
        fn_,
        precision,
        recall
    );
    assert_eq!(fp, 0, "false positives present");
    assert_eq!(fn_, 0, "false negatives present");
}
