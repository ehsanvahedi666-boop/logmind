//! Orchestration: loads inputs, runs analyzers with bounded concurrency and fault isolation,
//! then cross-file correlation and root cause analysis.

use crate::analyzers::{self, Analyzer};
use crate::detect::FileKind;
use crate::input::{self, Limits, SourceFile};
use crate::model::*;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub struct Progress {
    pub total: AtomicUsize,
    pub done: AtomicUsize,
    pub cancel: AtomicBool,
    pub stage: Mutex<String>,
    pub current: Mutex<String>,
}

impl Progress {
    pub fn set_stage(&self, s: &str) {
        *self.stage.lock().unwrap() = s.to_string();
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

pub struct Engine {
    analyzers: Vec<Box<dyn Analyzer>>,
    pub limits: Limits,
    pool: rayon::ThreadPool,
}

pub fn default_threads() -> usize {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    cores.saturating_sub(1).clamp(1, 3)
}

impl Engine {
    pub fn new(threads: usize) -> Engine {
        Engine {
            analyzers: analyzers::registry(),
            limits: Limits::default(),
            pool: rayon::ThreadPoolBuilder::new()
                .num_threads(threads.max(1))
                .thread_name(|i| format!("lm-analyze-{}", i))
                // Parsers recurse on nested input; a large stack keeps hostile files from
                // crashing the process (depth limits in the analyzers are the first line).
                .stack_size(32 << 20)
                .build()
                .expect("thread pool"),
        }
    }

    pub fn analyze_paths(
        &self,
        paths: &[String],
        progress: &Progress,
    ) -> anyhow::Result<(AnalysisResult, Vec<SourceFile>)> {
        let start = std::time::Instant::now();
        progress.set_stage("collecting");
        let collected = input::collect(paths, &self.limits)?;
        if collected.files.is_empty() && collected.roots.is_empty() {
            anyhow::bail!(
                "{}",
                if collected.notices.is_empty() {
                    "no files to analyze".to_string()
                } else {
                    collected.notices.join("; ")
                }
            );
        }
        progress
            .total
            .store(collected.files.len(), Ordering::Relaxed);
        progress.set_stage("analyzing");
        let files: Vec<SourceFile> = collected
            .files
            .iter()
            .filter_map(|r| input::load(r).ok())
            .collect();
        let title = match (collected.roots.first(), files.len()) {
            (Some(r), _) => input::file_name(r),
            (None, 1) => files[0].path.clone(),
            (None, n) => format!("{} files", n),
        };
        let mut res = self.run(files.clone(), title, progress)?;
        res.roots = collected
            .roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        res.notices.extend(collected.notices);
        res.duration_ms = start.elapsed().as_millis() as u64;
        Ok((res, files))
    }

    pub fn analyze_text(
        &self,
        name: &str,
        text: &str,
        kind: Option<FileKind>,
        progress: &Progress,
    ) -> anyhow::Result<(AnalysisResult, Vec<SourceFile>)> {
        let start = std::time::Instant::now();
        if text.len() as u64 > self.limits.max_file_bytes {
            anyhow::bail!(
                "pasted text exceeds the {} MiB limit",
                self.limits.max_file_bytes / 1_048_576
            );
        }
        let name = sanitize_name(name);
        let f = SourceFile::from_text(&name, text, kind);
        progress.total.store(1, Ordering::Relaxed);
        let mut res = self.run(vec![f.clone()], name, progress)?;
        res.duration_ms = start.elapsed().as_millis() as u64;
        Ok((res, vec![f]))
    }

    /// Analyze already-loaded files (used by verification on patched content too).
    pub fn analyze_files(&self, files: &[SourceFile]) -> Vec<Finding> {
        let p = Progress::default();
        self.run(files.to_vec(), String::new(), &p)
            .map(|r| r.findings)
            .unwrap_or_default()
    }

    fn run(
        &self,
        files: Vec<SourceFile>,
        title: String,
        progress: &Progress,
    ) -> anyhow::Result<AnalysisResult> {
        let results: Arc<Mutex<Vec<(usize, Vec<Finding>, FileInfo)>>> =
            Arc::new(Mutex::new(vec![]));
        let max = self.limits.max_findings_per_file;
        self.pool.install(|| {
            use rayon::prelude::*;
            files.par_iter().enumerate().for_each(|(i, f)| {
                if progress.cancelled() {
                    return;
                }
                *progress.current.lock().unwrap() = f.path.clone();
                let (mut findings, mut notes) = (vec![], vec![]);
                for a in self.analyzers.iter().filter(|a| a.supports(f)) {
                    match catch_unwind(AssertUnwindSafe(|| a.analyze(f))) {
                        Ok(v) => findings.extend(v),
                        Err(_) => {
                            notes.push(format!("analyzer '{}' failed on this file", a.id()));
                            findings.push(Finding::new("engine.analyzer_failure", "engine", Category::Unsupported, Severity::Info, Confidence::Verified, format!("Analyzer '{}' failed on this file; its results are missing", a.id()), &f.path, 1, 1).explain("The analyzer hit an internal error and was isolated so the rest of the analysis could continue. Please report this file type/content."));
                        }
                    }
                }
                if findings.len() > max {
                    findings.sort_by_key(|x| std::cmp::Reverse(x.severity));
                    let dropped = findings.len() - max;
                    findings.truncate(max);
                    notes.push(format!("{} lower-severity findings were not listed (limit {} per file)", dropped, max));
                }
                let info = FileInfo {
                    path: f.path.clone(),
                    abs_path: f.abs_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    display_name: f.path.rsplit('/').next().unwrap_or(&f.path).to_string(),
                    kind: format!("{:?}", f.kind).to_lowercase(),
                    language: match f.kind { FileKind::Code(l) => Some(l.name().to_string()), _ => None },
                    size: f.bytes_len,
                    sha256: f.sha256.clone(),
                    lines: f.line_count(),
                    encoding: f.encoding.clone(),
                    analyzed: !matches!(f.kind, FileKind::Binary | FileKind::Pdf),
                    support_level: analyzers::support_level(f.kind).to_string(),
                    notes,
                };
                results.lock().unwrap().push((i, findings, info));
                progress.done.fetch_add(1, Ordering::Relaxed);
            });
        });
        if progress.cancelled() {
            anyhow::bail!("analysis cancelled");
        }
        let mut results = Arc::try_unwrap(results)
            .map_err(|_| anyhow::anyhow!("internal"))?
            .into_inner()
            .unwrap();
        results.sort_by_key(|r| r.0);
        let mut res = AnalysisResult {
            model_version: MODEL_VERSION,
            engine_version: crate::ENGINE_VERSION.into(),
            id: new_id(),
            title,
            created_at: now_unix(),
            duration_ms: 0,
            roots: vec![],
            files: vec![],
            findings: vec![],
            chains: vec![],
            summary: Summary::default(),
            notices: vec![],
        };
        for (_, f, info) in results {
            res.findings.extend(f);
            res.files.push(info);
        }
        progress.set_stage("correlating");
        crate::project::correlate(&mut res, &files);
        // Make IDs unique (same rule at same position from different passes).
        let mut seen = std::collections::HashSet::new();
        res.findings.retain(|f| seen.insert(f.id.clone()));
        progress.set_stage("root-cause");
        crate::rca::investigate(&mut res);
        res.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.file.cmp(&b.file))
                .then(a.line.cmp(&b.line))
        });
        res.recompute_summary();
        progress.set_stage("done");
        Ok(res)
    }
}

pub fn new_id() -> String {
    use rand::Rng;
    let n: u64 = rand::thread_rng().gen();
    format!("A{}-{:08x}", now_unix(), n as u32)
}

/// Pasted-text names are display-only; strip path separators and control characters.
pub fn sanitize_name(name: &str) -> String {
    let s: String = name
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != ':')
        .take(120)
        .collect();
    let s = s.trim().trim_start_matches('.').to_string();
    if s.is_empty() {
        "pasted.txt".into()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn analyze_text_end_to_end() {
        let e = Engine::new(2);
        let p = Progress::default();
        let (r, _) = e.analyze_text("x.json", "{\"a\": 1,}", None, &p).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.summary.fixable, 1);
        assert_eq!(sanitize_name("../../etc/passwd"), "etcpasswd");
        assert_eq!(sanitize_name(""), "pasted.txt");
    }
    #[test]
    fn cancellation() {
        let e = Engine::new(1);
        let p = Progress::default();
        p.cancel.store(true, Ordering::Relaxed);
        assert!(e.analyze_text("x.py", "x=1", None, &p).is_err());
    }
}
