//! Versioned JSON API (`v1.*`) shared by the Tauri shell and the development bridge.
//! Every method validates typed parameters; unknown methods and fields are rejected.

use crate::detect::FileKind;
use crate::engine::{Engine, Progress};
use crate::input::SourceFile;
use crate::model::*;
use crate::remediation::{self, FixPreview};
use crate::report::{self, ReportOptions};
use crate::storage::{FixRecord, Store};
use anyhow::{anyhow, bail, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

pub const API_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: String,
    pub language: String,
    pub store_code_context: bool,
    pub retention_days: i64,
    pub analysis_threads: usize,
    pub first_run_done: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        AppSettings {
            theme: "dark".into(),
            language: "en".into(),
            store_code_context: true,
            retention_days: 0,
            analysis_threads: crate::engine::default_threads(),
            first_run_done: false,
        }
    }
}

struct Job {
    progress: Arc<Progress>,
    outcome: Option<std::result::Result<String, String>>,
}

pub struct Service {
    engine: Arc<Engine>,
    store: Arc<Store>,
    jobs: Arc<Mutex<HashMap<String, Job>>>,
    cache: Arc<Mutex<VecDeque<(AnalysisResult, Vec<SourceFile>)>>>,
    previews: Mutex<HashMap<(String, String), FixPreview>>,
    settings: Mutex<AppSettings>,
}

fn p<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(if v.is_null() { json!({}) } else { v })
        .map_err(|e| anyhow!("invalid parameters: {}", e))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Paths {
    paths: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    name: String,
    text: String,
    #[serde(default)]
    kind: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobId {
    job_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceReq {
    analysis_id: String,
    file: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingReq {
    analysis_id: String,
    finding_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyReq {
    analysis_id: String,
    finding_id: String,
    expected_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixId {
    fix_id: String,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct HistoryReq {
    query: String,
    limit: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Purge {
    confirm: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportReq {
    id: String,
    format: String,
    #[serde(default)]
    options: Option<ReportOptions>,
    #[serde(default)]
    path: Option<String>,
}

impl Service {
    pub fn new(data_dir: &Path) -> Result<Service> {
        let store = Store::open(data_dir)?;
        Self::with_store(store)
    }
    pub fn with_store(store: Store) -> Result<Service> {
        let settings: AppSettings = store
            .setting("app")?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let _ = store.apply_retention(settings.retention_days);
        Ok(Service {
            engine: Arc::new(Engine::new(settings.analysis_threads)),
            store: Arc::new(store),
            jobs: Default::default(),
            cache: Default::default(),
            previews: Default::default(),
            settings: Mutex::new(settings),
        })
    }

    /// Single entry point. Returns `{ok:true,data}` or `{ok:false,error:{code,message}}`.
    pub fn call(&self, method: &str, params: Value) -> Value {
        match self.dispatch(method, params) {
            Ok(data) => json!({"ok": true, "data": data}),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.starts_with("invalid parameters") {
                    "invalid_params"
                } else if msg.starts_with("unknown method") {
                    "unknown_method"
                } else {
                    "error"
                };
                json!({"ok": false, "error": {"code": code, "message": msg}})
            }
        }
    }

    fn dispatch(&self, method: &str, params: Value) -> Result<Value> {
        Ok(match method {
            "v1.ping" => json!({"api": API_VERSION, "engine": crate::ENGINE_VERSION}),
            "v1.analyze_paths" => {
                let a: Paths = p(params)?;
                if a.paths.is_empty() || a.paths.len() > 1000 {
                    bail!("provide between 1 and 1000 paths");
                }
                self.start_job(move |e, pr| {
                    e.analyze_paths(&a.paths, pr).map(|(r, f)| (r, f, vec![]))
                })
            }
            "v1.analyze_text" => {
                let a: Text = p(params)?;
                let kind = match a.kind.as_deref() {
                    None | Some("") | Some("auto") => None,
                    Some(k) => Some(
                        FileKind::from_hint(k)
                            .ok_or_else(|| anyhow!("unknown input type '{}'", k))?,
                    ),
                };
                self.start_job(move |e, pr| {
                    e.analyze_text(&a.name, &a.text, kind, pr).map(|(r, f)| {
                        let pasted = f.iter().map(|s| (s.path.clone(), s.text.clone())).collect();
                        (r, f, pasted)
                    })
                })
            }
            "v1.job_status" => {
                let a: JobId = p(params)?;
                let jobs = self.jobs.lock().unwrap();
                let j = jobs.get(&a.job_id).ok_or_else(|| anyhow!("unknown job"))?;
                let pr = &j.progress;
                json!({"stage": *pr.stage.lock().unwrap(), "done": pr.done.load(Ordering::Relaxed), "total": pr.total.load(Ordering::Relaxed), "current": *pr.current.lock().unwrap(), "finished": j.outcome.is_some(), "analysis_id": j.outcome.as_ref().and_then(|o| o.as_ref().ok()), "error": j.outcome.as_ref().and_then(|o| o.as_ref().err())})
            }
            "v1.job_cancel" => {
                let a: JobId = p(params)?;
                if let Some(j) = self.jobs.lock().unwrap().get(&a.job_id) {
                    j.progress.cancel.store(true, Ordering::Relaxed);
                }
                json!(true)
            }
            "v1.get_analysis" => {
                let a: Id = p(params)?;
                let mut r = self.analysis(&a.id)?;
                for f in r.files.iter_mut() {
                    f.abs_path = None;
                }
                serde_json::to_value(r)?
            }
            "v1.read_source" => {
                let a: SourceReq = p(params)?;
                let (r, f) = self.source(&a.analysis_id, &a.file)?;
                let info = r.files.iter().find(|x| x.path == a.file).cloned();
                const MAX: usize = 16 * 1024 * 1024;
                let truncated = f.text.len() > MAX;
                let mut end = f.text.len().min(MAX);
                while !f.text.is_char_boundary(end) {
                    end -= 1;
                }
                let changed = info.as_ref().map(|i| i.sha256 != f.sha256).unwrap_or(false);
                json!({"path": f.path, "text": crate::redact::redact(&f.text[..end]), "truncated": truncated, "kind": format!("{:?}", f.kind).to_lowercase(), "language": match f.kind { FileKind::Code(l) => Some(l.name()), _ => None }, "is_text": f.kind.is_text(), "lines": f.line_count(), "changed_since_analysis": changed, "on_disk": f.abs_path.is_some()})
            }
            "v1.fix_preview" => {
                let a: FindingReq = p(params)?;
                let (r, finding) = self.finding(&a.analysis_id, &a.finding_id)?;
                let (_, file) = self.source(&r.id, &finding.file)?;
                let pv = remediation::preview(&self.engine, &file, &finding)?;
                let out = serde_json::to_value(&pv)?;
                self.previews
                    .lock()
                    .unwrap()
                    .insert((a.analysis_id, a.finding_id), pv);
                out
            }
            "v1.fix_patched_text" => {
                let a: FindingReq = p(params)?;
                let pv = self
                    .previews
                    .lock()
                    .unwrap()
                    .get(&(a.analysis_id, a.finding_id))
                    .cloned()
                    .ok_or_else(|| anyhow!("generate a preview first"))?;
                json!({"file": pv.file, "text": pv.patched_text})
            }
            "v1.fix_reject" => {
                let a: FindingReq = p(params)?;
                self.previews
                    .lock()
                    .unwrap()
                    .remove(&(a.analysis_id, a.finding_id));
                json!(true)
            }
            "v1.fix_apply" => self.fix_apply(p(params)?)?,
            "v1.fix_undo" => {
                let a: FixId = p(params)?;
                let rec = self
                    .store
                    .fix(&a.fix_id)?
                    .ok_or_else(|| anyhow!("fix not found"))?;
                if rec.status != "applied" {
                    bail!("this fix is not currently applied");
                }
                let (Some(abs), Some(bak)) = (&rec.abs_path, &rec.backup_path) else {
                    bail!("no backup recorded for this fix")
                };
                remediation::undo(
                    Path::new(abs),
                    Path::new(bak),
                    &rec.new_sha256,
                    &rec.original_sha256,
                )?;
                self.store.set_fix_status(&rec.id, "undone")?;
                let _ = std::fs::remove_file(bak);
                self.reload_file(&rec.analysis_id, &rec.file);
                self.mark(
                    &rec.analysis_id,
                    &rec.finding_id,
                    VerificationStatus::NotVerified,
                )?;
                json!({"undone": true, "file": rec.file})
            }
            "v1.fixes_list" => {
                let a: Id = p(params)?;
                serde_json::to_value(
                    self.store
                        .fixes_for(&a.id)?
                        .into_iter()
                        .map(|mut f| {
                            f.abs_path = None;
                            f.backup_path = f
                                .backup_path
                                .map(|b| crate::input::file_name(Path::new(&b)));
                            f
                        })
                        .collect::<Vec<_>>(),
                )?
            }
            "v1.verify" => {
                let a: FindingReq = p(params)?;
                let (r, finding) = self.finding(&a.analysis_id, &a.finding_id)?;
                self.reload_file(&r.id, &finding.file);
                let (_, file) = self.source(&r.id, &finding.file)?;
                let now = self.engine.analyze_files(std::slice::from_ref(&file));
                let still = now.iter().any(|f| {
                    f.rule_id == finding.rule_id && (f.id == finding.id || f.title == finding.title)
                });
                json!({"still_present": still, "status": if still { "FAIL" } else { "PASS" }, "method": "Re-analyzed the current file content; the finding must no longer be reported.", "findings_now": now.iter().filter(|f| f.severity > Severity::Info).count()})
            }
            "v1.history_list" => {
                let a: HistoryReq = p(params)?;
                serde_json::to_value(self.store.list(&a.query, a.limit.unwrap_or(200))?)?
            }
            "v1.history_delete" => {
                let a: Id = p(params)?;
                self.cache.lock().unwrap().retain(|(r, _)| r.id != a.id);
                json!(self.store.delete(&a.id)?)
            }
            "v1.history_purge" => {
                let a: Purge = p(params)?;
                if a.confirm != "PURGE" {
                    bail!("confirmation text mismatch");
                }
                self.cache.lock().unwrap().clear();
                json!({"deleted": self.store.purge_all()?})
            }
            "v1.report_render" => {
                let a: ReportReq = p(params)?;
                let r = self.analysis(&a.id)?;
                let bytes = report::render(&r, &a.format, &a.options.unwrap_or_default())?;
                if a.format == "pdf" {
                    json!({"base64": base64(&bytes), "mime": "application/pdf"})
                } else {
                    json!({"content": String::from_utf8_lossy(&bytes), "mime": match a.format.as_str() { "html" => "text/html", "json" => "application/json", _ => "text/plain" }})
                }
            }
            "v1.report_save" => {
                let a: ReportReq = p(params)?;
                let path =
                    PathBuf::from(a.path.as_deref().ok_or_else(|| anyhow!("path required"))?);
                let r = self.analysis(&a.id)?;
                let ext = path
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if ext != a.format {
                    bail!("file extension must be .{}", a.format);
                }
                let parent = path
                    .parent()
                    .filter(|p| p.is_dir())
                    .ok_or_else(|| anyhow!("destination folder does not exist"))?;
                let canon = parent.canonicalize()?.join(path.file_name().unwrap());
                if r.files
                    .iter()
                    .any(|f| f.abs_path.as_deref().map(Path::new) == Some(canon.as_path()))
                {
                    bail!("refusing to overwrite an analyzed input file");
                }
                let bytes = report::render(&r, &a.format, &a.options.unwrap_or_default())?;
                remediation::atomic_write(&canon, &bytes)?;
                json!({"saved": canon.to_string_lossy(), "bytes": bytes.len()})
            }
            "v1.settings_get" => serde_json::to_value(&*self.settings.lock().unwrap())?,
            "v1.settings_set" => {
                let s: AppSettings = p(params)?;
                if !(0..=3650).contains(&s.retention_days)
                    || !(1..=16).contains(&s.analysis_threads)
                {
                    bail!("settings out of range");
                }
                if !["dark", "light", "system"].contains(&s.theme.as_str())
                    || !["en", "fa"].contains(&s.language.as_str())
                {
                    bail!("invalid theme or language");
                }
                self.store.set_setting("app", &serde_json::to_value(&s)?)?;
                let removed = self.store.apply_retention(s.retention_days)?;
                *self.settings.lock().unwrap() = s;
                json!({"saved": true, "retention_removed": removed})
            }
            "v1.system_info" => self.system_info(),
            "v1.support_matrix" => support_matrix(),
            other => bail!(
                "unknown method '{}'",
                other.chars().take(64).collect::<String>()
            ),
        })
    }

    /// Cancel all running analyses (called on application exit).
    pub fn shutdown(&self) {
        for j in self.jobs.lock().unwrap().values() {
            j.progress.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn start_job<F>(&self, f: F) -> Value
    where
        F: FnOnce(
                &Engine,
                &Progress,
            ) -> Result<(AnalysisResult, Vec<SourceFile>, Vec<(String, String)>)>
            + Send
            + 'static,
    {
        let job_id = crate::engine::new_id().replace('A', "J");
        let progress = Arc::new(Progress::default());
        self.jobs.lock().unwrap().insert(
            job_id.clone(),
            Job {
                progress: progress.clone(),
                outcome: None,
            },
        );
        let (engine, store, jobs, cache) = (
            self.engine.clone(),
            self.store.clone(),
            self.jobs.clone(),
            self.cache.clone(),
        );
        let store_ctx = self.settings.lock().unwrap().store_code_context;
        let jid = job_id.clone();
        std::thread::Builder::new()
            .name("lm-job".into())
            .spawn(move || {
                let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    f(&engine, &progress)
                })) {
                    Ok(Ok((r, files, pasted))) => {
                        let id = r.id.clone();
                        match store.save(&r, &pasted, store_ctx) {
                            Ok(()) => {
                                let mut c = cache.lock().unwrap();
                                c.push_front((r, files));
                                c.truncate(3);
                                Ok(id)
                            }
                            Err(e) => Err(format!("could not save analysis: {}", e)),
                        }
                    }
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err("internal error during analysis".into()),
                };
                if let Some(j) = jobs.lock().unwrap().get_mut(&jid) {
                    j.outcome = Some(outcome);
                }
            })
            .expect("spawn job thread");
        json!({"job_id": job_id})
    }

    fn analysis(&self, id: &str) -> Result<AnalysisResult> {
        if let Some((r, _)) = self.cache.lock().unwrap().iter().find(|(r, _)| r.id == id) {
            return Ok(r.clone());
        }
        self.store
            .get(id)?
            .ok_or_else(|| anyhow!("analysis not found"))
    }

    fn finding(&self, analysis_id: &str, finding_id: &str) -> Result<(AnalysisResult, Finding)> {
        let r = self.analysis(analysis_id)?;
        let f = r
            .finding(finding_id)
            .cloned()
            .ok_or_else(|| anyhow!("finding not found"))?;
        Ok((r, f))
    }

    /// Source of a file that belongs to the analysis — the only files the UI may read.
    fn source(&self, analysis_id: &str, file: &str) -> Result<(AnalysisResult, SourceFile)> {
        if let Some((r, files)) = self
            .cache
            .lock()
            .unwrap()
            .iter()
            .find(|(r, _)| r.id == analysis_id)
        {
            if let Some(f) = files.iter().find(|f| f.path == file) {
                return Ok((r.clone(), f.clone()));
            }
        }
        let r = self.analysis(analysis_id)?;
        let info = r
            .files
            .iter()
            .find(|f| f.path == file)
            .ok_or_else(|| anyhow!("file is not part of this analysis"))?;
        let sf = match &info.abs_path {
            Some(abs) => {
                let pb = PathBuf::from(abs);
                let bytes = std::fs::read(&pb)
                    .map_err(|_| anyhow!("the file is no longer available on disk"))?;
                SourceFile::from_bytes(&info.path, Some(pb), bytes, None)
            }
            None => {
                let t = self
                    .store
                    .pasted_source(analysis_id, file)?
                    .ok_or_else(|| {
                        anyhow!("pasted content was not stored (code context storage is disabled)")
                    })?;
                SourceFile::from_text(&info.path, &t, FileKind::from_hint(&info.kind).or(None))
            }
        };
        Ok((r, sf))
    }

    fn reload_file(&self, analysis_id: &str, file: &str) {
        let mut c = self.cache.lock().unwrap();
        if let Some((_, files)) = c.iter_mut().find(|(r, _)| r.id == analysis_id) {
            if let Some(f) = files.iter_mut().find(|f| f.path == file) {
                if let Some(abs) = f.abs_path.clone() {
                    if let Ok(b) = std::fs::read(&abs) {
                        *f = SourceFile::from_bytes(&f.path, Some(abs), b, Some(f.kind));
                    }
                }
            }
        }
    }

    fn mark(&self, analysis_id: &str, finding_id: &str, st: VerificationStatus) -> Result<()> {
        let mut r = self.analysis(analysis_id)?;
        if let Some(f) = r.findings.iter_mut().find(|f| f.id == finding_id) {
            f.verification_status = st;
        }
        self.store.update(&r)?;
        let mut c = self.cache.lock().unwrap();
        if let Some((cr, _)) = c.iter_mut().find(|(cr, _)| cr.id == analysis_id) {
            *cr = r;
        }
        Ok(())
    }

    fn fix_apply(&self, a: ApplyReq) -> Result<Value> {
        let pv = self
            .previews
            .lock()
            .unwrap()
            .get(&(a.analysis_id.clone(), a.finding_id.clone()))
            .cloned()
            .ok_or_else(|| anyhow!("review the fix preview before applying it"))?;
        if pv.original_sha256 != a.expected_sha256 {
            bail!("the approved preview does not match the current preview; review it again");
        }
        let (_, file) = self.source(&a.analysis_id, &pv.file)?;
        let abs = file.abs_path.clone().ok_or_else(|| {
            anyhow!("pasted input has no file on disk — copy or save the patched text instead")
        })?;
        let applied = remediation::apply_to_disk(
            &abs,
            &a.expected_sha256,
            &pv.patched_bytes,
            &self.store.backups_dir(),
            &pv.file,
        )?;
        self.store.add_fix(&FixRecord {
            id: applied.fix_id.clone(),
            analysis_id: a.analysis_id.clone(),
            finding_id: a.finding_id.clone(),
            file: pv.file.clone(),
            abs_path: Some(abs.to_string_lossy().into_owned()),
            backup_path: Some(applied.backup_path.clone()),
            original_sha256: applied.original_sha256.clone(),
            new_sha256: applied.new_sha256.clone(),
            status: "applied".into(),
            created_at: now_unix(),
        })?;
        self.reload_file(&a.analysis_id, &pv.file);
        // Post-apply verification on the content actually written to disk.
        let (_, now) = self.source(&a.analysis_id, &pv.file)?;
        let still = self
            .engine
            .analyze_files(std::slice::from_ref(&now))
            .iter()
            .any(|f| f.id == a.finding_id);
        let status = if still || pv.verification.status != "PASS" {
            VerificationStatus::FixFailed
        } else {
            VerificationStatus::FixVerified
        };
        self.mark(&a.analysis_id, &a.finding_id, status)?;
        self.previews
            .lock()
            .unwrap()
            .remove(&(a.analysis_id, a.finding_id));
        Ok(
            json!({"fix_id": applied.fix_id, "file": applied.file, "verification": pv.verification, "post_apply_still_present": still, "status": format!("{:?}", status)}),
        )
    }

    fn system_info(&self) -> Value {
        let rss = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find(|l| l.starts_with("VmRSS:")).map(|l| {
                    l.split_whitespace()
                        .nth(1)
                        .unwrap_or("0")
                        .parse::<u64>()
                        .unwrap_or(0)
                        * 1024
                })
            });
        json!({
            "app_version": crate::ENGINE_VERSION, "api_version": API_VERSION,
            "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "cpu_threads": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
            "analysis_threads": self.settings.lock().unwrap().analysis_threads,
            "data_dir": self.store.dir.to_string_lossy(), "db_bytes": self.store.db_size(),
            "process_rss_bytes": rss,
            "network": "None. LogMind contains no network client: analysis, reports and history never leave this computer.",
            "telemetry": "none",
            "languages": crate::detect::Lang::all().iter().map(|l| l.name()).collect::<Vec<_>>(),
            "analyzers": crate::analyzers::registry().iter().map(|a| a.id()).collect::<Vec<_>>(),
            "signatures": crate::knowledge::SIGNATURES.len(),
        })
    }
}

pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

pub fn support_matrix() -> Value {
    let rows = [
        ("Python", ".py .pyi", "tree-sitter parser: all syntax errors with positions; semantic: undefined names (+typo fix), unused imports, bare except, mutable defaults, == None, assert-tuple; security rules; relative import resolution", "No type checking; flow-insensitive name analysis (dynamic code disables it)"),
        ("JavaScript / TypeScript / TSX", ".js .mjs .cjs .jsx .ts .tsx", "tree-sitter parser; semantic: loose equality, debugger, duplicate keys, assignment in condition, await in loop, unused imports, @ts-ignore, any; security rules; relative import resolution", "No TypeScript type checking (tsc not bundled)"),
        ("HTML / CSS", ".html .htm .css", "tree-sitter parser; HTML security rules (mixed content, target=_blank)", "HTML grammar is lenient: few syntax errors are reportable"),
        ("PHP, Java, C, C++, C#, Rust, Go, Bash, SQL, PowerShell", "various", "tree-sitter syntax errors with positions; language-specific security rules", "No semantic/type analysis. C/C++ macros, SQL dialects, PHP and PowerShell lower confidence to medium"),
        ("JSON", ".json .jsonc", "strict serde_json parse plus an error-tolerant scanner that reports every problem in one pass with exact fixes: trailing/missing commas, comments, single/smart quotes, unquoted keys, Windows paths with single backslashes (and valid-but-wrong escapes such as C:\\new), True/None/NaN, leading zeros, unclosed brackets, invisible characters; dialects (strict, JSONC for tsconfig/.vscode, appsettings.json); duplicate keys; depth limit", "No JSON Schema validation"),
        ("YAML", ".yaml .yml", "yaml-rust2 parser with plain-language hints for common errors, tab-indent fix, duplicate keys, versions read as floats (3.10 → 3.1), base-60 port mappings", "No schema validation (e.g. Kubernetes)"),
        ("TOML", ".toml", "toml parser with spans, duplicate keys/tables", "Stops at the first error"),
        ("XML / web.config", ".xml .csproj .config .svg", "quick-xml well-formedness, unclosed/mismatched tags, unescaped & fix, entity (XXE) warning, depth limit; web.config: debug=true, customErrors Off, detailed IIS errors, duplicate appSettings, ANCM stdout logging", "No DTD/XSD validation"),
        ("INI / properties", ".ini .cfg .conf .properties", "built-in parser: malformed sections, missing separator, duplicate keys/sections", "Dialect differences between readers"),
        ("CSV / TSV", ".csv .tsv", "csv parser: field-count consistency, duplicate headers, delimiter sniffing", "No type inference per column"),
        (".env", ".env .env.*", "built-in: invalid names, duplicates, whitespace/quoting problems, secret scan", ""),
        ("Manifests", "package.json requirements*.txt Cargo.toml composer.json go.mod", "unpinned/wildcard versions, conflicts, duplicates, insecure index, install-script downloads", "No vulnerability database lookups (offline)"),
        ("Logs / stack traces", ".log .out .err .trace, sniffed text", "level and timestamp parsing (ISO 8601 with offsets, syslog, Apache, Windows, epoch JSON) to a common clock; stack traces for Python, JVM (Caused by), .NET (inner), Node, Rust, Go; Drain template mining with the varying values kept; failure signatures plus a Windows code knowledge base (exception codes, HRESULT, stop codes, MSI, IIS, SQL Server); latency percentiles per operation; error bursts by modified z-score with the triggering event; time-weighted root-cause scoring across files", "Whole file loaded (64 MiB cap); signatures are heuristic (high/medium confidence)"),
        ("Windows Event Log exports", "Event Viewer CSV / tab-separated text, wevtutil text, Get-WinEvent | Format-List, event XML", "parsed per event (time, level, source, ID, description); grouped; documented events, NTSTATUS/HRESULT, stop codes, MSI, Windows Update, SQL Server codes explained with steps", "Binary .evtx/.dmp are identified with export instructions, not decoded"),
        ("IIS access logs", "W3C u_ex*.log", "status.substatus + win32 status grouping (500.19/500.30/502.5/503…), top URLs, slow requests", ""),
        ("Windows scripts", ".reg .bat .cmd", ".reg: header, full root names, unescaped backslashes, dword/hex format; batch: missing labels, unbalanced parentheses, delayed-expansion bug, LF line endings", ""),
        ("Text hygiene (all text files)", "*", "UTF-16 / BOM / legacy code page problems with encoding-only fixes, CRLF in shell scripts, mixed line endings, Trojan Source bidi characters, zero-width characters, non-breaking spaces, Windows-invalid file names and case collisions", "Persian/Arabic ZWNJ and ZWJ are never reported"),
        ("Markdown", ".md", "unclosed code fences, empty links, heading skips", ""),
        ("DOCX / XLSX", ".docx .xlsx", "text extraction (zip-bomb limits) and secret scan only", "No layout/positions; paragraph numbers only"),
        ("PDF", ".pdf", "identified by signature", "Content NOT analyzed"),
        ("Binary / unknown", "*", "identified; never decoded as text; never executed", "Not analyzed"),
    ];
    json!(rows.iter().map(|(f, e, c, l)| json!({"format": f, "extensions": e, "capabilities": c, "limitations": l})).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wait(s: &Service, job: &Value) -> String {
        let id = job["data"]["job_id"].as_str().unwrap().to_string();
        for _ in 0..500 {
            let st = s.call("v1.job_status", json!({"job_id": id}));
            if st["data"]["finished"] == true {
                return st["data"]["analysis_id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{}", st))
                    .to_string();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("timeout")
    }
    #[test]
    fn api_validation_and_flow() {
        let d = tempfile::tempdir().unwrap();
        let s = Service::new(d.path()).unwrap();
        assert_eq!(
            s.call("v1.nope", json!({}))["error"]["code"],
            "unknown_method"
        );
        assert_eq!(
            s.call(
                "v1.analyze_text",
                json!({"name": "x", "text": "y", "evil": 1})
            )["error"]["code"],
            "invalid_params"
        );
        let proj = d.path().join("proj");
        std::fs::create_dir(&proj).unwrap();
        std::fs::write(proj.join("c.json"), "{\"a\": 1,}\n").unwrap();
        let aid = wait(
            &s,
            &s.call(
                "v1.analyze_paths",
                json!({"paths": [proj.to_string_lossy()]}),
            ),
        );
        let r = s.call("v1.get_analysis", json!({"id": aid}));
        let f = &r["data"]["findings"][0];
        assert_eq!(f["rule_id"], "json.trailing_comma");
        assert!(
            r["data"]["files"][0].get("abs_path").is_none(),
            "abs paths not exposed to UI"
        );
        // Path allow-list: only analysis files are readable.
        assert_eq!(
            s.call(
                "v1.read_source",
                json!({"analysis_id": aid, "file": "../../etc/passwd"})
            )["ok"],
            false
        );
        assert_eq!(
            s.call(
                "v1.read_source",
                json!({"analysis_id": aid, "file": "proj/c.json"})
            )["ok"],
            true
        );
        // Apply requires a preview.
        let fid = f["id"].as_str().unwrap();
        assert_eq!(
            s.call(
                "v1.fix_apply",
                json!({"analysis_id": aid, "finding_id": fid, "expected_sha256": "x"})
            )["ok"],
            false
        );
        let pv = s.call(
            "v1.fix_preview",
            json!({"analysis_id": aid, "finding_id": fid}),
        );
        assert_eq!(pv["data"]["verification"]["status"], "PASS");
        let ap = s.call("v1.fix_apply", json!({"analysis_id": aid, "finding_id": fid, "expected_sha256": pv["data"]["original_sha256"]}));
        assert_eq!(ap["ok"], true, "{}", ap);
        assert_eq!(
            std::fs::read_to_string(proj.join("c.json")).unwrap(),
            "{\"a\": 1}\n"
        );
        let v = s.call("v1.verify", json!({"analysis_id": aid, "finding_id": fid}));
        assert_eq!(v["data"]["status"], "PASS");
        let un = s.call("v1.fix_undo", json!({"fix_id": ap["data"]["fix_id"]}));
        assert_eq!(un["ok"], true, "{}", un);
        assert_eq!(
            std::fs::read_to_string(proj.join("c.json")).unwrap(),
            "{\"a\": 1,}\n"
        );
        // Reports
        for fmt in ["html", "json", "txt", "pdf"] {
            assert_eq!(
                s.call("v1.report_render", json!({"id": aid, "format": fmt}))["ok"],
                true
            );
        }
        assert_eq!(
            s.call(
                "v1.report_save",
                json!({"id": aid, "format": "html", "path": proj.join("c.json").to_string_lossy()})
            )["ok"],
            false
        );
        // History
        assert_eq!(
            s.call("v1.history_list", json!({}))["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            s.call("v1.history_purge", json!({"confirm": "no"}))["ok"],
            false
        );
        assert_eq!(
            s.call("v1.history_purge", json!({"confirm": "PURGE"}))["data"]["deleted"],
            1
        );
    }
    #[test]
    fn pasted_text_cannot_be_written_to_disk() {
        let d = tempfile::tempdir().unwrap();
        let s = Service::new(d.path()).unwrap();
        let aid = wait(
            &s,
            &s.call(
                "v1.analyze_text",
                json!({"name": "x.py", "text": "x = 1\nif x == None:\n    pass\n"}),
            ),
        );
        let r = s.call("v1.get_analysis", json!({"id": aid}));
        let fid = r["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule_id"] == "py.none_equality")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let pv = s.call(
            "v1.fix_preview",
            json!({"analysis_id": aid, "finding_id": fid}),
        );
        assert_eq!(pv["data"]["can_apply_to_disk"], false);
        let ap = s.call("v1.fix_apply", json!({"analysis_id": aid, "finding_id": fid, "expected_sha256": pv["data"]["original_sha256"]}));
        assert_eq!(ap["ok"], false);
        assert!(s.call(
            "v1.fix_patched_text",
            json!({"analysis_id": aid, "finding_id": fid})
        )["data"]["text"]
            .as_str()
            .unwrap()
            .contains("is None"));
        assert_eq!(base64(b"hello"), "aGVsbG8=");
    }
}
