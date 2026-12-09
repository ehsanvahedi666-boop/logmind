//! Local persistence (SQLite): analysis history, pasted sources, applied fixes, settings.

use crate::model::*;
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MIGRATIONS: &[&str] = &[
    "CREATE TABLE analyses(id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, title TEXT NOT NULL, input_summary TEXT NOT NULL, file_count INTEGER NOT NULL, finding_count INTEGER NOT NULL, max_severity TEXT, duration_ms INTEGER NOT NULL, result_json TEXT NOT NULL);
     CREATE INDEX analyses_created ON analyses(created_at DESC);
     CREATE TABLE sources(analysis_id TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE, path TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY(analysis_id, path));
     CREATE TABLE fixes(id TEXT PRIMARY KEY, analysis_id TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE, finding_id TEXT NOT NULL, file TEXT NOT NULL, abs_path TEXT, backup_path TEXT, original_sha256 TEXT NOT NULL, new_sha256 TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL);
     CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
];

#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub id: String,
    pub created_at: i64,
    pub title: String,
    pub input_summary: String,
    pub file_count: i64,
    pub finding_count: i64,
    pub max_severity: Option<String>,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixRecord {
    pub id: String,
    pub analysis_id: String,
    pub finding_id: String,
    pub file: String,
    pub abs_path: Option<String>,
    pub backup_path: Option<String>,
    pub original_sha256: String,
    pub new_sha256: String,
    pub status: String,
    pub created_at: i64,
}

pub struct Store {
    conn: Mutex<Connection>,
    pub dir: PathBuf,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir)?;
        let conn = Connection::open(dir.join("logmind.db"))?;
        Self::init(conn, dir)
    }
    pub fn open_in_memory() -> Result<Store> {
        let dir = std::env::temp_dir().join(format!("logmind-mem-{}", crate::engine::new_id()));
        Self::init(Connection::open_in_memory()?, &dir)
    }
    fn init(conn: Connection, dir: &Path) -> Result<Store> {
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; CREATE TABLE IF NOT EXISTS schema_version(v INTEGER NOT NULL);")?;
        let v: i64 = conn.query_row("SELECT COALESCE(MAX(v),0) FROM schema_version", [], |r| {
            r.get(0)
        })?;
        for (i, m) in MIGRATIONS.iter().enumerate().skip(v as usize) {
            conn.execute_batch(&format!(
                "BEGIN; {} INSERT INTO schema_version(v) VALUES({}); COMMIT;",
                m,
                i + 1
            ))?;
        }
        Ok(Store {
            conn: Mutex::new(conn),
            dir: dir.to_path_buf(),
        })
    }
    pub fn backups_dir(&self) -> PathBuf {
        self.dir.join("backups")
    }

    /// Persist an analysis. When `store_context` is false, code context and pasted sources are not kept.
    pub fn save(
        &self,
        r: &AnalysisResult,
        pasted: &[(String, String)],
        store_context: bool,
    ) -> Result<()> {
        let mut copy = r.clone();
        if !store_context {
            for f in copy.findings.iter_mut() {
                f.code_context.clear();
            }
        }
        let summary = if r.roots.is_empty() {
            format!("{} file(s)", r.files.len())
        } else {
            r.roots
                .iter()
                .map(|p| crate::input::file_name(Path::new(p)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let conn = self.conn.lock().unwrap();
        conn.execute("INSERT OR REPLACE INTO analyses(id,created_at,title,input_summary,file_count,finding_count,max_severity,duration_ms,result_json) VALUES(?,?,?,?,?,?,?,?,?)", params![r.id, r.created_at, r.title, summary, r.files.len() as i64, r.findings.len() as i64, r.max_severity().map(|s| s.as_str()), r.duration_ms as i64, serde_json::to_string(&copy)?])?;
        if store_context {
            for (p, t) in pasted {
                conn.execute(
                    "INSERT OR REPLACE INTO sources(analysis_id,path,text) VALUES(?,?,?)",
                    params![r.id, p, t],
                )?;
            }
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Option<AnalysisResult>> {
        let conn = self.conn.lock().unwrap();
        let s: Option<String> = conn
            .query_row("SELECT result_json FROM analyses WHERE id=?", [id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(match s {
            Some(j) => Some(serde_json::from_str(&j)?),
            None => None,
        })
    }

    pub fn update(&self, r: &AnalysisResult) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE analyses SET result_json=?, finding_count=? WHERE id=?",
            params![serde_json::to_string(r)?, r.findings.len() as i64, r.id],
        )?;
        Ok(())
    }

    pub fn pasted_source(&self, id: &str, path: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT text FROM sources WHERE analysis_id=? AND path=?",
                params![id, path],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn list(&self, query: &str, limit: i64) -> Result<Vec<HistoryEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT id,created_at,title,input_summary,file_count,finding_count,max_severity,duration_ms FROM analyses WHERE title LIKE ?1 OR input_summary LIKE ?1 ORDER BY created_at DESC LIMIT ?2")?;
        let q = format!("%{}%", query.replace('%', "").replace('_', ""));
        let rows = st.query_map(params![q, limit.clamp(1, 1000)], |r| {
            Ok(HistoryEntry {
                id: r.get(0)?,
                created_at: r.get(1)?,
                title: r.get(2)?,
                input_summary: r.get(3)?,
                file_count: r.get(4)?,
                finding_count: r.get(5)?,
                max_severity: r.get(6)?,
                duration_ms: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Delete an analysis, its sources, fix records, and backup files.
    pub fn delete(&self, id: &str) -> Result<bool> {
        let fixes = self.fixes_for(id)?;
        for f in fixes {
            if let Some(b) = f.backup_path {
                let _ = std::fs::remove_file(b);
            }
        }
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM analyses WHERE id=?", [id])? > 0)
    }

    pub fn purge_all(&self) -> Result<usize> {
        let ids: Vec<String> = self.list("", 1000)?.into_iter().map(|e| e.id).collect();
        let n = ids.len();
        for id in ids {
            self.delete(&id)?;
        }
        let _ = std::fs::remove_dir_all(self.backups_dir());
        self.conn.lock().unwrap().execute_batch("VACUUM;")?;
        Ok(n)
    }

    /// Remove analyses older than `days` (0 = keep forever).
    pub fn apply_retention(&self, days: i64) -> Result<usize> {
        if days <= 0 {
            return Ok(0);
        }
        let cutoff = now_unix() - days * 86_400;
        let ids: Vec<String> = {
            let conn = self.conn.lock().unwrap();
            let mut st = conn.prepare("SELECT id FROM analyses WHERE created_at < ?")?;
            let v = st
                .query_map([cutoff], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            v
        };
        for id in &ids {
            self.delete(id)?;
        }
        Ok(ids.len())
    }

    pub fn add_fix(&self, f: &FixRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("INSERT INTO fixes(id,analysis_id,finding_id,file,abs_path,backup_path,original_sha256,new_sha256,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)", params![f.id, f.analysis_id, f.finding_id, f.file, f.abs_path, f.backup_path, f.original_sha256, f.new_sha256, f.status, f.created_at])?;
        Ok(())
    }
    pub fn set_fix_status(&self, id: &str, status: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        if conn.execute("UPDATE fixes SET status=? WHERE id=?", params![status, id])? == 0 {
            return Err(anyhow!("fix not found"));
        }
        Ok(())
    }
    pub fn fix(&self, id: &str) -> Result<Option<FixRecord>> {
        Ok(self.query_fixes("WHERE id=?", id)?.into_iter().next())
    }
    pub fn fixes_for(&self, analysis_id: &str) -> Result<Vec<FixRecord>> {
        self.query_fixes("WHERE analysis_id=? ORDER BY created_at", analysis_id)
    }
    fn query_fixes(&self, clause: &str, arg: &str) -> Result<Vec<FixRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare(&format!("SELECT id,analysis_id,finding_id,file,abs_path,backup_path,original_sha256,new_sha256,status,created_at FROM fixes {}", clause))?;
        let rows = st.query_map([arg], |r| {
            Ok(FixRecord {
                id: r.get(0)?,
                analysis_id: r.get(1)?,
                finding_id: r.get(2)?,
                file: r.get(3)?,
                abs_path: r.get(4)?,
                backup_path: r.get(5)?,
                original_sha256: r.get(6)?,
                new_sha256: r.get(7)?,
                status: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn setting(&self, key: &str) -> Result<Option<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let v: Option<String> = conn
            .query_row("SELECT value FROM settings WHERE key=?", [key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v.and_then(|s| serde_json::from_str(&s).ok()))
    }
    pub fn set_setting(&self, key: &str, v: &serde_json::Value) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
            params![key, v.to_string()],
        )?;
        Ok(())
    }
    pub fn db_size(&self) -> u64 {
        std::fs::metadata(self.dir.join("logmind.db"))
            .map(|m| m.len())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn res(id: &str, created: i64) -> AnalysisResult {
        let mut f = Finding::new(
            "r",
            "a",
            Category::Syntax,
            Severity::High,
            Confidence::High,
            "t",
            "x.py",
            1,
            1,
        );
        f.code_context = "secret context".into();
        AnalysisResult {
            model_version: 1,
            engine_version: "t".into(),
            id: id.into(),
            title: "proj".into(),
            created_at: created,
            duration_ms: 5,
            roots: vec![],
            files: vec![],
            findings: vec![f],
            chains: vec![],
            summary: Default::default(),
            notices: vec![],
        }
    }
    #[test]
    fn save_get_list_delete_retention() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        s.save(
            &res("a1", now_unix()),
            &[("p.txt".into(), "text".into())],
            true,
        )
        .unwrap();
        s.save(&res("a2", now_unix() - 40 * 86_400), &[], false)
            .unwrap();
        assert_eq!(s.list("", 10).unwrap().len(), 2);
        assert_eq!(
            s.get("a1").unwrap().unwrap().findings[0].code_context,
            "secret context"
        );
        assert_eq!(
            s.get("a2").unwrap().unwrap().findings[0].code_context,
            "",
            "context not stored when disabled"
        );
        assert_eq!(
            s.pasted_source("a1", "p.txt").unwrap().as_deref(),
            Some("text")
        );
        assert_eq!(s.apply_retention(30).unwrap(), 1);
        assert!(s.get("a2").unwrap().is_none());
        assert!(s.delete("a1").unwrap());
        assert!(
            s.pasted_source("a1", "p.txt").unwrap().is_none(),
            "cascade delete"
        );
        s.set_setting("k", &serde_json::json!({"x": 1})).unwrap();
        assert_eq!(s.setting("k").unwrap().unwrap()["x"], 1);
        // Reopen: migrations are idempotent.
        drop(s);
        Store::open(d.path()).unwrap();
    }
}
