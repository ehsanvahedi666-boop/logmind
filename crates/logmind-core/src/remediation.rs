//! Remediation: fix preview (diff), approved application with backup + atomic write, undo, and
//! verification by re-analysis (target finding gone, no new findings introduced).

use crate::engine::Engine;
use crate::input::SourceFile;
use crate::model::*;
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct DiffLine {
    /// " " context, "-" removed, "+" added
    pub tag: String,
    pub old_no: Option<u32>,
    pub new_no: Option<u32>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixPreview {
    pub finding_id: String,
    pub file: String,
    pub description: String,
    pub side_effects: String,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub unified_diff: String,
    pub lines: Vec<DiffLine>,
    pub can_apply_to_disk: bool,
    pub verification: Verification,
    /// Encoding the patched file will be written in (the original one unless the fix converts it).
    pub output_encoding: String,
    /// Encoding of the file as analysed.
    pub input_encoding: String,
    #[serde(skip)]
    pub patched_text: String,
    #[serde(skip)]
    pub patched_bytes: Vec<u8>,
}

/// Encode text for disk in the given encoding label (as produced by `detect::decode`), so that a
/// fix never silently changes a file's encoding or byte-order mark.
pub fn encode(text: &str, encoding: &str) -> Result<Vec<u8>> {
    Ok(match encoding {
        "UTF-8 (BOM)" => {
            let mut v = vec![0xEF, 0xBB, 0xBF];
            v.extend_from_slice(text.as_bytes());
            v
        }
        "UTF-16LE" | "UTF-16BE" => {
            let le = encoding == "UTF-16LE";
            let mut v = if le {
                vec![0xFF, 0xFE]
            } else {
                vec![0xFE, 0xFF]
            };
            for u in text.encode_utf16() {
                v.extend_from_slice(&if le { u.to_le_bytes() } else { u.to_be_bytes() });
            }
            v
        }
        "Latin-1 (fallback)" => {
            let mut v = Vec::with_capacity(text.len());
            for c in text.chars() {
                let n = c as u32;
                if n > 0xFF {
                    bail!("the fix introduces characters that cannot be stored in this file's legacy single-byte encoding; convert the file to UTF-8 first");
                }
                v.push(n as u8);
            }
            v
        }
        _ => text.as_bytes().to_vec(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Verification {
    pub status: String, // PASS | FAIL
    pub target_resolved: bool,
    pub new_findings: Vec<String>,
    pub resolved_count: usize,
    pub method: String,
}

pub fn apply_edits(text: &str, edits: &[TextEdit]) -> Result<String> {
    let mut e: Vec<&TextEdit> = edits.iter().collect();
    // Last edit first; at the same start, the range before the insertion, so an insertion at
    // the start of a replaced range ends up in front of the replacement.
    e.sort_by_key(|x| std::cmp::Reverse((x.start, x.end)));
    let mut out = text.to_string();
    let mut last_start = usize::MAX;
    for ed in e {
        if ed.start > ed.end || ed.end > text.len() || ed.end > last_start {
            bail!("invalid or overlapping edit");
        }
        if !text.is_char_boundary(ed.start) || !text.is_char_boundary(ed.end) {
            bail!("edit is not on a character boundary");
        }
        out.replace_range(ed.start..ed.end, &ed.replacement);
        last_start = ed.start;
    }
    Ok(out)
}

fn key(f: &Finding) -> (String, String) {
    // Position-independent identity: titles may embed line numbers of *other* lines, strip digits.
    (
        f.rule_id.clone(),
        f.title.chars().filter(|c| !c.is_ascii_digit()).collect(),
    )
}

/// Re-analyze the patched content and compare with the original findings for the same file.
pub fn verify(
    engine: &Engine,
    original: &SourceFile,
    patched: &str,
    target: &Finding,
) -> Verification {
    verify_bytes(engine, original, patched.as_bytes().to_vec(), target)
}

/// Verification on the exact bytes that would be written to disk.
pub fn verify_bytes(
    engine: &Engine,
    original: &SourceFile,
    patched: Vec<u8>,
    target: &Finding,
) -> Verification {
    let before = engine.analyze_files(std::slice::from_ref(original));
    let pf = SourceFile::from_bytes(
        &original.path,
        original.abs_path.clone(),
        patched,
        Some(original.kind),
    );
    let after = engine.analyze_files(&[pf]);
    let count = |v: &[Finding]| {
        let mut m: HashMap<(String, String), usize> = HashMap::new();
        for f in v.iter().filter(|f| f.severity > Severity::Info) {
            *m.entry(key(f)).or_default() += 1;
        }
        m
    };
    let (b, a) = (count(&before), count(&after));
    let tk = key(target);
    let target_resolved = a.get(&tk).copied().unwrap_or(0) < b.get(&tk).copied().unwrap_or(0)
        || (a.get(&tk).is_none() && b.get(&tk).is_none());
    let mut new_findings = vec![];
    for (k, n) in &a {
        let old = b.get(k).copied().unwrap_or(0);
        if *n > old {
            if let Some(f) = after.iter().find(|f| &key(f) == k) {
                new_findings.push(format!("{} (line {})", f.title, f.line));
            }
        }
    }
    let resolved_count = b
        .iter()
        .map(|(k, n)| n.saturating_sub(a.get(k).copied().unwrap_or(0)))
        .sum();
    Verification {
        status: if target_resolved && new_findings.is_empty() { "PASS".into() } else { "FAIL".into() },
        target_resolved,
        new_findings,
        resolved_count,
        method: "Static re-analysis of the patched content with all applicable analyzers; regression check compares finding counts by rule before and after. No code is executed.".into(),
    }
}

pub fn preview(engine: &Engine, file: &SourceFile, finding: &Finding) -> Result<FixPreview> {
    let fix = finding.fix.as_ref().ok_or_else(|| {
        anyhow!("this finding has no machine-applicable fix; see the recommended fix text")
    })?;
    let patched = apply_edits(&file.text, &fix.edits)?;
    let diff = similar::TextDiff::from_lines(&file.text, &patched);
    let unified = diff
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{}", file.path), &format!("b/{}", file.path))
        .to_string();
    let mut lines = vec![];
    for group in diff.grouped_ops(3) {
        for op in group {
            for ch in diff.iter_changes(&op) {
                let tag = match ch.tag() {
                    similar::ChangeTag::Equal => " ",
                    similar::ChangeTag::Delete => "-",
                    similar::ChangeTag::Insert => "+",
                };
                lines.push(DiffLine {
                    tag: tag.into(),
                    old_no: ch.old_index().map(|i| i as u32 + 1),
                    new_no: ch.new_index().map(|i| i as u32 + 1),
                    text: crate::redact::redact(ch.value().trim_end_matches(['\n', '\r'])),
                });
            }
        }
        lines.push(DiffLine {
            tag: "@".into(),
            old_no: None,
            new_no: None,
            text: String::new(),
        });
    }
    lines.pop();
    let output_encoding = fix
        .output_encoding
        .clone()
        .unwrap_or_else(|| file.encoding.clone());
    let patched_bytes = encode(&patched, &output_encoding)?;
    let verification = verify_bytes(engine, file, patched_bytes.clone(), finding);
    Ok(FixPreview {
        finding_id: finding.id.clone(),
        file: file.path.clone(),
        description: fix.description.clone(),
        side_effects: fix.side_effects.clone(),
        original_sha256: file.sha256.clone(),
        patched_sha256: sha256_hex(&patched_bytes),
        unified_diff: crate::redact::redact(&unified),
        lines,
        can_apply_to_disk: file.abs_path.is_some(),
        verification,
        output_encoding,
        input_encoding: file.encoding.clone(),
        patched_text: patched,
        patched_bytes,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct AppliedFix {
    pub fix_id: String,
    pub file: String,
    pub backup_path: String,
    pub original_sha256: String,
    pub new_sha256: String,
}

/// Write `patched` to `target` after checking the file still matches `expected_sha256`.
/// A verified backup is written first; the write is atomic (temp file + rename in same dir).
pub fn apply_to_disk(
    target: &Path,
    expected_sha256: &str,
    patched: &[u8],
    backups: &Path,
    display: &str,
) -> Result<AppliedFix> {
    let current = std::fs::read(target).with_context(|| "cannot read the target file")?;
    let cur_sha = sha256_hex(&current);
    if cur_sha != expected_sha256 {
        bail!("the file changed on disk after the preview was generated; re-run the analysis before applying");
    }
    std::fs::create_dir_all(backups)?;
    let fix_id = format!("F{}-{}", now_unix(), &crate::engine::new_id()[12..]);
    let backup = backups.join(format!("{}.bak", fix_id));
    std::fs::write(&backup, &current)?;
    if sha256_hex(&std::fs::read(&backup)?) != cur_sha {
        bail!("backup verification failed; nothing was changed");
    }
    atomic_write(target, patched)?;
    Ok(AppliedFix {
        fix_id,
        file: display.to_string(),
        backup_path: backup.to_string_lossy().into_owned(),
        original_sha256: cur_sha,
        new_sha256: sha256_hex(patched),
    })
}

pub fn atomic_write(target: &Path, bytes: &[u8]) -> Result<()> {
    let dir = target.parent().ok_or_else(|| anyhow!("invalid target"))?;
    let tmp: PathBuf = dir.join(format!(
        ".{}.logmind-tmp",
        target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    std::fs::write(&tmp, bytes)?;
    if let Ok(meta) = std::fs::metadata(target) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Restore a backup. Refuses if the file was modified after the fix was applied.
pub fn undo(
    target: &Path,
    backup: &Path,
    applied_sha256: &str,
    original_sha256: &str,
) -> Result<()> {
    let cur = std::fs::read(target).context("cannot read the target file")?;
    if sha256_hex(&cur) != applied_sha256 {
        bail!("the file was modified after the fix was applied; undo refused to avoid losing those changes (backup kept at {})", backup.display());
    }
    let orig = std::fs::read(backup).context("backup file missing")?;
    if sha256_hex(&orig) != original_sha256 {
        bail!("backup is corrupted (hash mismatch)");
    }
    atomic_write(target, &orig)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edits_apply_in_reverse_and_reject_overlap() {
        let t = "abcdef";
        let r = apply_edits(
            t,
            &[
                TextEdit {
                    start: 0,
                    end: 1,
                    replacement: "X".into(),
                },
                TextEdit {
                    start: 4,
                    end: 6,
                    replacement: "".into(),
                },
            ],
        )
        .unwrap();
        assert_eq!(r, "Xbcd");
        assert!(apply_edits(
            t,
            &[
                TextEdit {
                    start: 0,
                    end: 3,
                    replacement: "".into()
                },
                TextEdit {
                    start: 2,
                    end: 4,
                    replacement: "".into()
                }
            ]
        )
        .is_err());
        assert!(apply_edits(
            t,
            &[TextEdit {
                start: 0,
                end: 99,
                replacement: "".into()
            }]
        )
        .is_err());
        assert!(apply_edits(
            "é",
            &[TextEdit {
                start: 1,
                end: 2,
                replacement: "".into()
            }]
        )
        .is_err());
    }
    #[test]
    fn preview_apply_verify_undo_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("cfg.json");
        let original = "{\n  \"a\": 1,\n}\n";
        std::fs::write(&p, original).unwrap();
        let engine = Engine::new(1);
        let f = SourceFile::from_bytes(
            "cfg.json",
            Some(p.clone()),
            original.as_bytes().to_vec(),
            None,
        );
        let finding = engine
            .analyze_files(std::slice::from_ref(&f))
            .into_iter()
            .find(|x| x.fix.is_some())
            .unwrap();
        let pv = preview(&engine, &f, &finding).unwrap();
        assert_eq!(pv.verification.status, "PASS", "{:?}", pv.verification);
        assert!(pv.lines.iter().any(|l| l.tag == "-") && pv.lines.iter().any(|l| l.tag == "+"));
        // Stale hash is refused.
        assert!(apply_to_disk(
            &p,
            "deadbeef",
            &pv.patched_bytes,
            &d.path().join("b"),
            "cfg.json"
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), original);
        let ap = apply_to_disk(
            &p,
            &pv.original_sha256,
            &pv.patched_bytes,
            &d.path().join("b"),
            "cfg.json",
        )
        .unwrap();
        assert!(
            serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&p).unwrap())
                .is_ok()
        );
        undo(
            &p,
            Path::new(&ap.backup_path),
            &ap.new_sha256,
            &ap.original_sha256,
        )
        .unwrap();
        assert_eq!(sha256_hex(&std::fs::read(&p).unwrap()), ap.original_sha256);
    }
    #[test]
    fn fixes_preserve_bom_and_utf16() {
        assert_eq!(
            encode("a", "UTF-8 (BOM)").unwrap(),
            vec![0xEF, 0xBB, 0xBF, b'a']
        );
        assert_eq!(
            encode("hi", "UTF-16LE").unwrap(),
            vec![0xFF, 0xFE, b'h', 0, b'i', 0]
        );
        assert_eq!(encode("é", "Latin-1 (fallback)").unwrap(), vec![0xE9]);
        assert!(encode("€", "Latin-1 (fallback)").is_err());
        // A trailing-comma fix on a UTF-16 file keeps it UTF-16.
        let engine = Engine::new(1);
        let mut bytes = vec![0xFF, 0xFE];
        for u in "{\"a\": 1,}".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let f = SourceFile::from_bytes("x.yaml.json", None, bytes, None);
        let target = engine
            .analyze_files(std::slice::from_ref(&f))
            .into_iter()
            .find(|x| x.rule_id == "json.trailing_comma")
            .unwrap();
        let pv = preview(&engine, &f, &target).unwrap();
        assert_eq!(pv.output_encoding, "UTF-16LE");
        assert_eq!(&pv.patched_bytes[..2], &[0xFF, 0xFE]);
    }
    #[test]
    fn encoding_only_fix_converts_utf16_to_utf8_and_verifies() {
        let engine = Engine::new(1);
        let mut bytes = vec![0xFF, 0xFE];
        for u in "{\"a\": 1}".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let f = SourceFile::from_bytes("cfg.json", None, bytes, None);
        let target = engine
            .analyze_files(std::slice::from_ref(&f))
            .into_iter()
            .find(|x| x.rule_id == "text.utf16")
            .unwrap();
        let pv = preview(&engine, &f, &target).unwrap();
        assert_eq!(pv.output_encoding, "UTF-8");
        assert_eq!(pv.patched_bytes, b"{\"a\": 1}");
        assert!(pv.verification.target_resolved, "{:?}", pv.verification);
    }
    #[test]
    fn undo_refuses_after_external_modification() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.txt");
        std::fs::write(&p, "a").unwrap();
        let ap = apply_to_disk(&p, &sha256_hex(b"a"), b"b", d.path(), "x.txt").unwrap();
        std::fs::write(&p, "user edit").unwrap();
        assert!(undo(
            &p,
            Path::new(&ap.backup_path),
            &ap.new_sha256,
            &ap.original_sha256
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "user edit");
    }
    #[test]
    fn verification_detects_regressions() {
        let engine = Engine::new(1);
        let f = SourceFile::from_text("a.py", "def f(a):\n    return a == None\n", None);
        let target = engine
            .analyze_files(std::slice::from_ref(&f))
            .into_iter()
            .find(|x| x.rule_id == "py.none_equality")
            .unwrap();
        let v = verify(
            &engine,
            &f,
            "def f(a):\n    return a is None and pritn(a)\n",
            &target,
        );
        assert!(v.target_resolved);
        assert_eq!(v.status, "FAIL");
        assert!(!v.new_findings.is_empty());
    }
}
