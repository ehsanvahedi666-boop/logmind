//! Input collection: validates paths, walks folders safely, loads files with size limits.

use crate::detect::{self, FileKind};
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_findings_per_file: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_bytes: 64 * 1024 * 1024,
            max_files: 20_000,
            max_findings_per_file: 2_000,
        }
    }
}

pub const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    ".idea",
    ".vs",
    ".vscode",
    "bin",
    "obj",
    ".next",
    ".cache",
    ".tox",
    ".mypy_cache",
];

/// A loaded input file.
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Display path (relative to the import root, or file name). Used in findings.
    pub path: String,
    /// Absolute canonical path on disk, `None` for pasted text.
    pub abs_path: Option<PathBuf>,
    pub kind: FileKind,
    pub bytes_len: u64,
    pub sha256: String,
    pub encoding: String,
    /// Decoded text; empty for binary kinds.
    pub text: String,
    /// Raw bytes kept only for container formats (docx/xlsx) we extract from.
    pub raw: Option<Vec<u8>>,
    line_starts: Vec<usize>,
}

impl SourceFile {
    pub fn from_bytes(
        path: &str,
        abs_path: Option<PathBuf>,
        bytes: Vec<u8>,
        kind_hint: Option<FileKind>,
    ) -> SourceFile {
        let kind = kind_hint.unwrap_or_else(|| detect::detect(path, &bytes));
        let sha256 = crate::model::sha256_hex(&bytes);
        let bytes_len = bytes.len() as u64;
        let (text, encoding, raw) = if kind.is_text() {
            let (t, e) = detect::decode(&bytes);
            (t, e.to_string(), None)
        } else if matches!(kind, FileKind::Docx | FileKind::Xlsx) {
            (String::new(), "binary (zip)".into(), Some(bytes))
        } else {
            (String::new(), "binary".into(), None)
        };
        let line_starts = line_starts(&text);
        SourceFile {
            path: path.to_string(),
            abs_path,
            kind,
            bytes_len,
            sha256,
            encoding,
            text,
            raw,
            line_starts,
        }
    }

    pub fn from_text(name: &str, text: &str, kind_hint: Option<FileKind>) -> SourceFile {
        SourceFile::from_bytes(name, None, text.as_bytes().to_vec(), kind_hint)
    }

    pub fn line_count(&self) -> u32 {
        if self.text.is_empty() {
            0
        } else {
            self.line_starts.len() as u32
        }
    }

    /// 1-based line text without the line terminator.
    pub fn line(&self, line: u32) -> &str {
        let i = (line.max(1) - 1) as usize;
        if i >= self.line_starts.len() {
            return "";
        }
        let s = self.line_starts[i];
        let e = self
            .line_starts
            .get(i + 1)
            .copied()
            .unwrap_or(self.text.len());
        self.text[s..e].trim_end_matches(['\n', '\r'])
    }

    /// Byte offset → (1-based line, 1-based character column).
    pub fn pos(&self, byte: usize) -> (u32, u32) {
        let byte = byte.min(self.text.len());
        let i = match self.line_starts.binary_search(&byte) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let start = self.line_starts.get(i).copied().unwrap_or(0);
        let col = self
            .text
            .get(start..byte)
            .map(|s| s.chars().count())
            .unwrap_or(byte - start);
        (i as u32 + 1, col as u32 + 1)
    }

    /// (1-based line, 1-based character column) → byte offset.
    pub fn offset(&self, line: u32, col: u32) -> usize {
        let i = (line.max(1) - 1) as usize;
        let Some(&start) = self.line_starts.get(i) else {
            return self.text.len();
        };
        let line_text = self.line(line);
        let col_bytes: usize = line_text
            .chars()
            .take((col.max(1) - 1) as usize)
            .map(|c| c.len_utf8())
            .sum();
        start + col_bytes
    }

    /// Byte range of a whole line including its terminator.
    pub fn line_range(&self, line: u32) -> (usize, usize) {
        let i = (line.max(1) - 1) as usize;
        let s = self.line_starts.get(i).copied().unwrap_or(self.text.len());
        let e = self
            .line_starts
            .get(i + 1)
            .copied()
            .unwrap_or(self.text.len());
        (s, e)
    }

    /// A few lines around `line`, prefixed with line numbers.
    pub fn context(&self, line: u32, radius: u32) -> String {
        if self.text.is_empty() {
            return String::new();
        }
        let from = line.saturating_sub(radius).max(1);
        let to = (line + radius).min(self.line_count());
        let mut out = String::new();
        for l in from..=to {
            let mut t: String = self.line(l).chars().take(300).collect();
            if self.line(l).chars().count() > 300 {
                t.push('…');
            }
            out.push_str(&format!(
                "{}{:>5} | {}\n",
                if l == line { ">" } else { " " },
                l,
                t
            ));
        }
        out
    }
}

fn line_starts(text: &str) -> Vec<usize> {
    let mut v = vec![0];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' && i + 1 <= text.len() {
            v.push(i + 1);
        }
    }
    if v.len() > 1 && *v.last().unwrap() == text.len() {
        v.pop();
    }
    v
}

/// A file found during collection, not yet loaded.
#[derive(Debug, Clone)]
pub struct InputRef {
    pub display: String,
    pub abs: PathBuf,
    pub size: u64,
}

#[derive(Debug, Default)]
pub struct Collected {
    pub files: Vec<InputRef>,
    pub roots: Vec<PathBuf>,
    pub notices: Vec<String>,
}

/// Validate and expand user-supplied paths (files or folders). Symlinks are not followed inside
/// folders; oversized files are reported and skipped.
pub fn collect(paths: &[String], limits: &Limits) -> Result<Collected> {
    if paths.is_empty() {
        bail!("no input paths were provided");
    }
    let mut out = Collected::default();
    for p in paths {
        if p.contains('\0') {
            bail!("invalid path");
        }
        let pb = PathBuf::from(p);
        let abs = match pb.canonicalize() {
            Ok(a) => a,
            Err(_) => {
                out.notices
                    .push(format!("Not found or not accessible: {}", file_name(&pb)));
                continue;
            }
        };
        let meta = std::fs::metadata(&abs)?;
        if meta.is_dir() {
            out.roots.push(abs.clone());
            walk_dir(&abs, limits, &mut out);
        } else if meta.is_file() {
            push_file(&mut out, file_name(&abs), abs.clone(), meta.len(), limits);
        }
        if out.files.len() >= limits.max_files {
            out.notices.push(format!(
                "File limit reached ({}); remaining files were not imported.",
                limits.max_files
            ));
            break;
        }
    }
    // Deduplicate (same file given twice).
    out.files.sort_by(|a, b| a.display.cmp(&b.display));
    out.files.dedup_by(|a, b| a.abs == b.abs);
    Ok(out)
}

fn push_file(out: &mut Collected, display: String, abs: PathBuf, size: u64, limits: &Limits) {
    if size > limits.max_file_bytes {
        out.notices.push(format!(
            "Skipped {} ({} MiB exceeds the {} MiB limit)",
            display,
            size / 1_048_576,
            limits.max_file_bytes / 1_048_576
        ));
        return;
    }
    out.files.push(InputRef { display, abs, size });
}

fn walk_dir(root: &Path, limits: &Limits, out: &mut Collected) {
    let root_name = file_name(root);
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_depth(32)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let n = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && IGNORED_DIRS.contains(&n.as_ref()))
        });
    for entry in walker.flatten() {
        if out.files.len() >= limits.max_files {
            return;
        }
        if !entry.file_type().is_file() {
            continue; // symlinks and special files are skipped
        }
        let rel = entry.path().strip_prefix(root).unwrap_or(entry.path());
        let display = format!("{}/{}", root_name, rel.to_string_lossy().replace('\\', "/"));
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        push_file(out, display, entry.path().to_path_buf(), size, limits);
    }
}

pub fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string_lossy().into_owned())
}

pub fn load(r: &InputRef) -> Result<SourceFile> {
    let bytes = std::fs::read(&r.abs)?;
    Ok(SourceFile::from_bytes(
        &r.display,
        Some(r.abs.clone()),
        bytes,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn positions_roundtrip_with_unicode() {
        let f = SourceFile::from_text("a.txt", "abc\nسلام x\n\nlast", None);
        assert_eq!(f.line_count(), 4);
        assert_eq!(f.line(2), "سلام x");
        let off = f.offset(2, 6);
        assert_eq!(&f.text[off..off + 1], "x");
        assert_eq!(f.pos(off), (2, 6));
        assert_eq!(f.line(99), "");
    }
    #[test]
    fn crlf_lines() {
        let f = SourceFile::from_text("a.txt", "a\r\nb\r\n", None);
        assert_eq!(f.line_count(), 2);
        assert_eq!(f.line(1), "a");
        assert_eq!(f.line(2), "b");
    }
    #[test]
    fn collect_skips_ignored_and_large() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("node_modules/x")).unwrap();
        std::fs::write(d.path().join("node_modules/x/a.js"), "x").unwrap();
        std::fs::write(d.path().join("main.py"), "print(1)").unwrap();
        std::fs::write(d.path().join("big.log"), vec![b'a'; 2048]).unwrap();
        let limits = Limits {
            max_file_bytes: 1024,
            ..Default::default()
        };
        let c = collect(&[d.path().to_string_lossy().into()], &limits).unwrap();
        assert_eq!(c.files.len(), 1);
        assert!(c.files[0].display.ends_with("/main.py"));
        assert!(c.notices.iter().any(|n| n.contains("big.log")));
    }
    #[test]
    fn missing_path_is_a_notice_not_a_crash() {
        let c = collect(&["/definitely/not/here".into()], &Limits::default()).unwrap();
        assert!(c.files.is_empty());
        assert_eq!(c.notices.len(), 1);
        assert!(collect(&[], &Limits::default()).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn symlinks_inside_folders_are_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "s").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), d.path().join("link.txt"))
            .unwrap();
        let c = collect(&[d.path().to_string_lossy().into()], &Limits::default()).unwrap();
        assert!(c.files.is_empty());
    }
}
