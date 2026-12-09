//! Multi-file correlation: relative import resolution, log stack frames → project source,
//! runtime errors → manifests / environment files.

use crate::analyzers::code::{node_text, parse_file, walk_named};
use crate::analyzers::manifest::{base_name, manifest_type};
use crate::detect::{FileKind, Lang};
use crate::input::SourceFile;
use crate::model::*;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};

fn norm(p: &str) -> String {
    p.replace('\\', "/")
}

fn dir_of(p: &str) -> &str {
    p.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

fn join(dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = if dir.is_empty() {
        vec![]
    } else {
        dir.split('/').collect()
    };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

pub struct ProjectIndex {
    paths: HashSet<String>,
    by_suffix: HashMap<String, Vec<String>>,
}

impl ProjectIndex {
    pub fn new(files: &[SourceFile]) -> Self {
        let mut paths = HashSet::new();
        let mut by_suffix: HashMap<String, Vec<String>> = HashMap::new();
        for f in files {
            let p = norm(&f.path);
            let segs: Vec<&str> = p.split('/').collect();
            for i in 0..segs.len() {
                by_suffix
                    .entry(segs[i..].join("/"))
                    .or_default()
                    .push(p.clone());
            }
            paths.insert(p);
        }
        ProjectIndex { paths, by_suffix }
    }
    pub fn exists(&self, p: &str) -> bool {
        self.paths.contains(p)
    }
    /// Map a path seen in a stack trace (absolute, other machine) to a project file by the longest
    /// unique path suffix with at least the file name matching.
    pub fn resolve_frame(&self, frame_path: &str) -> Option<String> {
        let p = norm(frame_path);
        let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
        for i in 0..segs.len() {
            let suffix = segs[i..].join("/");
            if let Some(c) = self.by_suffix.get(&suffix) {
                if c.len() == 1 {
                    return Some(c[0].clone());
                }
            }
        }
        None
    }
}

pub fn correlate(result: &mut AnalysisResult, files: &[SourceFile]) {
    if files.is_empty() {
        return;
    }
    let idx = ProjectIndex::new(files);
    let mut new = vec![];
    if files.len() > 1 {
        for f in files {
            new.extend(unresolved_imports(f, &idx));
        }
    }
    link_frames(result, &idx);
    new.extend(runtime_vs_manifests(result, files));
    new.extend(windows_paths(files));
    result.findings.extend(new);
}

/// File names that cannot exist on Windows, and paths that differ only in letter case (Windows
/// and macOS file systems are case-insensitive: one file overwrites the other on checkout).
fn windows_paths(files: &[SourceFile]) -> Vec<Finding> {
    let mut out = vec![];
    let mut seen: HashMap<String, String> = HashMap::new();
    for f in files {
        let p = norm(&f.path);
        if let Some(problem) = p
            .split('/')
            .find_map(crate::analyzers::hygiene::windows_name_problem)
        {
            out.push(Finding::new("project.windows_invalid_name", "project", Category::Configuration, Severity::Medium, Confidence::Verified, "File name is not valid on Windows", &f.path, 1, 1)
                .explain(format!("{}. Git clones fail on Windows with \"error: invalid path\" and archive extraction skips the file.", problem))
                .recommend("Rename the file (and update references to it).")
                .with_id());
        }
        let low = p.to_lowercase();
        match seen.get(&low) {
            Some(other) if *other != p => out.push(Finding::new("project.case_collision", "project", Category::Configuration, Severity::Medium, Confidence::Verified, format!("\"{}\" and \"{}\" differ only in letter case", other, p), &f.path, 1, 1)
                .explain("Windows and macOS treat these as the same file: after a checkout only one of them exists, and Git shows the other as modified.")
                .recommend("Rename one of them; use git mv to change only the case.")
                .with_id()),
            _ => {
                seen.insert(low, p.clone());
            }
        }
    }
    out
}

fn unresolved_imports(f: &SourceFile, idx: &ProjectIndex) -> Vec<Finding> {
    let FileKind::Code(lang) = f.kind else {
        return vec![];
    };
    let path = norm(&f.path);
    let dir = dir_of(&path).to_string();
    let mut specs: Vec<(String, u32, u32)> = vec![];
    match lang {
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
            let Some(tree) = parse_file(lang, f) else {
                return vec![];
            };
            walk_named(tree.root_node(), |n| {
                let src_node = match n.kind() {
                    "import_statement" | "export_statement" => n.child_by_field_name("source"),
                    "call_expression" => {
                        let func = n
                            .child_by_field_name("function")
                            .map(|x| node_text(x, &f.text))
                            .unwrap_or("");
                        if func == "require" || func == "import" {
                            n.child_by_field_name("arguments")
                                .and_then(|a| a.named_child(0))
                                .filter(|a| a.kind() == "string")
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(s) = src_node {
                    let spec = node_text(s, &f.text)
                        .trim_matches(['"', '\'', '`'])
                        .to_string();
                    let (l, c) = f.pos(s.start_byte());
                    specs.push((spec, l, c));
                }
            });
            let mut out = vec![];
            for (spec, l, c) in specs {
                if !spec.starts_with("./") && !spec.starts_with("../") {
                    continue;
                }
                let base = join(&dir, &spec);
                let exts = [
                    "",
                    ".js",
                    ".mjs",
                    ".cjs",
                    ".jsx",
                    ".ts",
                    ".tsx",
                    ".json",
                    "/index.js",
                    "/index.ts",
                    "/index.tsx",
                    "/index.jsx",
                ];
                let stripped = base.strip_suffix(".js").map(|b| b.to_string());
                let found = exts.iter().any(|e| idx.exists(&format!("{}{}", base, e)))
                    || stripped
                        .map(|b| {
                            [".ts", ".tsx"]
                                .iter()
                                .any(|e| idx.exists(&format!("{}{}", b, e)))
                        })
                        .unwrap_or(false);
                if !found {
                    out.push(crate::analyzers::with_ctx(
                        Finding::new("project.unresolved_import", "project", Category::Import, Severity::High, Confidence::High, format!("Relative import '{}' does not resolve to a project file", spec), &f.path, l, c)
                            .explain("No file exists at the imported path (tried the path itself plus .js/.ts/.tsx/.jsx/.mjs/.cjs/.json and index files).")
                            .cause("Import target missing.", "File renamed/moved/deleted, or a typo in the path.")
                            .impact("Module resolution fails at build time or at runtime when this module loads.")
                            .recommend("Correct the path or restore the missing file.")
                            .evidence(Evidence::new("resolved_base", base.clone())),
                        f,
                    ));
                }
            }
            out
        }
        Lang::Python => {
            static REL: Lazy<Regex> =
                Lazy::new(|| Regex::new(r"^\s*from\s+(\.+)([\w.]*)\s+import\s+([\w, ]+)").unwrap());
            let mut out = vec![];
            for l in 1..=f.line_count() {
                let line = f.line(l);
                let Some(c) = REL.captures(line) else {
                    continue;
                };
                let dots = c[1].len();
                let mut base = dir.clone();
                for _ in 1..dots {
                    base = dir_of(&base).to_string();
                }
                let module = c[2].replace('.', "/");
                let candidates: Vec<String> = if module.is_empty() {
                    c[3].split(',')
                        .map(|n| n.trim().split(' ').next().unwrap_or("").to_string())
                        .filter(|n| !n.is_empty())
                        .flat_map(|n| {
                            vec![
                                join(&base, &format!("{}.py", n)),
                                join(&base, &format!("{}/__init__.py", n)),
                                join(&base, "__init__.py"),
                            ]
                        })
                        .collect()
                } else {
                    vec![
                        join(&base, &format!("{}.py", module)),
                        join(&base, &format!("{}/__init__.py", module)),
                    ]
                };
                if !candidates.iter().any(|p| idx.exists(p)) {
                    out.push(crate::analyzers::with_ctx(
                        Finding::new("project.unresolved_import", "project", Category::Import, Severity::High, Confidence::High, format!("Relative import '{}{}' does not resolve to a project module", &c[1], &c[2]), &f.path, l, 1)
                            .explain("No module file exists at the relative location in the imported project.")
                            .cause("Import target missing.", "Module renamed/moved/deleted, or a typo in the module name.")
                            .impact("ImportError when this module is imported.")
                            .recommend("Correct the module path or restore the missing module."),
                        f,
                    ));
                }
            }
            out
        }
        _ => vec![],
    }
}

/// Add `source_link` evidence to log findings whose stack frames point at project files.
fn link_frames(result: &mut AnalysisResult, idx: &ProjectIndex) {
    for f in result.findings.iter_mut().filter(|f| f.analyzer == "log") {
        let mut links = vec![];
        for e in f.evidence.iter().filter(|e| e.kind == "frame") {
            if let (Some(file), Some(line)) = (&e.file, e.line) {
                if let Some(p) = idx.resolve_frame(file) {
                    links.push(Evidence::at(
                        "source_link",
                        format!("stack frame → {}:{}", p, line),
                        &p,
                        line,
                    ));
                }
            }
        }
        links.dedup();
        f.evidence.extend(links);
    }
}

/// Correlate runtime errors in logs with manifests and environment files.
fn runtime_vs_manifests(result: &AnalysisResult, files: &[SourceFile]) -> Vec<Finding> {
    static NO_MODULE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?:No module named|Cannot find module) ['"]([\w.\-@/]+)['"]"#).unwrap()
    });
    static MISSING_ENV: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?:KeyError: ['"]([A-Z][A-Z0-9_]{2,})['"]|environment variable [`'"]?([A-Z][A-Z0-9_]{2,})[`'"]? (?:is )?(?:not set|missing|undefined|required))"#).unwrap()
    });
    let mut out = vec![];
    let manifests: Vec<&SourceFile> = files
        .iter()
        .filter(|f| matches!(manifest_type(&f.path), Some("pip" | "npm")))
        .collect();
    let envs: Vec<&SourceFile> = files.iter().filter(|f| f.kind == FileKind::Env).collect();
    let mut done = HashSet::new();
    for lf in result.findings.iter().filter(|f| f.analyzer == "log") {
        let text = format!("{}\n{}", lf.title, lf.code_context);
        if let Some(c) = NO_MODULE.captures(&text) {
            let module = c[1].split('.').next().unwrap_or("").to_string();
            let top = if c[1].starts_with('@') {
                c[1].to_string()
            } else {
                c[1].split('/').next().unwrap_or("").to_string()
            };
            let pkg = if text.contains("Cannot find module") {
                top
            } else {
                module
            };
            if pkg.starts_with('.') || pkg.is_empty() {
                continue;
            }
            for m in &manifests {
                let declared = m.text.lines().any(|l| {
                    let l = l.trim().to_ascii_lowercase();
                    let p = pkg.to_ascii_lowercase();
                    l.starts_with(&p)
                        || l.starts_with(&p.replace('_', "-"))
                        || l.contains(&format!("\"{}\"", p))
                });
                if !declared && done.insert((m.path.clone(), pkg.clone())) {
                    let fd = Finding::new("project.module_not_declared", "project", Category::Dependency, Severity::High, Confidence::Medium, format!("'{}' fails to import at runtime and is not declared in {}", pkg, base_name(&m.path)), &m.path, 1, 1)
                        .explain(format!("The log shows the module '{}' could not be found, and the manifest does not list a package with that name. Note: the PyPI/npm package name can differ from the import name (e.g. `yaml` → `PyYAML`).", pkg))
                        .cause(format!("'{}' missing from the runtime environment.", pkg), "Dependency not declared in the manifest, so it was not installed.")
                        .impact("The importing component cannot start.")
                        .recommend(format!("Add the package providing '{}' to {} with a pinned version and reinstall.", pkg, base_name(&m.path)))
                        .evidence(Evidence::at("explains", lf.id.clone(), &lf.file, lf.line));
                    let mut fd = fd;
                    fd.source = Source::Correlation;
                    out.push(fd);
                }
            }
        }
        if let Some(c) = MISSING_ENV.captures(&text) {
            let key = c.get(1).or(c.get(2)).unwrap().as_str().to_string();
            for e in &envs {
                let defined = e.text.lines().any(|l| {
                    l.trim()
                        .trim_start_matches("export ")
                        .split('=')
                        .next()
                        .map(|k| k.trim() == key)
                        .unwrap_or(false)
                });
                if !defined && done.insert((e.path.clone(), key.clone())) {
                    let at = e.text.len();
                    let mut fd = Finding::new("project.env_missing_key", "project", Category::Configuration, Severity::High, Confidence::Medium, format!("{} is required at runtime but not defined in {}", key, base_name(&e.path)), &e.path, e.line_count().max(1), 1)
                        .explain(format!("The log reports that the configuration value {} is missing, and this environment file does not define it.", key))
                        .cause(format!("{} not set.", key), "Environment file incomplete for this deployment.")
                        .impact("Startup failure or components configured with empty values.")
                        .recommend(format!("Add {}=<value> to {} (do not commit real secrets).", key, base_name(&e.path)))
                        .evidence(Evidence::at("explains", lf.id.clone(), &lf.file, lf.line))
                        .fix(FixProposal { description: format!("Append a {} placeholder entry", key), edits: vec![TextEdit { start: at, end: at, replacement: format!("{}{}=\n", if e.text.ends_with('\n') || e.text.is_empty() { "" } else { "\n" }, key) }], side_effects: "Adds an empty value: you must fill in the real value; an empty value may still fail validation.".into(), output_encoding: None });
                    fd.source = Source::Correlation;
                    out.push(fd);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn path_helpers_and_frame_resolution() {
        assert_eq!(join("a/b", "../c/./d"), "a/c/d");
        let files = vec![
            SourceFile::from_text("proj/app/main.py", "x", None),
            SourceFile::from_text("proj/lib/main.py", "x", None),
        ];
        let idx = ProjectIndex::new(&files);
        assert_eq!(
            idx.resolve_frame("/srv/deploy/app/main.py").as_deref(),
            Some("proj/app/main.py")
        );
        assert_eq!(idx.resolve_frame("C:\\x\\main.py"), None); // ambiguous
    }
    #[test]
    fn unresolved_js_and_py_imports() {
        let files = vec![
            SourceFile::from_text("p/src/a.js", "import b from './b';\nimport c from './missing';\nconst d = require('../lib/d');\nimport x from 'react';\n", None),
            SourceFile::from_text("p/src/b.ts", "export default 1", None),
            SourceFile::from_text("p/lib/d/index.js", "", None),
            SourceFile::from_text("p/pkg/m.py", "from .util import f\nfrom . import nothere\n", None),
            SourceFile::from_text("p/pkg/util.py", "def f(): pass\n", None),
        ];
        let idx = ProjectIndex::new(&files);
        let js = unresolved_imports(&files[0], &idx);
        assert_eq!(js.len(), 1);
        assert_eq!(js[0].line, 2);
        let py = unresolved_imports(&files[3], &idx);
        assert_eq!(py.len(), 1);
        assert_eq!(py[0].line, 2);
    }
}
