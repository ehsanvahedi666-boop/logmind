//! Standard finding model shared by every analyzer, the RCA engine, reports, storage and the UI.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MODEL_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
}

/// How sure we are that the finding is real. Independent from severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low = 0,
    Medium = 1,
    High = 2,
    /// Objectively verifiable by a parser / exact rule (e.g. a syntax error).
    Verified = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Syntax,
    Semantic,
    Import,
    Configuration,
    Data,
    Dependency,
    Security,
    Secret,
    Performance,
    Reliability,
    Runtime,
    Style,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Not yet classified / standalone.
    Independent,
    RootCause,
    Primary,
    Secondary,
    Symptom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    NotVerified,
    Verified,
    FixVerified,
    FixFailed,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Parser / compiler-grade deterministic analysis.
    Parser,
    /// Deterministic rule (pattern or structural check).
    Rule,
    /// Correlation / root cause engine.
    Correlation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

impl Evidence {
    pub fn new(kind: &str, text: impl Into<String>) -> Self {
        Evidence {
            kind: kind.into(),
            text: text.into(),
            file: None,
            line: None,
        }
    }
    pub fn at(kind: &str, text: impl Into<String>, file: &str, line: u32) -> Self {
        Evidence {
            kind: kind.into(),
            text: text.into(),
            file: Some(file.into()),
            line: Some(line),
        }
    }
}

/// A machine-applicable replacement in a single file, using 1-based line/column positions
/// translated to byte offsets at creation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixProposal {
    pub description: String,
    pub edits: Vec<TextEdit>,
    pub side_effects: String,
    /// Encoding to write the patched file in. `None` keeps the file's original encoding (and BOM);
    /// `Some("UTF-8")` converts it (used by encoding repairs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_encoding: Option<String>,
}

impl FixProposal {
    pub fn new(
        description: impl Into<String>,
        edits: Vec<TextEdit>,
        side_effects: impl Into<String>,
    ) -> Self {
        FixProposal {
            description: description.into(),
            edits,
            side_effects: side_effects.into(),
            output_encoding: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub analyzer: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub code_context: String,
    pub evidence: Vec<Evidence>,
    pub explanation: String,
    pub direct_cause: String,
    pub root_cause: String,
    pub impact: String,
    pub recommended_fix: String,
    /// Ordered, concrete remediation procedure (what an expert would do, step by step).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fix_steps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<FixProposal>,
    pub verification_method: String,
    pub verification_status: VerificationStatus,
    pub role: Role,
    pub related: Vec<String>,
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    /// When the event was logged (log-type findings only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<EventTime>,
}

/// Parsed event times of a log finding, in milliseconds since the Unix epoch (see `timeparse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTime {
    pub first_ms: i64,
    pub last_ms: i64,
    /// A full calendar date was present, so the time can be compared across files.
    pub precise: bool,
}

impl Finding {
    /// Builder with mandatory fields; the rest has safe defaults.
    pub fn new(
        rule_id: &str,
        analyzer: &str,
        category: Category,
        severity: Severity,
        confidence: Confidence,
        title: impl Into<String>,
        file: &str,
        line: u32,
        column: u32,
    ) -> Self {
        let title = title.into();
        let source = match confidence {
            Confidence::Verified => Source::Parser,
            _ => Source::Rule,
        };
        Finding {
            id: String::new(),
            rule_id: rule_id.into(),
            analyzer: analyzer.into(),
            category,
            severity,
            confidence,
            title,
            file: file.into(),
            line,
            column,
            end_line: line,
            end_column: column,
            code_context: String::new(),
            evidence: vec![],
            explanation: String::new(),
            direct_cause: String::new(),
            root_cause: String::new(),
            impact: String::new(),
            recommended_fix: String::new(),
            fix_steps: vec![],
            fix: None,
            verification_method:
                "Re-run the analyzer on the file; the finding must no longer be reported.".into(),
            verification_status: if confidence == Confidence::Verified {
                VerificationStatus::Verified
            } else {
                VerificationStatus::NotVerified
            },
            role: Role::Independent,
            related: vec![],
            source,
            chain_id: None,
            time: None,
        }
        .with_id()
    }

    pub fn with_id(mut self) -> Self {
        let mut h = Sha256::new();
        h.update(self.rule_id.as_bytes());
        h.update([0]);
        h.update(self.file.as_bytes());
        h.update([0]);
        h.update(self.line.to_le_bytes());
        h.update(self.column.to_le_bytes());
        h.update(self.title.as_bytes());
        let d = h.finalize();
        self.id = format!("LM-{}", hex::encode(&d[..5]).to_uppercase());
        self
    }

    pub fn cat(mut self, c: Category) -> Self {
        self.category = c;
        self
    }
    pub fn end(mut self, line: u32, col: u32) -> Self {
        self.end_line = line.max(self.line);
        self.end_column = col;
        self
    }
    pub fn explain(mut self, explanation: impl Into<String>) -> Self {
        self.explanation = explanation.into();
        self
    }
    pub fn cause(mut self, direct: impl Into<String>, root: impl Into<String>) -> Self {
        self.direct_cause = direct.into();
        self.root_cause = root.into();
        self
    }
    pub fn impact(mut self, s: impl Into<String>) -> Self {
        self.impact = s.into();
        self
    }
    pub fn recommend(mut self, s: impl Into<String>) -> Self {
        self.recommended_fix = s.into();
        self
    }
    pub fn steps<I: IntoIterator<Item = S>, S: Into<String>>(mut self, steps: I) -> Self {
        self.fix_steps = steps.into_iter().map(Into::into).collect();
        self
    }
    pub fn evidence(mut self, e: Evidence) -> Self {
        self.evidence.push(e);
        self
    }
    pub fn fix(mut self, f: FixProposal) -> Self {
        self.fix = Some(f);
        self
    }
    pub fn context(mut self, s: impl Into<String>) -> Self {
        self.code_context = s.into();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    /// Absolute path on disk (never included in exported reports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abs_path: Option<String>,
    pub display_name: String,
    pub kind: String,
    pub language: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub lines: u32,
    pub encoding: String,
    pub analyzed: bool,
    pub support_level: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chain {
    pub id: String,
    pub title: String,
    pub root_finding: String,
    pub members: Vec<String>,
    pub confidence: Confidence,
    /// Report text: the incident timeline (if known) followed by every link's reason.
    pub reasoning: Vec<String>,
    /// "Incident timeline: …" when the chain's findings have comparable times.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline: Option<String>,
    /// The reason of each member's link, aligned with `members` (empty when none).
    #[serde(default)]
    pub links: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub root_causes: usize,
    pub fixable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub model_version: u32,
    pub engine_version: String,
    pub id: String,
    pub title: String,
    pub created_at: i64,
    pub duration_ms: u64,
    /// Root folders of the analysis (for multi-file projects); empty for pasted text.
    pub roots: Vec<String>,
    pub files: Vec<FileInfo>,
    pub findings: Vec<Finding>,
    pub chains: Vec<Chain>,
    pub summary: Summary,
    pub notices: Vec<String>,
}

impl AnalysisResult {
    pub fn recompute_summary(&mut self) {
        let mut s = Summary::default();
        for f in &self.findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Info => s.info += 1,
            }
            if f.role == Role::RootCause {
                s.root_causes += 1;
            }
            if f.fix.is_some() {
                s.fixable += 1;
            }
        }
        self.summary = s;
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    pub fn finding(&self, id: &str) -> Option<&Finding> {
        self.findings.iter().find(|f| f.id == id)
    }
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_are_stable_and_distinct() {
        let a = Finding::new(
            "r1",
            "x",
            Category::Syntax,
            Severity::High,
            Confidence::Verified,
            "t",
            "a.py",
            1,
            1,
        );
        let b = Finding::new(
            "r1",
            "x",
            Category::Syntax,
            Severity::High,
            Confidence::Verified,
            "t",
            "a.py",
            1,
            1,
        );
        let c = Finding::new(
            "r1",
            "x",
            Category::Syntax,
            Severity::High,
            Confidence::Verified,
            "t",
            "a.py",
            2,
            1,
        );
        assert_eq!(a.id, b.id);
        assert_ne!(a.id, c.id);
        assert!(a.id.starts_with("LM-"));
    }
    #[test]
    fn severity_and_confidence_are_independent() {
        let f = Finding::new(
            "r",
            "x",
            Category::Security,
            Severity::Critical,
            Confidence::Low,
            "t",
            "a",
            1,
            1,
        );
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.confidence, Confidence::Low);
        assert_eq!(f.verification_status, VerificationStatus::NotVerified);
        assert_eq!(f.source, Source::Rule);
    }
}
