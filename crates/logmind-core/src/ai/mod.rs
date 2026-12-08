//! Provider-independent AI layer.
//!
//! Rules enforced here (not only in the UI):
//! * The deterministic engine never depends on this module.
//! * A remote provider is only called when settings say `consent_remote = true` **and** the caller
//!   presents a single-use preview token for exactly the payload the user reviewed.
//! * Every payload passes through secret redaction before it is shown or sent.
//! * AI output is a hypothesis: it is never turned into a verified finding or applied automatically.

use crate::model::*;
use crate::redact;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AiSettings {
    /// offline | ollama | openai_compatible | anthropic
    pub provider: String,
    pub base_url: String,
    pub model: String,
    pub consent_remote: bool,
    pub max_tokens: u32,
    pub timeout_secs: u64,
}

impl Default for AiSettings {
    fn default() -> Self {
        AiSettings { provider: "offline".into(), base_url: String::new(), model: String::new(), consent_remote: false, max_tokens: 4096, timeout_secs: 90 }
    }
}

impl AiSettings {
    pub fn is_remote(&self) -> bool {
        matches!(self.provider.as_str(), "openai_compatible" | "anthropic") || (self.provider == "ollama" && !is_loopback(&self.effective_base_url()))
    }
    pub fn effective_base_url(&self) -> String {
        if !self.base_url.trim().is_empty() {
            return self.base_url.trim().trim_end_matches('/').to_string();
        }
        match self.provider.as_str() {
            "ollama" => "http://127.0.0.1:11434".into(),
            "anthropic" => "https://api.anthropic.com".into(),
            "openai_compatible" => "https://api.openai.com/v1".into(),
            _ => String::new(),
        }
    }
    pub fn effective_model(&self) -> String {
        if !self.model.trim().is_empty() {
            return self.model.trim().to_string();
        }
        match self.provider.as_str() {
            "anthropic" => "claude-opus-5-5".into(),
            "ollama" => "qwen2.5-coder:1.5b".into(),
            _ => String::new(),
        }
    }
    pub fn validate(&self) -> Result<()> {
        if !["offline", "ollama", "openai_compatible", "anthropic"].contains(&self.provider.as_str()) {
            bail!("unknown AI provider");
        }
        let url = self.effective_base_url();
        if self.provider != "offline" {
            if !(url.starts_with("https://") || (url.starts_with("http://") && is_loopback(&url))) {
                bail!("remote AI endpoints must use https:// (plain http is only allowed for localhost)");
            }
            if self.effective_model().is_empty() {
                bail!("a model name is required for this provider");
            }
        }
        if self.max_tokens == 0 || self.max_tokens > 64_000 {
            bail!("max_tokens must be between 1 and 64000");
        }
        Ok(())
    }
}

pub fn is_loopback(url: &str) -> bool {
    let host = url.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost" | "[" ) || url.contains("://[::1]")
}

#[derive(Debug, Clone, Serialize)]
pub struct AiRequest {
    pub system: String,
    pub prompt: String,
    pub max_tokens: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiResponse {
    pub text: String,
    pub provider: String,
    pub model: String,
    pub remote: bool,
    pub label: String,
}

pub trait AiProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn is_remote(&self) -> bool;
    fn complete(&self, req: &AiRequest, key: Option<&str>) -> Result<AiResponse>;
}

pub const SYSTEM_PROMPT: &str = "You are LogMind's technical diagnostic assistant. You receive findings produced by deterministic analyzers (parsers, rules, log signatures) plus code/log excerpts. Explain the problem precisely, separate what the evidence proves from what you infer, propose a concrete fix with code when appropriate, and say how to verify it. Never claim something is verified unless the evidence says so. Mark every inference as a hypothesis. Be concise.";

/// Build the exact text that would be sent. Bounded and redacted.
pub fn build_prompt(r: &AnalysisResult, finding: Option<&Finding>, source_excerpt: Option<&str>, question: &str) -> String {
    let mut p = String::new();
    p.push_str(&format!("Analysis: {} ({} files, {} findings)\n", r.title, r.files.len(), r.findings.len()));
    if let Some(f) = finding {
        p.push_str(&format!("\n## Finding {} [{}] severity={} confidence={} role={:?}\nRule: {}\nLocation: {}:{}:{}\nExplanation: {}\nDirect cause: {}\nRoot cause (engine): {}\n", f.id, f.title, f.severity.as_str(), format!("{:?}", f.confidence).to_lowercase(), f.role, f.rule_id, f.file, f.line, f.column, f.explanation, f.direct_cause, f.root_cause));
        for e in f.evidence.iter().take(15) {
            p.push_str(&format!("Evidence ({}): {}\n", e.kind, e.text));
        }
        if let Some(c) = r.chains.iter().find(|c| Some(&c.id) == f.chain_id.as_ref()) {
            p.push_str(&format!("Root-cause chain {} ({:?} confidence): {}\n", c.id, c.confidence, c.reasoning.join(" | ")));
        }
        if !f.code_context.is_empty() {
            p.push_str(&format!("\nContext:\n```\n{}\n```\n", f.code_context.chars().take(4000).collect::<String>()));
        }
    } else {
        p.push_str("\nTop findings:\n");
        for f in r.findings.iter().filter(|f| f.severity >= Severity::Medium).take(20) {
            p.push_str(&format!("- [{}] {} ({}:{}) role={:?}\n", f.severity.as_str(), f.title, f.file, f.line, f.role));
        }
        for c in r.chains.iter().take(5) {
            p.push_str(&format!("Chain {}: {}\n", c.id, c.title));
        }
    }
    if let Some(src) = source_excerpt {
        p.push_str(&format!("\nSource excerpt:\n```\n{}\n```\n", src.chars().take(6000).collect::<String>()));
    }
    p.push_str(&format!("\nQuestion: {}\n", question.chars().take(2000).collect::<String>()));
    redact::redact(&p)
}

// ───────────── Offline provider: deterministic, no model ─────────────

pub struct OfflineExplainer;

impl OfflineExplainer {
    pub fn explain(r: &AnalysisResult, f: Option<&Finding>) -> String {
        let Some(f) = f else {
            let mut s = format!("Offline summary (deterministic — no AI model was used).\n\n{} findings: {} critical, {} high, {} medium.\n", r.findings.len(), r.summary.critical, r.summary.high, r.summary.medium);
            for c in &r.chains {
                s.push_str(&format!("\n• {} ({} related findings, {:?} confidence)\n  {}\n", c.title, c.members.len(), c.confidence, c.reasoning.first().cloned().unwrap_or_default()));
            }
            if r.chains.is_empty() {
                s.push_str("\nNo causal chains were detected; findings appear independent.\n");
            }
            return s;
        };
        let mut s = format!("Offline explanation (deterministic — no AI model was used).\n\nWHAT: {}\nWHERE: {}:{}:{}\nWHY: {}\n", f.title, f.file, f.line, f.column, f.explanation);
        if !f.direct_cause.is_empty() {
            s.push_str(&format!("DIRECT CAUSE: {}\n", f.direct_cause));
        }
        if !f.root_cause.is_empty() {
            s.push_str(&format!("ROOT CAUSE: {}\n", f.root_cause));
        }
        if !f.impact.is_empty() {
            s.push_str(&format!("IF UNRESOLVED: {}\n", f.impact));
        }
        if !f.recommended_fix.is_empty() {
            s.push_str(&format!("FIX: {}\n", f.recommended_fix));
        }
        s.push_str(&format!("VERIFY: {}\nCONFIDENCE: {:?} (severity {}).\n", f.verification_method, f.confidence, f.severity.as_str()));
        if let Some(c) = r.chains.iter().find(|c| Some(&c.id) == f.chain_id.as_ref()) {
            s.push_str(&format!("\nCAUSAL CHAIN {}:\n", c.id));
            for x in &c.reasoning {
                s.push_str(&format!("  - {}\n", x));
            }
        }
        s
    }
}

// ───────────── HTTP providers ─────────────

fn agent(timeout: u64) -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(timeout)).user_agent(concat!("LogMind/", env!("CARGO_PKG_VERSION"))).build()
}

fn http_err(e: ureq::Error) -> anyhow::Error {
    match e {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            anyhow!("provider returned HTTP {}: {}", code, redact::redact(&body.chars().take(400).collect::<String>()))
        }
        ureq::Error::Transport(t) => anyhow!("network error: {}", t),
    }
}

pub struct HttpProvider {
    pub settings: AiSettings,
}

impl AiProvider for HttpProvider {
    fn id(&self) -> &'static str {
        match self.settings.provider.as_str() {
            "ollama" => "ollama",
            "anthropic" => "anthropic",
            _ => "openai_compatible",
        }
    }
    fn is_remote(&self) -> bool {
        self.settings.is_remote()
    }
    fn complete(&self, req: &AiRequest, key: Option<&str>) -> Result<AiResponse> {
        let s = &self.settings;
        let base = s.effective_base_url();
        let model = s.effective_model();
        let a = agent(s.timeout_secs);
        let text = match self.id() {
            "ollama" => {
                let body = serde_json::json!({"model": model, "stream": false, "messages": [{"role": "system", "content": req.system}, {"role": "user", "content": req.prompt}], "options": {"num_predict": req.max_tokens}});
                let v: serde_json::Value = a.post(&format!("{}/api/chat", base)).send_json(body).map_err(http_err)?.into_json()?;
                v["message"]["content"].as_str().unwrap_or("").to_string()
            }
            "anthropic" => {
                let key = key.ok_or_else(|| anyhow!("no API key stored for this provider"))?;
                let body = serde_json::json!({"model": model, "max_tokens": req.max_tokens, "system": req.system, "messages": [{"role": "user", "content": req.prompt}]});
                let v: serde_json::Value = a.post(&format!("{}/v1/messages", base)).set("x-api-key", key).set("anthropic-version", "2026-10-21").set("content-type", "application/json").send_json(body).map_err(http_err)?.into_json()?;
                if v["stop_reason"] == "refusal" {
                    bail!("the provider declined this request (stop_reason=refusal)");
                }
                v["content"].as_array().map(|blocks| blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join("\n")).unwrap_or_default()
            }
            _ => {
                let mut r = a.post(&format!("{}/chat/completions", base));
                if let Some(k) = key {
                    r = r.set("Authorization", &format!("Bearer {}", k));
                }
                let body = serde_json::json!({"model": model, "max_tokens": req.max_tokens, "messages": [{"role": "system", "content": req.system}, {"role": "user", "content": req.prompt}]});
                let v: serde_json::Value = r.send_json(body).map_err(http_err)?.into_json()?;
                v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string()
            }
        };
        if text.trim().is_empty() {
            bail!("the provider returned an empty response");
        }
        Ok(AiResponse { text, provider: self.id().into(), model, remote: self.is_remote(), label: "AI hypothesis — not verified by LogMind".into() })
    }
}

// ───────────── Consent: single-use preview tokens ─────────────

pub struct PendingSend {
    pub payload: String,
    pub created: Instant,
    pub settings_fingerprint: String,
}

#[derive(Default)]
pub struct ConsentGate {
    pending: Mutex<HashMap<String, PendingSend>>,
}

impl ConsentGate {
    pub fn issue(&self, payload: String, settings: &AiSettings) -> String {
        use rand::Rng;
        let token: String = (0..32).map(|_| format!("{:02x}", rand::thread_rng().gen::<u8>())).collect();
        let mut p = self.pending.lock().unwrap();
        p.retain(|_, v| v.created.elapsed() < Duration::from_secs(300));
        p.insert(token.clone(), PendingSend { payload, created: Instant::now(), settings_fingerprint: fingerprint(settings) });
        token
    }
    /// Consume a token. Fails if unknown, expired (5 min), or provider settings changed since preview.
    pub fn take(&self, token: &str, settings: &AiSettings) -> Result<String> {
        let ps = self.pending.lock().unwrap().remove(token).ok_or_else(|| anyhow!("preview token is unknown or already used — preview the request again"))?;
        if ps.created.elapsed() > Duration::from_secs(300) {
            bail!("preview expired — preview the request again");
        }
        if ps.settings_fingerprint != fingerprint(settings) {
            bail!("AI settings changed after the preview — preview the request again");
        }
        Ok(ps.payload)
    }
}

fn fingerprint(s: &AiSettings) -> String {
    format!("{}|{}|{}|{}", s.provider, s.effective_base_url(), s.effective_model(), s.consent_remote)
}

/// Run a confirmed request. Remote providers require consent.
pub fn ask(settings: &AiSettings, payload: &str, key: Option<&str>) -> Result<AiResponse> {
    settings.validate()?;
    if settings.provider == "offline" {
        bail!("offline mode: use the deterministic explanation");
    }
    if settings.is_remote() && !settings.consent_remote {
        bail!("remote AI requires explicit consent in Settings → AI before any content is sent");
    }
    let p = HttpProvider { settings: settings.clone() };
    p.complete(&AiRequest { system: SYSTEM_PROMPT.into(), prompt: payload.to_string(), max_tokens: settings.max_tokens }, key)
}

// ───────────── API keys in the OS credential store ─────────────

const SERVICE: &str = "com.logmind.app";

pub fn set_key(provider: &str, key: &str) -> Result<()> {
    if key.trim().is_empty() || key.len() > 4096 {
        bail!("invalid key");
    }
    keyring::Entry::new(SERVICE, provider)?.set_password(key.trim())?;
    Ok(())
}
pub fn get_key(provider: &str) -> Option<String> {
    keyring::Entry::new(SERVICE, provider).ok()?.get_password().ok()
}
pub fn clear_key(provider: &str) -> Result<()> {
    match keyring::Entry::new(SERVICE, provider)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_classification_and_validation() {
        let mut s = AiSettings::default();
        assert!(!s.is_remote());
        s.provider = "ollama".into();
        assert!(!s.is_remote());
        s.validate().unwrap();
        s.base_url = "http://10.0.0.5:11434".into();
        assert!(s.is_remote());
        assert!(s.validate().is_err(), "plain http to non-loopback must be refused");
        s.provider = "anthropic".into();
        s.base_url.clear();
        assert!(s.is_remote());
        assert_eq!(s.effective_model(), "claude-opus-5-5");
    }
    #[test]
    fn consent_required_and_tokens_single_use() {
        let s = AiSettings { provider: "anthropic".into(), ..Default::default() };
        assert!(ask(&s, "x", Some("k")).unwrap_err().to_string().contains("consent"));
        let g = ConsentGate::default();
        let t = g.issue("payload".into(), &s);
        assert_eq!(g.take(&t, &s).unwrap(), "payload");
        assert!(g.take(&t, &s).is_err());
        let t = g.issue("p".into(), &s);
        let mut s2 = s.clone();
        s2.model = "other".into();
        assert!(g.take(&t, &s2).is_err());
    }
    #[test]
    fn prompt_is_redacted() {
        let r = AnalysisResult { model_version: 1, engine_version: "t".into(), id: "a".into(), title: "t".into(), created_at: 0, duration_ms: 0, roots: vec![], files: vec![], findings: vec![], chains: vec![], summary: Default::default(), notices: vec![] };
        let p = build_prompt(&r, None, Some("api_key = \"sk-ant-abcdefghijklmnopqrstuvwxyz0123456789\""), "why?");
        assert!(!p.contains("abcdefghijklmnopqrstuvwxyz0123456789"));
    }
}
