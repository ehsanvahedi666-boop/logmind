//! LogMind diagnostic engine.
//!
//! Pipeline: `input` → `detect` → `analyzers` → `project` (cross-file correlation) → `rca`
//! → `remediation` / `report` / `storage`. `ai` is an optional explanation layer.

pub mod analyzers;
pub mod detect;
pub mod input;
pub mod knowledge;
pub mod model;
pub mod redact;

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub mod ai;
pub mod engine;
pub mod pdf;
pub mod project;
pub mod rca;
pub mod remediation;
pub mod report;
pub mod service;
pub mod storage;
