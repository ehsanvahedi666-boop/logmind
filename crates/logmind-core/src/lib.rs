//! LogMind diagnostic engine.
//!
//! Pipeline: `input` → `detect` → `analyzers` → `project` (cross-file correlation) → `rca`
//! → `remediation` / `report` / `storage`.

pub mod analyzers;
pub mod detect;
pub mod drain;
pub mod input;
pub mod knowledge;
pub mod model;
pub mod redact;
pub mod wincodes;

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub mod engine;
pub mod pdf;
pub mod project;
pub mod rca;
pub mod remediation;
pub mod report;
pub mod service;
pub mod stats;
pub mod storage;
pub mod timeparse;
