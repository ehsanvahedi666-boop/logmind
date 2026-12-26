# LogMind — Technical Architecture

## 1. Technology selection

| Concern | Choice | Justification | Rejected alternatives |
|---|---|---|---|
| Desktop shell | **Tauri 2** | Uses the OS WebView (WebView2 on Windows) → ~10–20 MB installer and low idle RAM on a 4 GB machine; Rust backend; capability-based IPC permissions | Electron (bundles Chromium, 150 MB+, ~150 MB idle RAM) |
| Backend / engine | **Rust** (workspace crate `logmind-core`) | Memory safety for parsing untrusted input, no GC pauses, single static binary, easy to unit test without the GUI | Python sidecar (needs bundled interpreter, process lifecycle, slower start) |
| Parsers | **tree-sitter** grammars compiled into the binary | Real incremental parsers for 15 languages with exact error positions, error recovery (reports *all* syntax errors), no external toolchain on the user's machine | Shelling out to compilers/linters (not installed on ordinary Windows machines, and executes tools on untrusted input) |
| Structured formats | `serde_json`, `yaml-rust2`, `toml`, `quick-xml`, `csv`, custom INI/.env parsers | Mature, positional errors | — |
| Persistence | **SQLite** via `rusqlite` (bundled) | Zero-admin, single file, transactional; bundled build avoids DLL issues on Windows | JSON files (no querying/retention), embedded KV (no SQL) |
| Diff | `similar` | Myers/Patience diff, unified output | — |
| Frontend | **Vanilla ES modules + CSS custom properties**, no bundler, no framework | Nothing to download at runtime, tiny memory footprint, no supply-chain surface from 1,000 npm packages, CSP `script-src 'self'` | React/Vue (unneeded weight for this UI size) |
| Fonts | Inter, JetBrains Mono, Vazirmatn (OFL) bundled as WOFF2 | Offline, correct Persian shaping | CDN fonts (violates offline rule) |
| E2E testing | Playwright (Chromium) against the real backend through a localhost dev bridge (`logmind serve-dev`) | WebDriver for WebKitGTK is fragile in CI; the bridge exercises the same `Service::call` dispatcher that the Tauri command uses | — |

## 2. System overview

```
┌──────────────────────────── Tauri process ────────────────────────────┐
│  WebView (ui/)                      Rust (src-tauri)                   │
│  ┌──────────────┐  invoke("api",    ┌───────────────────────────────┐  │
│  │ views/*.js   │──{method,params})─▶ api command → Service::call    │  │
│  │ store.js     │◀── JSON result ───│  (method allow-list, v1.*)     │  │
│  │ i18n (en/fa) │                   └───────────┬───────────────────┘  │
│  └──────────────┘                               │                      │
│                              ┌──────────────────▼──────────────────┐   │
│                              │            logmind-core             │   │
│                              │ input → detect → analyzers (rayon)  │   │
│                              │   → project correlation → RCA       │   │
│                              │   → remediation / verify            │   │
│                              │   → report      → storage (SQLite)  │   │
│                              │   → ai (provider trait, redaction)  │   │
│                              └─────────────────────────────────────┘   │
└───────────────────────────────────────────────────────────────────────┘
```

## 3. Module breakdown (`crates/logmind-core/src`)

| Module | Responsibility | Key interface |
|---|---|---|
| `model` | Standard finding model, analysis result, enums | `Finding`, `AnalysisResult`, `Severity`, `Confidence`, `Role` |
| `detect` | File kind detection, binary detection, decoding (UTF-8/UTF-16 BOM/Latin-1 fallback) | `detect(path, bytes) -> FileKind` |
| `input` | Path validation, canonicalisation, folder walk with ignore rules and limits | `collect(paths, &Limits) -> Vec<InputFile>` |
| `analyzers::*` | One analyzer per format family | `trait Analyzer { id(); supports(kind); analyze(&SourceFile) -> Vec<Finding> }` |
| `analyzers::code` | tree-sitter syntax errors for 15 languages + Python/JS semantic rules | |
| `analyzers::security` | Cross-language security rules and secret detection | |
| `analyzers::log` | Streaming log parsing, stack traces, clustering, signatures | |
| `analyzers::structured` | JSON/YAML/TOML/XML/INI/CSV/.env | |
| `analyzers::manifest` | Dependency manifests | |
| `analyzers::document` | Markdown, DOCX/XLSX text extraction, PDF identification | |
| `knowledge` | Failure-signature knowledge base (pattern → cause, impact, fix, cascades) | `match_signatures(text)` |
| `project` | Cross-file correlation: import resolution, stack frame → source linking | `correlate(&mut AnalysisResult, &files)` |
| `rca` | Evidence graph and role classification | `investigate(&mut AnalysisResult)` |
| `remediation` | Fix proposals, diff, apply with backup, undo, verification | `preview`, `apply`, `undo`, `verify` |
| `report` / `pdf` | HTML/JSON/TXT/PDF export with redaction | `render(&AnalysisResult, Format, &Options)` |
| `storage` | SQLite schema, migrations, history, settings, retention | `Store` |
| `wincodes` | Windows knowledge base: NTSTATUS, HRESULT, stop codes, events, MSI, Windows Update, IIS, SQL Server, runtime messages | `find(text)`, `get(id)` |
| `analyzers::json_doctor` | Error-tolerant JSON scanner: every problem in one pass with exact edits; dialects | `diagnose(text)` |
| `analyzers::eventlog` | Event Viewer CSV/text/XML, wevtutil, Get-WinEvent, IIS W3C | `EventLogAnalyzer` |
| `analyzers::hygiene` | Encoding, line endings, invisible/bidi characters, Windows file names | `HygieneAnalyzer` |
| `analyzers::winfiles` | .reg, .bat/.cmd, web.config, XML entities, YAML type traps, .evtx/.dmp guidance | `WinFilesAnalyzer` |
| `timeparse` | Timestamps of every common log format → milliseconds since the epoch; midnight/year roll-over for clock-only formats | `find(line, year) -> Option<Stamp>`, `Clock` |
| `drain` | Log template mining (Drain fixed-depth tree, He et al., ICWS 2017) with LogMind's safe-merge rule and signature partitions | `Drain::add(key, masked) -> template id` |
| `stats` | Nearest-rank percentiles, modified z-score (Iglewicz & Hoaglin), error-burst detection | `percentile`, `modified_z`, `detect_burst` |
| `redact` | Secret masking used by findings and reports | `redact(text)` |
| `service` | Versioned JSON API (`v1.*`) shared by Tauri and dev bridge | `Service::call(method, params)` |
| `engine` | Orchestration, progress, cancellation, concurrency limit | `Engine::run(job)` |

Adding a language = add grammar crate + one entry in `analyzers/code/languages.rs`. Adding a format =
implement `Analyzer` and register it in `analyzers::registry()`. 

## 4. Internal API (v1)

All calls: `invoke("api", { method: "v1.<name>", params: {...} })` → `{ ok: true, data }` or `{ ok:false, error:{code,message} }`.

`v1.analyze_paths {paths[]}` · `v1.analyze_text {name, text, kind?}` · `v1.job_status {job_id}` ·
`v1.job_cancel {job_id}` · `v1.get_analysis {id}` · `v1.read_source {analysis_id, file}` ·
`v1.fix_preview {analysis_id, finding_id}` · `v1.fix_apply {analysis_id, finding_id, expected_sha256}` ·
`v1.fix_reject` · `v1.fix_undo {fix_id}` · `v1.verify {analysis_id, finding_id}` ·
`v1.history_list` · `v1.history_delete {id}` · `v1.history_purge` · `v1.report_render {id, format, options}` ·
`v1.report_save {id, format, path, options}` · `v1.settings_get` · `v1.settings_set` · `v1.ai_status` ·
`v1.ai_preview {analysis_id, finding_id?, question}` · `v1.ai_ask {preview_token}` · `v1.ai_set_key` ·
`v1.ai_clear_key` · `v1.system_info` · `v1.support_matrix`.

Unknown methods are rejected. Each handler validates its params with typed deserialisation
(`serde(deny_unknown_fields)`).

## 5. Data model (SQLite, `schema_version` table, forward migrations)

```
analyses(id TEXT PK, created_at INT, title TEXT, input_summary TEXT, file_count INT,
         finding_count INT, max_severity TEXT, duration_ms INT, result_json TEXT)  -- result_json may exclude code_context
fixes(id TEXT PK, analysis_id TEXT, finding_id TEXT, file TEXT, backup_path TEXT,
      original_sha256 TEXT, new_sha256 TEXT, status TEXT, created_at INT)
settings(key TEXT PK, value TEXT)
```
Findings are stored inside `result_json` (the unit of history is an analysis; findings are always read in that context).
`ON DELETE` of an analysis deletes its fixes rows; backups for *undone or rejected* fixes are deleted; backups of applied fixes are kept until the analysis is deleted (needed for undo).

## 6. Security architecture

Threat model: the *input files are hostile* (crafted to crash parsers, exfiltrate data, or trick the user); the WebView content is trusted only as far as our own bundled code (no remote content is ever loaded).

| Control | Implementation |
|---|---|
| No execution | Analyzers parse bytes; no `Command::new` on user input anywhere in `logmind-core` (enforced by a test that greps the crate) |
| Path traversal | Inputs canonicalised; `read_source`/`fix_*` only accept files that are part of the analysis' recorded file set; symlinks are not followed during folder walk |
| Resource exhaustion | 64 MiB per-file cap, 20k files per import, 2,000 findings/file, recursion caps in XML/JSON nesting check, bounded thread pool, tree-sitter parse timeout |
| Binary | Never decoded as text |
| IPC | One command, method allow-list, typed params, Tauri capability file grants only `core:default`, `dialog` open/save; CSP `default-src 'self'`; no `shell` plugin |
| Writes | Only via `fix_apply` after preview; content hash must match the preview (TOCTOU guard); write to temp file in same dir + atomic rename; backup in app-data `backups/` with SHA-256 |
| Secrets | Detected secrets are masked in findings at creation time; reports pass through `redact` |
| Network | No network code: the core links no HTTP/TLS crate (`cargo tree -p logmind-core` shows none); the UI CSP allows only `self` and Tauri IPC |
| Localhost | Dev bridge binds `127.0.0.1`, random 256-bit token per run, refuses missing/invalid `Authorization`; not shipped in the installer |
| Errors | Errors returned to UI contain no stack traces or absolute paths outside the analysis set |
| Supply chain | `Cargo.lock` committed, `cargo audit` in CI, no runtime npm dependencies, SHA-256 manifest of release artifacts |

## 7. Diagnosis without AI (0.2.0)

The AI layer was removed. Explanations, causes and fix steps come from three deterministic sources: the analyzers' own rules, the failure-signature table (`knowledge.rs`, used by root-cause analysis) and the Windows knowledge base (`wincodes.rs`). Each `Finding` carries `fix_steps` (numbered instructions shown in the inspector) and, when safe, a `FixProposal` with exact byte edits and an optional `output_encoding` (encoding-only fixes such as UTF-16 → UTF-8). Fix previews re-encode the patched text in the file's original encoding unless the fix converts it, and verification re-analyses the exact bytes that will be written.

## 7a. Log and root-cause algorithms (0.3.0)

1. **Common clock.** Every log line's timestamp is converted to milliseconds since the epoch (`timeparse`). Offsets (`+02:00`, `-0430`, `Z`) are applied; times without a zone are taken as written. Stamps without a date (`10:00:00`) or a year (syslog) are marked *imprecise*: they are only compared within their own file, and a per-file `Clock` handles midnight and New Year roll-over.
2. **Template mining.** Messages are masked (numbers, ids, IPs, quoted values) and grouped with the Drain algorithm (prefix depth 2, similarity 0.5, wildcards count half). Two LogMind rules keep distinct failures apart: templates are partitioned by the matched failure signatures and Windows codes, and a position only becomes `<*>` when the differing tokens look like values or follow a slot word (`user alice`, `host db1`, `key=`). "Failed to open file" and "Failed to parse file" therefore stay separate, while "Login failed for user alice/bob" merge. The values seen at each wildcard are kept as evidence.
3. **Error bursts.** Error events per minute (wider buckets for long logs, ≤ 20 000 buckets, empty minutes count as zero) are scored with the modified z-score `0.6745·(x − median)/MAD`, falling back to the mean absolute deviation when MAD = 0. A burst needs z > 3.5, ≥ 5 errors in the peak bucket and ≥ 10 in the window; the first error in the window is reported as the likely trigger and linked.
4. **Latency.** Nearest-rank p50/p95/p99 overall and per operation (message template without the duration); the five slowest operations are listed.
5. **Root-cause scoring.** For every effect, each earlier finding whose signature can cause it is scored `prior × (0.4 + 0.6·e^(−gap/5 min)) × specificity`: prior 1.0 for root-type, 0.7 intermediate, 0.4 symptom signatures; gap = time from the cause's last occurrence to the effect's first (0 while the cause is still happening); specificity 0.5 for unclassified errors. Links with a gap over 60 minutes are not made. With precise times this works across files (a database log and an application log). The best-scoring cause is linked, and the reasoning states the gap and the score; chains open with the incident timeline.

## 8. Concurrency and lifecycle

Analysis runs on a worker thread; files are analysed with a rayon pool sized `min(cores-1, 3)` (i5-3470 → 3). Progress is polled by the UI (`job_status`, 250 ms) — simpler and more robust than event streaming. Cancellation is a shared `AtomicBool` checked between files and between log chunks. On window close, running jobs are cancelled and the SQLite connection is closed cleanly.
