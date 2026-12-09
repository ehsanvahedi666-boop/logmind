# LogMind — Product Requirements Document

Version: 0.1 (initial release) · Status: implemented as described in `docs/09-RELEASE-NOTES.md`

## 1. Problem

Engineers lose time on three things when something breaks: locating the exact faulty line, telling
the *first* failure apart from the dozens of errors it triggers, and deciding which fix is
safe. Existing tools are either single-language linters, log viewers without reasoning, or chatbots
that guess without evidence and upload private code.

## 2. Product statement

LogMind is an offline-first desktop diagnostic workbench. It ingests technical files (source code,
logs, configuration, manifests, structured data, whole project folders), runs deterministic
analyzers, correlates the results into causal chains, separates root causes from symptoms, proposes
reviewable fixes, applies them only with approval (with backup and undo), and re-verifies the
result. Since 0.2.0 there is no AI layer: every explanation comes from parsers, rules and documented knowledge bases.

## 3. Target users

| Persona | Need |
|---|---|
| Application developer | Find syntax/semantic/security issues across a mixed-language project |
| SRE / support engineer | Turn a 50k-line log into "this is the first failure, these 400 lines are fallout" |
| DevOps engineer | Validate YAML/TOML/JSON/INI/.env/manifests before deploy |
| Persian-speaking engineer | Full UI in Persian with correct RTL layout |

## 4. Scope of v0.1 (in)

1. Universal input: drag & drop, file picker (multi), folder/project import, paste text/code, typed path.
2. File identification by magic bytes + extension + content sniffing; binary files never decoded as text; nothing is executed.
3. Language analyzers (tree-sitter parsers, compiled in): Python, JavaScript, TypeScript/TSX, HTML, CSS, PHP, Java, C, C++, C#, Rust, Go, Bash, SQL, PowerShell — real syntax-error detection with exact positions; deeper semantic rules for Python and JavaScript/TypeScript; cross-language security rules.
4. Structured data / config analyzers: JSON, XML, YAML, TOML, INI, CSV, `.env`, plus manifests (`package.json`, `requirements.txt`, `Cargo.toml`, `composer.json`, `go.mod`).
5. Log analyzer: format/level/timestamp detection, stack-trace extraction (Python, Java/JVM, .NET, JavaScript/Node, Rust, Go), message-template clustering, knowledge base of failure signatures, cascade detection.
6. Root cause engine: evidence graph, role classification (root cause / primary / secondary / symptom / independent), chains, confidence.
7. Multi-file project analysis: unresolved relative imports, log stack frames linked to project source, dependency issues.
8. Remediation: deterministic fixes with diff, side-effect notes, approval, backup, atomic write, undo, re-verification and regression check.
9. (Removed in 0.2.0.) The optional AI layer was removed at the owner's request; diagnosis is entirely deterministic. In its place: an expanded Windows knowledge base (exception codes, HRESULT, stop codes, events, MSI, Windows Update, IIS, SQL Server) and dedicated analyzers for Event Viewer exports, IIS logs, .reg/.bat files, web.config, text encodings and invisible characters.
10. Reports: HTML, JSON, TXT, PDF; redaction of secrets; optional omission of code context.
11. History: SQLite, per-analysis delete, purge all, retention days, "do not store code context" option.
12. UI: dark/light themes, English (LTR) and Persian (RTL), all screens listed in §6.
13. Windows packaging: NSIS installer (per-user, Start menu + desktop shortcut, uninstaller), WebView2 handling.

## 5. Out of scope for v0.1 (explicitly)

- Executing user code or tests (dynamic analysis). The verification system re-runs *static* analysis only.
- Type checking at compiler level (e.g. full TypeScript type inference, Java type resolution).
- PDF/DOCX/XLSX content analysis (identified; DOCX/XLSX text is extracted for secret scanning only — see support matrix).
- Auto-updates (strategy documented, not implemented; the app contains no network code).

## 6. Screens

Welcome/first launch · Dashboard · Analysis workspace (input, file explorer, viewer, findings, evidence/explanation/root-cause/fix panels) · Code viewer · Log viewer · Findings explorer · Finding details · Root-cause investigation · Fix review · Diff viewer · History · Report viewer · Settings · About & system diagnostics.

## 7. Functional requirements (abridged, each traced to tests in `docs/06-TEST-REPORT.md`)

- FR-1 Every finding carries the standard model (§8).
- FR-2 Severity ∈ {critical, high, medium, low, info}; confidence ∈ {verified, high, medium, low}; independent fields.
- FR-3 (Removed in 0.2.0: there is no AI source.)
- FR-4 The app never writes a user file without an explicit approve action; a backup is created first; undo restores byte-identical content (SHA-256 checked).
- FR-5 No network I/O unless a remote provider is configured *and* consent given *and* the user confirms the send preview.
- FR-6 Files > 64 MiB are refused; logs are processed in streaming mode with bounded memory; per-file findings are capped (2,000) with a visible "truncated" notice.
- FR-7 Binary detection: NUL bytes / high non-text ratio / known magic → never decoded.
- FR-8 UI direction switches fully (`dir=rtl`) for Persian, including panels, icons that imply direction, and the diff viewer (code stays LTR).

## 8. Standard finding model

`id, rule_id, analyzer, category, severity, confidence, title, file, line, column, end_line, end_column, code_context, evidence[], explanation, direct_cause, root_cause, impact, recommended_fix, fix (optional machine-applicable edit), verification_method, verification_status, role, related[], source`.

## 9. Acceptance criteria (release gate)

| ID | Criterion |
|---|---|
| AC-1 | `cargo test --workspace` passes; dataset regression suite reports 0 unexpected false positives/negatives on the labelled set |
| AC-2 | Each language in §4.3 detects a syntax error at the correct line in its fixture |
| AC-3 | Log fixture with DB outage → DB connection failure heads the causal chain (PRIMARY: first observed failure — the reason the DB is down is not in the evidence, so it is not claimed as a verified root cause); downstream HTTP 500s marked SYMPTOM |
| AC-4 | Fix apply → backup exists, file changed, finding gone on re-verify; undo restores original hash |
| AC-5 | Browser E2E suite drives the real UI against the real backend: analyze, filter, navigate, diff, approve, export, theme, RTL |
| AC-6 | Linux release build of the Tauri app launches (Xvfb smoke test) |
| AC-7 | Windows x64 NSIS installer is produced; its SHA-256 recorded. **Windows install/run verification requires a Windows host and is marked NOT RUN until performed** |
| AC-8 | Offline: full test suite runs with networking disabled for the process (no outbound sockets attempted) |
