# 07 — Security audit

Scope: LogMind 0.1.0 (engine, desktop shell, UI, development bridge, installers). This is a self-audit by the development team, not an external penetration test.

## 1. Assets and threats

| Asset | Threat |
|---|---|
| User source code, logs, configuration | Disclosure (network, reports, history), modification without consent |
| Secrets inside analyzed files | Leakage through the UI, reports, AI prompts, history database |
| User's file system | Writes outside the approved file, overwriting inputs, execution of analyzed content |
| AI API keys | Disclosure (database, logs, UI) |

Attacker models:

- a malicious **input file** (crafted to exploit parsers, or to trick the user);
- a malicious **local process or web page** trying to reach LogMind's endpoints;
- a **network observer**.

## 2. Controls and evidence

| # | Control | Implementation | Evidence |
|---|---|---|---|
| S1 | Uploaded/analyzed files are never executed | No process spawning exists in the product code | `robustness::no_process_execution_anywhere_in_the_product_code` scans the core, CLI and desktop sources for `Command::new`, `std::process::Command`, `exec` and `ShellExecute`: PASS |
| S2 | Binary input is never decoded | Magic-byte and NUL detection; binary kinds are identified only | `binary_input_is_identified_not_decoded` |
| S3 | Parser denial of service | Size cap: 64 MiB per file, 8 MiB for syntax trees. Parse budget: 5 s. Depth limits for JSON (128, serde_json recursion limit) and XML (512). Findings capped at 2,000 per file. Zip limits on DOCX/XLSX (entry size and ratio) | `pathological_inputs_finish_quickly`, `zip_bomb_docx_is_bounded`, `oversized_paste_is_rejected` |
| S4 | XXE | quick-xml does not resolve entities; any `<!ENTITY` is reported as a warning | `robustness::xml_entities_are_reported_and_never_expanded` |
| S5 | Path traversal / link escape | Directory walking does not follow symlinks; ignored directories (`.git`, `node_modules`, …); `read_source` serves only files that belong to the analysis | `symlinks_are_not_followed_out_of_the_project`; `service::tests` checks that `read_source` for `../../etc/passwd` fails; E2E test 1 checks the bridge static server |
| S6 | Writes only with consent | A fix needs a server-side preview and an `expected_sha256` that matches the reviewed preview (TOCTOU guard). Before writing: verified backup, then atomic temp-file + rename. Undo is refused if the file changed after apply. Pasted input can never be written. Reports refuse to overwrite an analyzed input | `service::tests`, E2E tests 7, 8 and 12 |
| S7 | Secret leakage | Secret values are masked when the finding is created. The UI text and the AI prompts pass through `redact()`, and private-key blocks are removed. Reports strip absolute paths | `secrets_never_appear_in_findings_or_reports` (all 4 report formats), E2E test 11 (no absolute paths) |
| S8 | No silent network | The engine has no network code outside `ai/`. Remote providers require three things: (a) a provider configured; (b) `consent_remote = true` in Settings; (c) for every request, a preview of the exact redacted payload and a single-use token (5 min) bound to a fingerprint of the settings. https is required except for loopback | `ai::tests` (consent gate, token reuse, settings change invalidates the token, http refused for non-loopback) |
| S9 | API keys | Stored in the OS credential store (`keyring`: Windows Credential Manager / Secret Service / Keychain), never in SQLite or in `settings_get` output; `ai_status` exposes only `has_key` | code review; `service.rs` |
| S10 | IPC surface | One Tauri command, `api`. The `v1.` prefix is checked. Each method is matched explicitly and its parameters use `deny_unknown_fields`. Tauri capabilities: `core:default` plus the dialog open/save/message/ask permissions only — no fs, shell or http plugins | `service::tests` (unknown method, unknown field), `src-tauri/capabilities/default.json` |
| S11 | WebView hardening | Strict CSP (`default-src 'self'`, no remote scripts, no `eval`), `freezePrototype`. All UI text is set through text nodes. The one `innerHTML` use is the static icon table. Report previews render in a `sandbox=""` iframe, and the HTML report carries its own CSP `default-src 'none'` | `tauri.conf.json`, `ui/js/dom.js`, `report.rs` |
| S12 | Development bridge | Opt-in command (`serve-dev`) for testing only. It binds `127.0.0.1` only, with a random 256-bit token per run, constant-time comparison, `Bearer` auth on `/api`, and static files served only from the UI directory through `safe_join`. It is not part of the installed product's UI | E2E test 1, `cli::tests::safe_join_blocks_traversal` |
| S13 | Offline / telemetry | No telemetry code; fonts bundled; no CDN | `11-OFFLINE-VERIFICATION.md` |
| S14 | History privacy | "Store code context" can be switched off; retention in days; per-entry delete; purge with typed confirmation followed by VACUUM | E2E test 13, `storage` tests |

## 3. Residual risks (accepted, documented)

1. **Trust in the WebView.** A compromise of the UI layer (no known path, because all content is local and the CSP is strict) could call `analyze_paths` on any path the user can read and view its redacted text. This is inherent to an analysis tool that reads arbitrary user-chosen files.
2. **Unsigned installer.** SmartScreen will warn, and the user cannot verify the publisher. Mitigation: publish SHA-256 sums (`release/SHA256SUMS`). Code signing requires a certificate, which is a paid external service and needs owner approval.
3. **WebView2 bootstrapper.** The online installer downloads WebView2 from Microsoft when it is missing; this is the only network access during installation. The offline installer variant is not built in this environment (§ Windows acceptance).
4. **Remote AI.** After the user confirms, the redacted excerpt goes to the chosen provider. Redaction is pattern-based and may miss unusual secret formats. The preview dialog shows the exact text so the user can decide.
5. **Secret detection is heuristic.** There are known gaps: base64-encoded or split secrets, and high-entropy values under generic key names.
6. **Dependency audit.** `cargo audit` and `npm audit` were not run: their advisory databases need network access to hosts this environment does not allow. Status: **NOT RUN**. The CI pipeline is the place to add them.
