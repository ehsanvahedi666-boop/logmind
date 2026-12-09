# LogMind — Roadmap, Test Strategy, Windows Packaging, Milestones

## 1. Environment inspection (Phase 0, performed 2026-12-08)

| Tool | Available | Notes |
|---|---|---|
| Linux x86_64 container, 4 cores, 15 GB RAM | yes | development host |
| Rust 1.97 / cargo | yes | + `x86_64-pc-windows-gnu` target added |
| Node 22 / npm | yes | used only for dev tooling (Tauri CLI, Playwright); not needed by end users |
| WebKitGTK 4.1 dev libs | installed via apt | for Linux build of Tauri |
| NSIS 3.09, mingw-w64 | installed via apt | Windows cross-compilation + installer |
| Chromium + Playwright | preinstalled | browser E2E |
| Xvfb | installed | Linux GUI smoke test |
| **Windows host** | **no** | Windows install/run/acceptance cannot be executed here → reported NOT RUN |

## 2. Roadmap / milestones

| M | Content | Acceptance |
|---|---|---|
| M1 | Docs, workspace, core model, detection, input | unit tests for detection & input pass |
| M2 | Analyzers: structured, manifests, code (15 grammars), security, logs, docs | per-analyzer fixtures pass |
| M3 | Project correlation + RCA + knowledge base | AC-3 |
| M4 | Remediation, verification, storage, reports (AI layer removed in 0.2.0) | AC-4, report tests |
| M5 | Service API, CLI, dev bridge; Tauri shell | API integration tests |
| M6 | Frontend: design system + all screens | E2E suite (AC-5) |
| M7 | Security & performance pass, dataset metrics | security tests, perf report |
| M8 | Linux build smoke, Windows cross-build + NSIS, SHA-256 manifest, Persian docs | AC-6, AC-7 |

## 3. Test strategy

| Type | Where | How |
|---|---|---|
| Unit | `crates/logmind-core/src/**` `#[cfg(test)]` | per function/analyzer |
| Integration | `crates/logmind-core/tests/*.rs` | engine end-to-end over `testdata/` |
| Regression / dataset | `tests/dataset/` + `crates/logmind-core/tests/dataset.rs` | each fixture has `expect.json` (rule ids + lines that MUST appear and MUST NOT appear); computes TP/FP/FN, fails on any mismatch, prints the table |
| Negative / boundary | integration | empty file, 1-byte file, 64 MiB+1, deep nesting, invalid UTF-8, UTF-16, CRLF, binary, symlinks, path traversal |
| Security | `tests/security.rs` | no process spawning in core, path allow-list, redaction, bridge token, CSP present |
| Performance | `cargo run --release -p logmind-cli -- bench` | timings and peak RSS on generated large inputs |
| Offline | test run under `unshare -n` (no network namespace) | whole suite |
| E2E | `tests/e2e/*.spec.mjs` Playwright | real UI + real backend via dev bridge |
| GUI smoke | `scripts/smoke-linux.sh` | launches release binary under Xvfb, checks it stays alive and the window is created |
| Windows acceptance / installer | `docs/08-WINDOWS-ACCEPTANCE.md` checklist | **requires Windows** |

Result states used everywhere: PASS, FAIL, SKIP, NOT RUN, NOT VERIFIED.

## 4. Windows packaging strategy

- Build: `cargo tauri build --target x86_64-pc-windows-gnu --bundles nsis` cross-compiled from Linux (mingw-w64 linker; tree-sitter C grammars compiled with `x86_64-w64-mingw32-gcc`; SQLite bundled; rustls instead of OpenSSL/schannel to avoid DLLs).
- Installer: NSIS, `installMode: currentUser` (no admin needed, writes to `%LOCALAPPDATA%\Programs\LogMind`), Start-menu entry, desktop shortcut, uninstaller registered in "Apps & features", app data in `%APPDATA%\com.logmind.app` (kept on uninstall unless the user ticks "delete app data").
- WebView2: Windows 10 21H2+ and Windows 11 ship WebView2. *Online installer* = `downloadBootstrapper` (fetches Evergreen bootstrapper only if WebView2 is missing). *Offline installer* = `offlineInstaller` mode, embeds the ~127 MB Evergreen standalone installer — requires downloading that file from Microsoft at build time; produced only if the build host can reach Microsoft's CDN (see release notes for what was actually produced).
- Versioning: SemVer in `tauri.conf.json` + `Cargo.toml`; NSIS detects an installed version and upgrades in place (same identifier). Downgrade warns.
- Repair: re-running the same installer reinstalls binaries over the existing ones; user data untouched.
- Signing: not signed in this build (no certificate) → SmartScreen will warn; documented in known issues.
