# LogMind

An offline desktop diagnostic workbench for **source code, configuration, logs, stack traces and Windows error data**. LogMind:

- finds real problems with real parsers;
- links symptoms to their root cause;
- proposes fixes that you review in a diff before anything on disk changes.

- **Deterministic.** Every finding comes from a parser, a rule or a documented knowledge base, with an exact location, evidence, a severity, a *separate* confidence and step-by-step fix instructions. There is no AI component.
- **Windows-aware.** Event Viewer exports, IIS logs, NTSTATUS/HRESULT/stop codes, MSI and Windows Update errors, `.reg`/batch scripts, web.config, and the encoding/line-ending problems Windows tools create (UTF-16 from PowerShell, BOMs, legacy code pages).
- **Rigorous log engine.** One clock for every timestamp format, Drain template mining, statistical burst detection (modified z-score) and time-weighted root-cause scoring across files.
- **Private.** No telemetry and no network code at all: nothing you analyze leaves the computer.
- **English and Persian (RTL)**, dark and light themes.

Persian user guide: [`docs/fa/user-manual.md`](docs/fa/user-manual.md) · Installation: [`docs/fa/installation.md`](docs/fa/installation.md)

## Status (0.3.0)

| | |
|---|---|
| Linux desktop app (Tauri / WebKitGTK) | built; smoke-tested; `.deb` install/uninstall tested |
| Windows installer (NSIS, x64) | built natively in CI; automated install, launch and uninstall pass on Windows Server 2022; interactive Windows 10/11 checks pending (`docs/08-WINDOWS-ACCEPTANCE.md`) |
| Automated tests | see `docs/06-TEST-REPORT.md` |

## Repository layout

```
crates/logmind-core   engine: detection, analyzers, log engine, project correlation, RCA,
                      remediation, storage (SQLite), reports (HTML/PDF/JSON/TXT), Windows knowledge base, v1 API
crates/logmind-cli    `logmind` CLI: analyze, matrix, bench, serve-dev (test bridge)
src-tauri             desktop shell: a single IPC command `api` → Service::call
ui                    vanilla ES-module frontend, no bundler, fonts bundled
tests/dataset         labelled dataset (precision/recall gate)
tests/corpus          labelled Windows / broken-file corpus, also the fuzzing seed set
tests/e2e             Playwright end-to-end tests (real UI + real engine)
testdata              fixtures (demo project, DB-outage log)
docs                  PRD, architecture, design system, test/security/performance/offline reports
scripts               smoke tests, Windows acceptance, release manifest
```

## Build

Prerequisites:

- Rust (stable);
- Node 18+ (dev tooling only);
- on Linux: `libwebkit2gtk-4.1-dev librsvg2-dev libayatana-appindicator3-dev`.

Install the dev tooling (Tauri CLI):

```bash
npm ci
```

Build the CLI:

```bash
cargo build --release -p logmind-cli
```

Build the desktop app:

```bash
npx tauri build
```

On Windows this produces the NSIS installer. On Linux, `npx tauri build --bundles deb` produces the Debian package.

Cross-building the Windows installer from Linux needs `mingw-w64` and `nsis`:

```bash
rustup target add x86_64-pc-windows-gnu
```

```bash
npx tauri build --target x86_64-pc-windows-gnu --bundles nsis
```

## Test

Run all Rust suites (unit, dataset, robustness, scenarios, CLI):

```bash
cargo test --workspace --release
```

Run the browser E2E suite. It needs Playwright and Chromium:

```bash
npm run e2e
```

Run the desktop smoke test (needs Xvfb):

```bash
scripts/smoke-linux.sh
```

Run the Windows acceptance checks on Windows:

```bash
pwsh scripts/windows-acceptance.ps1
```

## CLI

```bash
logmind analyze ./my-project --format html --out report.html
```

`--format txt|json|html|pdf`:

```bash
logmind analyze app.log --fail-on high
```

The exit code is non-zero when a finding at or above the given severity exists.

Print the file support matrix:

```bash
logmind matrix
```

Run the throughput and memory benchmark:

```bash
logmind bench
```

## Documentation

`docs/01-PRD.md` · `02-ARCHITECTURE.md` · `03-DESIGN-SYSTEM.md` · `04-ROADMAP-TEST-PACKAGING.md` · `05-DEVELOPER-GUIDE.md` · `06-TEST-REPORT.md` · `07-SECURITY-AUDIT.md` · `08-WINDOWS-ACCEPTANCE.md` · `09-RELEASE-NOTES.md` · `10-PERFORMANCE-REPORT.md` · `11-OFFLINE-VERIFICATION.md` · `12-KNOWN-ISSUES.md`

## License

MIT. Bundled fonts are under the SIL Open Font License 1.1 (`ui/assets/fonts/`).
