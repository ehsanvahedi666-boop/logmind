# 06 — Test report

## 0.3.0 run (2026-12-26, Linux x86_64 container)

| Suite | Command | Tests | Result |
|---|---|---|---|
| Core unit tests (now incl. time engine, Drain template mining, robust statistics, RCA scoring, a differential test of the fast ISO parser against the regex on 200 000 generated strings) | `cargo test -p logmind-core --lib` | 104 | **PASS** 104/104 |
| Labelled datasets: `tests/dataset` (44 files) and the new Windows/broken-file corpus `tests/corpus` (19 files) | `cargo test -p logmind-core --test dataset -- --nocapture` | 2 | **PASS** — dataset TP 20 FP 0 FN 0; corpus TP 42 FP 0 FN 0 (precision and recall 1.000 on both) |
| Stress suite (new): every automatic fix in the corpora passes its own verification (32 rules); mutation fuzzing; random bytes under every extension; determinism across 1 and 3 threads; clean files stay clean; 5 000 random dates × 8 timestamp formats; 120 000-line log budget; 50 000-level nesting in 10 formats | `cargo test -p logmind-core --test stress` | 8 | **PASS** 8/8 |
| Heavy fuzzing, release build, 2 500 mutations per corpus file and seeds 1–5 (177 500 inputs per seed, 887 500 in all) plus seed 7 × 2 000 | `LM_FUZZ_SEED=n LM_FUZZ_ITERS=2500 cargo test --release -p logmind-core --test stress mutation` | — | **PASS** after the fixes below; slowest single input 342 ms |
| Throughput guard (new): 28 large valid and broken inputs, every analyzer ≤ 2 s in release | `cargo test --release -p logmind-core --test perf_probe` | 1 | **PASS** |
| Robustness, scenarios (new: cross-file incident with two time zones in `testdata/incident`), CLI | `cargo test --workspace` | 12 + 3 + 6 | **PASS** |
| Browser E2E (new: cross-file incident on the root-cause page — timeline and "400 ms after" link reasons) | `node tests/e2e/run.mjs` | 18 | **PASS** 18/18 |

| CI run 51959039903 (commit 736fe69), Linux job: tests, E2E 18/18, .deb build, desktop smoke under Xvfb | `.github/workflows/ci.yml` | — | **PASS** |
| CI run 51959039903, Windows job (Windows Server 2022 Datacenter): tests, NSIS build, silent install, launch + database creation (27.8 MB working set), Start-menu shortcut, silent uninstall | `.github/workflows/ci.yml` | — | **PASS** |

Not run for 0.3.0: the manual Windows 10/11 GUI checks (**NOT RUN**; the Windows CI job runs on Windows Server 2022). Installer from that run: `LogMind_0.3.0_x64-setup.exe`, SHA-256 `3d6237fa9f0719a5c52341fdb8168fe4135cc4d940c971e7a53246303009b36f`.

Defects found by the new tests and fixed in 0.3.0:

| Found by | Defect | Fix |
|---|---|---|
| mutation fuzzing | event-log detector panicked when byte 8 192 fell inside a multi-byte character | cut at a character boundary |
| mutation fuzzing | "repair all" on JSON failed ("overlapping edit") when an insertion and a replacement started at the same offset | edits are applied end-first with the range ordering fixed |
| mutation fuzzing | CSV rows of spaces reported as wrong field counts | whitespace-only rows ignored |
| mutation fuzzing | YAML errors at the end of a file pointed one line past the last line | clamped to the last line |
| mutation fuzzing | 9-digit epoch timestamps were not read | pattern widened, range starts at 2000 |
| nesting test | 50 000 nested YAML sequences overflowed the stack and killed the process | depth pre-check (`yaml.too_deep`) and 32 MiB worker stacks |
| incident scenario | errors that all fell in one minute were never reported as a burst (the baseline only covered the errors' own time range) | the log's whole timeline is the baseline |
| E2E incident test | the root-cause page paired each link with the next member's reason (index shifted by one) | chains carry `links` aligned with `members` and a separate `timeline` |
| incident scenario | a zone after the time (`12:00:00.100 +0200 PANIC …`) stayed in the message title | zone stripped with the timestamp |
| throughput guard / bench | JSON diagnosis was quadratic (line numbers recounted from the file start for every bracket): a 5.5 MB file took **300 s** in 0.2.0 | line index with binary search: 0.23 s |

## 0.2.0 run (2026-12-09, Linux x86_64 container)

| Suite | Command | Tests | Result |
|---|---|---|---|
| Core unit tests (now incl. JSON doctor, Windows knowledge base, event log/IIS parsers, hygiene, .reg/.bat/web.config/YAML traps, encoding-preserving fixes) | `cargo test -p logmind-core --lib` | 82 | **PASS** 82/82 |
| Labelled dataset (precision/recall) | `cargo test -p logmind-core --test dataset` | 1 | **PASS** |
| Robustness, negative and security | `cargo test -p logmind-core --test robustness` | 12 | **PASS** 12/12 |
| Diagnostic scenarios | `cargo test -p logmind-core --test scenarios` | 2 | **PASS** 2/2 |
| CLI (unit + integration) | `cargo test -p logmind-cli` | 1 + 5 | **PASS** 6/6 |
| Browser E2E (redesigned UI; assistant test replaced by command palette and Windows event tests) | `node tests/e2e/run.mjs` | 17 | **PASS** 17/17 |
| CI run 48292873256 (commit 089455f), Linux job: tests, E2E 17/17, .deb build, desktop smoke under Xvfb | `.github/workflows/ci.yml` | — | **PASS** |
| CI run 48292873256, Windows job (Windows Server 2022 Datacenter): tests, NSIS build, silent install, launch + database creation (27.8 MB working set), Start-menu shortcut, silent uninstall | `.github/workflows/ci.yml` | — | **PASS** |

Not re-run for 0.2.0: the offline-namespace E2E run (§5), the `.deb` install test and the manual Windows 10/11 GUI checks (**NOT RUN**). The Windows CI job runs on Windows Server 2022, not on desktop Windows 10/11.

Installer from that run: `LogMind_0.2.0_x64-setup.exe`, SHA-256 `a68f55354ddc73b3e6e4e2a037c3a63b6eb5c74e2aa4419c49d521a5a73a0f6b`.

---

## 0.1.0 run

Release candidate: 0.1.0 · Date: 2026-12-08 · Environment: Linux x86_64 container (Intel Xeon @ 2.10 GHz, 4 vCPU, 16 GB RAM), Rust stable, Chromium (Playwright) for browser E2E, Xvfb for the desktop smoke test.

Every result below comes from a command run in that environment. States: **PASS**, **FAIL**, **SKIP**, **NOT RUN** (could not be run here), **NOT VERIFIED** (built or written, but its behaviour was not observed).

## 1. Summary

| Suite | Command | Tests | Result |
|---|---|---|---|
| Core unit tests (analyzers, parsers, RCA, remediation, storage, service API, AI gate, redaction) | `cargo test -p logmind-core --lib` | 61 | **PASS** 61/61 |
| Labelled dataset (precision/recall) | `cargo test -p logmind-core --test dataset -- --nocapture` | 43 files, 19 expected findings | **PASS** TP 19, FP 0, FN 0 |
| Robustness, negative and security | `cargo test -p logmind-core --test robustness` | 12 | **PASS** 12/12 |
| Diagnostic scenarios (AC-3, demo project) | `cargo test -p logmind-core --test scenarios` | 2 | **PASS** 2/2 |
| CLI (unit + integration) | `cargo test -p logmind-cli` | 1 + 5 | **PASS** 6/6 |
| Browser E2E: real UI + real engine through the dev bridge | `npm run e2e` | 16 | **PASS** 16/16 |
| Browser E2E with networking removed (`unshare -n`) | see §5 | 16 | **PASS** 16/16 |
| Desktop smoke test: Tauri release binary under Xvfb | `scripts/smoke-linux.sh` | 1 | **PASS** |
| Debian package: install → launch → uninstall | `dpkg -i` / `scripts/smoke-linux.sh /usr/bin/logmind-app` / `dpkg -r` | 1 | **PASS** |
| Windows NSIS installer: cross-build | `npx tauri build --target x86_64-pc-windows-gnu --bundles nsis` | 1 | **PASS** (built; see §6) |
| Rust test suites on Windows (GitHub Actions `windows-2022`) | `cargo test --workspace --release` | 80 (the 2 Unix-only tests are excluded) | **PASS** |
| Windows: install, launch, shortcuts, WebView2, uninstall (GitHub Actions, Windows Server 2022) | `scripts/windows-acceptance.ps1` | 6 | **PASS** 6/6 (Windows 10/11 desktop and manual GUI checks: NOT RUN) |
| Linux CI (GitHub Actions `ubuntu-24.04`): all suites, E2E, `.deb`, smoke test | `.github/workflows/ci.yml` | — | **PASS** (run 48179521009) |
| Windows offline installer (WebView2 bundled) | `webviewInstallMode: offlineInstaller` | — | **NOT RUN** (the Microsoft download host is blocked by this environment's network policy) |
| Performance on the reference machine (i5-3470, 4 GB) | — | — | **NOT RUN** (see `10-PERFORMANCE-REPORT.md`) |

## 2. Acceptance criteria (PRD §9)

| ID | Evidence | State |
|---|---|---|
| AC-1 | All `cargo test --workspace --release` suites pass; dataset reports 0 FP / 0 FN | PASS |
| AC-2 | `analyzers::code::tests::detects_syntax_errors_in_each_language` checks a broken fixture for each of the 16 grammars at the expected line; the dataset adds Python/JS/Go/Rust/Java cases | PASS |
| AC-3 | `scenarios::db_outage_log_heads_the_chain_and_http_errors_are_symptoms`: the DB outage heads the single chain as PRIMARY and the three HTTP 500s are SYMPTOM in the same chain | PASS |
| AC-4 | E2E "fix review → apply to disk → verified → undo restores the original" (byte-identical comparison) and `service::tests` (backup, SHA-256 guard, undo refusal after external change) | PASS |
| AC-5 | 16 Playwright tests (§4) | PASS |
| AC-6 | `scripts/smoke-linux.sh`: process alive, SQLite database created, window rendered (screenshot `test-results/smoke/desktop.png`) | PASS |
| AC-7 | Installer built; SHA-256 in `release/SHA256SUMS` (copy committed as `docs/SHA256SUMS.txt`). Silent install, launch, database creation and uninstall: PASS on Windows Server 2022 in CI. Windows 10/11 desktop and manual GUI checks: NOT RUN | PARTIAL |
| AC-8 | Engine, CLI, desktop smoke test and the full E2E suite pass inside a network namespace with no external interface (§5) | PASS |

## 3. Dataset measurement

`tests/dataset/` holds 43 small files: defective files across 12 languages and 9 data formats, clean files that must produce nothing above Info, and 7 **false-positive traps**:

- `eval(` and `shell=True` inside a comment and a string;
- `== null` in JS (an intentional idiom);
- `from math import *`;
- placeholder credentials;
- the words "error" and "retrying" in INFO lines;
- config keys such as `PASSWORD_MIN_LENGTH` and `API_KEY_HEADER`.

`expect.json` lists the exact set of rule IDs expected above Info for each file.

Result: **TP 19 · FP 0 · FN 0 · precision 1.000 · recall 1.000.**

How to read this result:

- The dataset was written and labelled by the developer, alongside the rules. It is a regression gate, not an independent benchmark. Real-world precision will be lower.
- Building it found and fixed two real defects:
  - compound secret keys such as `AWS_SECRET_ACCESS_KEY` were not detected (a false negative);
  - the SQL-format rule missed `.query(...)`.

Dogfooding: running the analyzer on LogMind's own source (101 files) gave the following findings above Info:

- **9 secret detections**, all in test fixtures that deliberately contain secret-shaped strings. They are correct detections and are masked in the output.
- **1 `innerHTML` sink** in `ui/js/dom.js`, where it is used only with the static icon table. A reviewer can see that this is a true pattern match.

## 4. Browser E2E coverage (`tests/e2e/run.mjs`)

Each test drives the real UI (`ui/`) against the real engine (`logmind serve-dev`, bound to 127.0.0.1 with a per-run 256-bit token):

1. The bridge rejects requests without the token (401) and refuses path traversal.
2. First run shows the welcome screen; Persian sets `dir=rtl`, English restores LTR.
3. A project folder is analyzed by path, opening the workspace with ≥ 8 findings.
4. Selecting a finding fills the inspector, highlights the exact span in the viewer (`rowz`), and all five tabs open.
5. Severity filter and text search narrow the table.
6. The J/K keyboard navigation works.
7. A fix is reviewed and applied:
   - pre-apply verification shows PASS;
   - the fix is applied after a confirmation dialog;
   - the file on disk becomes valid JSON;
   - undo restores byte-identical content.
8. Rejecting a fix leaves the file byte-identical.
9. The root-cause page renders the causal chains.
10. The offline assistant answers with the "Deterministic explanation" label.
11. Reports:
    - the HTML preview renders;
    - HTML, PDF, JSON and TXT downloads are valid (the PDF magic bytes are checked and the JSON parses);
    - none of them contains the absolute project path.
12. The paste dialog works: pasted JSON is analyzed, and the fix review offers copy/download but **not** apply-to-disk.
13. History lists two analyses and deletes one; purge with the wrong confirmation text keeps everything.
14. Settings persist across a reload: light theme, the AI provider (Ollama), and Persian.
15. The About page renders diagnostics and the support matrix.
16. No uncaught errors appear in the browser console across the whole run.

Screenshots of each step are written to `test-results/e2e/` (not committed).

What browser E2E does **not** cover:

- the native Tauri open-file and save dialogs;
- native drag-and-drop paths (the desktop-only code path).

The smoke test shows that the desktop app starts and that IPC works (the status bar reads "Engine ready · desktop"). Clicking through the native dialogs was **NOT VERIFIED**.

## 5. Offline run

```bash
unshare -n env -u HTTPS_PROXY -u https_proxy NO_PROXY='*' sh -c 'python3 scripts/lo-up.py && node tests/e2e/run.mjs'
```

Inside the namespace, `curl https://example.com` fails ("external network: unreachable") and all 16 E2E tests PASS. `unshare -n scripts/smoke-linux.sh` also PASS: the desktop app starts with no network. Details are in `11-OFFLINE-VERIFICATION.md`.

## 6. Windows

The installer is cross-compiled on Linux (MinGW-w64 + NSIS): `LogMind_0.1.0_x64-setup.exe`. Cross-building is described by Tauri as experimental. The installer is **unsigned**.

After the repository was pushed, the CI job `windows` (GitHub Actions `windows-2022`, run 48179521009) did the following:

- ran all Rust suites on Windows: **PASS**;
- built the installer natively;
- ran `scripts/windows-acceptance.ps1`: silent install, executable present, Start-menu shortcut, WebView2 present, launch with database creation, and silent uninstall all **PASS**; the main-process working set was 24.1 MB.

Not covered there:

- a Windows 10/11 desktop;
- interactive GUI checks (W7–W13);
- the WebView2 download path;
- the reference hardware.

A first CI run (48177531619) failed in the Linux smoke test. The cause was an unbuilt package plus the Ubuntu 24.04 user-namespace restriction for WebKitGTK. The workflow now builds the `.deb` first and relaxes that restriction; the second run passed.

## 7. Defects found and fixed during testing

| # | Defect | Fix |
|---|---|---|
| 1 | An `ERROR …` line followed by a Python traceback produced two events, and RCA wrongly concluded that "process crash causes connection refused" | The traceback now merges into the preceding levelled event; regression test `levelled_message_followed_by_traceback_is_one_event` |
| 2 | Dialog buttons whose value was boolean `true` lost their `data-action` attribute (UI hook) | `String(value)` |
| 3 | `AWS_SECRET_ACCESS_KEY=…` was not detected | Compound key names, with config-key suffix exclusions; dataset traps added |
| 4 | `conn.query("…%s" % x)` was not flagged as SQL injection | Rule extended |
| 5 | A non-existent input path produced an empty "successful" analysis | The engine now fails with the "not found" notice |
| 6 | A 20,000-line file of syntax garbage took 20 s, because tree-sitter error recovery is superlinear and the file was parsed twice | Each file is parsed once per thread; the parser budget is now 5 s, after which an Info "not parsed" is reported (measured: 5.0 s) |
