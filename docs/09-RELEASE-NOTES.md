# 09 — Release notes

## LogMind 0.2.0

**Removed**
- The AI assistant and every AI provider (offline explainer, Ollama, OpenAI-compatible, Anthropic), the API-key storage and the `ureq` HTTP client. LogMind now contains no network code. Old settings files with an `ai` section are read without error; the section is ignored.

**Detection**
- JSON: an error-tolerant scanner reports every problem in one pass, each with an exact fix — trailing/missing commas, comments, single and smart quotes, unquoted keys, Windows paths with single backslashes (and valid-looking escapes such as `C:\new` that silently become a newline), `True/None/NaN/undefined`, hex and leading-zero numbers, `=` instead of `:`, unclosed or mismatched brackets, invisible characters, several top-level values. Dialects: strict, JSONC (tsconfig, `.vscode/`, devcontainer, Windows Terminal) and .NET `appsettings.json`. A "repair all" fix combines the edits.
- Windows knowledge base: NTSTATUS/exception codes, HRESULT/Win32 errors, blue-screen stop codes, Event IDs, Windows Update, MSI, IIS/ASP.NET Core, SQL Server and common runtime messages — each with meaning, causes and numbered steps.
- New parsers: Event Viewer CSV/tab-separated exports, wevtutil text, `Get-WinEvent | Format-List`, event XML (newest-first order restored; crash events read the faulting module and exception code); IIS W3C logs (status.substatus + win32 status, top URLs, slow requests).
- New checks for every text file: UTF-16, BOM and legacy code pages (encoding-only fixes), CRLF in shell scripts, LF in batch files, mixed line endings, Trojan Source bidi characters, zero-width characters, non-breaking spaces. Persian ZWNJ is never reported.
- `.reg` files, `.bat/.cmd` scripts (missing labels, unbalanced parentheses, delayed expansion), web.config (debug, customErrors, detailed errors, duplicate appSettings), unescaped `&` in XML, YAML versions read as floats and base-60 port mappings, plain-language YAML parser hints, Windows-invalid file names and case collisions.
- Every finding can carry numbered fix steps (`fix_steps`).

**Fixes**
- Fixes keep the file's encoding (UTF-8 BOM, UTF-16LE/BE, Latin-1) unless the fix converts it; the conversion is shown in the review dialog. Before 0.2.0 a fix silently re-wrote such files as UTF-8.

**Interface**
- Redesigned: labelled collapsible sidebar, top bar with breadcrumbs and a command palette (`Ctrl+K`), a dashboard with the drop zone and capability overview, an issue-style inspector (header, code frame, step-by-step fix, causes), refined light and dark themes.

---

## LogMind 0.1.0

First release. LogMind is a desktop diagnostic workbench for source code, logs, stack traces and configuration. It works fully offline, links symptoms to root causes, and proposes fixes that you review before anything changes.

## Highlights

**Input**
- Drag and drop, file and folder pickers, path entry, paste dialog. Folders are imported as projects, with ignored directories skipped.

**Code**
- 16 tree-sitter grammars: Python, JavaScript, TypeScript, TSX, HTML, CSS, PHP, Java, C, C++, C#, Rust, Go, SQL, Bash, PowerShell.
- Semantic rules for Python and JS/TS.
- About 40 security rules.
- Secret detection, with masking everywhere.

**Data formats**
- JSON/JSONC, YAML, TOML, XML, INI, CSV/TSV, `.env`.
- Manifests: npm, Cargo, Composer, go.mod, pip.
- Markdown; DOCX and XLSX (secret scan); PDF and binary identification.

**Logs**
- Levels and timestamps.
- Stack traces: Python (including chained exceptions), JVM (`Caused by`), .NET, Node, Rust and Go.
- Template clustering, 23 failure signatures, latency and error-burst detection.

**Project correlation**
- Stack frames are linked to project files.
- Unresolved relative imports are detected.
- Runtime "module not found" errors are matched against manifests, and missing environment keys against `.env` files.

**Root-cause investigation**
- Causal chains with roles: ROOT CAUSE, PRIMARY, SECONDARY, SYMPTOM, INDEPENDENT.
- Each link states its reasoning and confidence.

**Fixes**
- Diff review (split or unified) with pre-apply verification by re-analysis.
- Apply only after approval: SHA-256 guard, verified backup, atomic write.
- Post-apply verification and undo.
- Pasted input can be copied or downloaded, never written.

**AI**
- An offline deterministic explainer by default.
- Optional Ollama (local), an OpenAI-compatible endpoint, or Anthropic Claude.
- Remote use requires consent in Settings plus a preview of the exact redacted payload for every request.
- Keys are stored in the OS credential store.

**Reports and history**
- Reports in HTML, PDF, JSON and TXT, with secrets masked and no absolute paths.
- History in a local SQLite database: retention setting, per-entry delete, purge.

**Interface**
- Dark, light and system themes.
- English (LTR) and Persian (RTL, Vazirmatn font).
- Keyboard shortcuts: J/K, `/`, Ctrl+O, Ctrl+Shift+V, Esc.

**CLI**
- `logmind analyze <paths> --format txt|json|html|pdf --fail-on <severity>`, intended for CI use.

## Artifacts

| File | Platform | Notes |
|---|---|---|
| `LogMind_0.1.0_x64-setup.exe` | Windows 10/11 x64 | NSIS, per-user, online WebView2 bootstrapper, unsigned. Automated install, launch and uninstall pass on Windows Server 2022 (CI); interactive Windows 10/11 checks are not yet done. |
| `LogMind_0.1.0_amd64.deb` | Debian/Ubuntu x64 | Install, launch and uninstall tested |
| `logmind` | Linux x64 CLI | |

SHA-256 checksums are in `release/SHA256SUMS` (copy committed as `docs/SHA256SUMS.txt`).

## Verification status

The test summary is in `06-TEST-REPORT.md`:

- all automated suites pass on Linux;
- on Windows, the automated tests and the install/launch/uninstall checks pass in CI (Server 2022), while interactive Windows 10/11 checks are NOT RUN;
- the offline Windows installer is NOT RUN.

## Known issues

See `12-KNOWN-ISSUES.md`.
