# 12 — Known issues and limitations (0.1.0)

## Not verified / not run
1. **Windows desktop not tested interactively.** Automated install, launch and uninstall pass on Windows Server 2022 in CI. Windows 10/11 desktop, the GUI checks and the WebView2 bootstrap download are NOT RUN (`08-WINDOWS-ACCEPTANCE.md`).
2. **No offline Windows installer.** It was not built, because the WebView2 standalone package could not be downloaded in the build environment.
3. **Unsigned installer.** SmartScreen shows a warning.
4. **Reference hardware (i5-3470 / 4 GB) not measured** (`10-PERFORMANCE-REPORT.md`).
5. **Native dialogs and native drag-and-drop not driven by tests.** Browser E2E covers the same flows through HTML5 file input and paths.
6. `cargo audit` / `npm audit` not run (advisory databases unreachable).

## Analysis limitations (by design in 0.1)
7. No type checking: no tsc, mypy, javac or rustc. Only syntax errors are detected for PHP, Java, C, C++, C#, Rust, Go, Bash, SQL and PowerShell; there is no semantic analysis for these languages.
8. **Grammar confidence.** C/C++ (macros), SQL (dialects), PHP and PowerShell syntax findings carry *medium* confidence: tree-sitter grammars can reject valid code that uses dialect features.
9. **HTML grammar is lenient**, so few HTML syntax errors are reported.
10. **Python name analysis is flow-insensitive.** Undefined-name analysis is disabled in files that use `exec`, `globals()` or star imports, to avoid false positives.
11. **JSON / TOML report only the first syntax error.** These parsers stop at the first error.
12. **Log failure signatures (23) are heuristic.** RCA links drawn from the signature knowledge base are *hypotheses*, shown with medium or low confidence. A log alone cannot show *why* a dependency was down; LogMind reports the first observed failure as PRIMARY, not as a verified root cause.
13. **PDF content is not analyzed.** PDFs are identified only. DOCX and XLSX are scanned for secrets only.
14. **The browser development bridge analyzes one dropped/selected file at a time.** The desktop app takes any number of files and folders.
15. **The PDF report is Latin-1 only.** Persian text in a PDF report appears as `?`. Use the HTML report for Persian, then print it to PDF.
16. **Very large files.** Each file is read fully into memory, with a 64 MiB cap; syntax trees are built only for files of 8 MiB or less; a 5 s parse budget applies.
17. **Analysis threads.** The thread-count setting takes effect after a restart.

## UI
18. **The findings table shows at most 1,500 rows.** Use the filters to reach the rest.
19. **The AI assistant keeps the conversation only for the current analysis in memory**; it is not stored in history.
