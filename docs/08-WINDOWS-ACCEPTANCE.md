# 08 — Windows acceptance

**Status: NOT RUN.** No Windows machine was available in the development environment. Every Windows item below is NOT RUN until a person (or the `windows` CI job) runs it on Windows 10/11 x64 and records the result here.

## 1. What was done (Linux host)

| Item | State | Notes |
|---|---|---|
| Windows x64 binary (`logmind-app.exe`) cross-compiled with MinGW-w64 | PASS (built) | `x86_64-pc-windows-gnu`. Tauri calls cross-compilation "experimental". |
| NSIS installer `LogMind_0.1.0_x64-setup.exe` | PASS (built) | Per-user install (`currentUser`, no admin rights). English and Persian installer languages, with a language selector. Start-menu shortcut and uninstaller are produced by Tauri's NSIS template. WebView2: `downloadBootstrapper` (silent). |
| Installer SHA-256 recorded | PASS | `release/SHA256SUMS` |
| Offline installer (WebView2 bundled) | NOT RUN | Needs the WebView2 standalone package from `go.microsoft.com`; that host is refused by this environment's network policy (HTTP 403 from the proxy). Build command on a connected machine: set `bundle.windows.webviewInstallMode` to `{"type":"offlineInstaller"}` and run `npx tauri build --bundles nsis`. |
| Code signing | NOT RUN | Needs a code-signing certificate (paid external service, owner approval required). |

## 2. Procedure (run on Windows)

Automated: `pwsh scripts/windows-acceptance.ps1` (also runs in the CI job `windows` on `windows-2022`). It writes `test-results/windows/acceptance.json`.

| # | Check | How | Expected | Result |
|---|---|---|---|---|
| W1 | Silent install | `LogMind_0.1.0_x64-setup.exe /S` | exit code 0; `%LOCALAPPDATA%\LogMind\logmind-app.exe` exists | NOT RUN |
| W2 | Start-menu shortcut | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\LogMind*.lnk` | present | NOT RUN |
| W3 | WebView2 | Registry key `{F3017226-…}` under EdgeUpdate\Clients | present (installed by the bootstrapper if it was missing) | NOT RUN |
| W4 | Launch | start the exe | window opens; `%APPDATA%\com.logmind.app\logmind.db` created; the process stays alive | NOT RUN |
| W5 | Memory | working set after launch | recorded | NOT RUN |
| W6 | Uninstall | `uninstall.exe /S` | program files removed | NOT RUN |
| W7 | Manual: interactive install with the Persian installer language | GUI | texts in Persian | NOT RUN |
| W8 | Manual: open files and a folder with the native dialogs; drag-and-drop from Explorer | GUI | analysis starts | NOT RUN |
| W9 | Manual: apply a fix to a file under `C:\Users\…`; undo | GUI | file changed, then restored | NOT RUN |
| W10 | Manual: save a PDF report with the native save dialog | GUI | file written; opens in a PDF viewer | NOT RUN |
| W11 | Manual: store an API key; confirm it appears in Windows Credential Manager under `com.logmind.app` | GUI | present; not present in `logmind.db` | NOT RUN |
| W12 | Manual: SmartScreen behaviour on an unsigned installer | GUI | warning shown (expected for an unsigned build) | NOT RUN |
| W13 | Offline: disconnect the network, launch, analyze, export | GUI | works; no WebView2 download is needed when WebView2 is already installed (Windows 11 ships it) | NOT RUN |
| W14 | Reference hardware: i5-3470 / 4 GB RAM; analyze `testdata/demo-project` and a 200k-line log | GUI/CLI | UI responsive; timings recorded in `10-PERFORMANCE-REPORT.md` | NOT RUN |

## 3. Known Windows-specific risks

- Paths: the engine normalizes `\` to `/` for display and for stack-frame matching, and uses `std::path` for I/O. Windows path handling is unit-tested only through the normalization helpers: NOT VERIFIED on Windows.
- Long paths (> 260 characters) depend on the OS long-path setting.
- Credential Manager access through `keyring` is NOT VERIFIED on Windows.
