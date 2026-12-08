# 11 — Offline verification

## 1. Design

- No CDN, remote fonts or remote scripts. Fonts (Inter, JetBrains Mono, Vazirmatn) are bundled under `ui/assets/fonts/`. The CSP `default-src 'self'` would block any remote load anyway.
- No telemetry, update checks or crash reporting.
- The only network code in the engine is `crates/logmind-core/src/ai/` (`ureq`). It is used only for a configured AI provider, and only after consent and a per-request confirmation.
- Ollama on `127.0.0.1` counts as local.
- Installation: the online NSIS installer downloads WebView2 only if it is missing (Windows 11 includes it). An offline installer variant is specified but was not built here (see `08-WINDOWS-ACCEPTANCE.md`).

## 2. Static check

```bash
grep -rn "http://\|https://" ui/ --include=*.js --include=*.html --include=*.css
```

Matches are only:

- the SVG/XML namespace URI in `dom.js` (an identifier, never fetched);
- `http://ipc.localhost` in the CSP (Tauri's local IPC scheme);
- placeholder text for the AI endpoint fields.

The core has no network crate other than `ureq`, used only in `ai/mod.rs`:

```bash
grep -rln "ureq" crates/logmind-core/src
```

## 3. Dynamic check (run 2026-12-08)

The checks ran in a Linux network namespace with no external interface (`unshare -n`). The loopback was brought up with `scripts/lo-up.py`, and proxy variables were removed.

| Check | Result |
|---|---|
| `curl https://example.com` inside the namespace | fails (expected): **network unreachable** |
| `logmind analyze testdata/demo-project` | **PASS** |
| Full browser E2E suite (16 tests: analysis, fixes, reports, history, settings, assistant) | **PASS** 16/16 |
| Desktop app smoke test (`scripts/smoke-linux.sh`) | **PASS** |

The suite does not test a remote AI provider in offline mode. The expected behaviour is a clear error after the user confirms the preview: it was not exercised (**NOT VERIFIED**).
