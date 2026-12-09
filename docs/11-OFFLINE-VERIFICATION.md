# 11 — Offline verification

## 1. Design

- No CDN, remote fonts or remote scripts. Fonts (Inter, JetBrains Mono, Vazirmatn) are bundled under `ui/assets/fonts/`. The CSP `default-src 'self'` would block any remote load anyway.
- No telemetry, update checks or crash reporting.
- Since 0.2.0 the product contains **no network code**: the AI module and its HTTP client (`ureq`) were removed, together with the OS credential-store dependency (`keyring`).
- Installation: the online NSIS installer downloads WebView2 only if it is missing (Windows 11 includes it). An offline installer variant is specified but was not built here (see `08-WINDOWS-ACCEPTANCE.md`).

## 2. Static check

```bash
grep -rn "http://\|https://" ui/ --include=*.js --include=*.html --include=*.css
```

Matches are only:

- the SVG/XML namespace URI in `dom.js` (an identifier, never fetched);
- `http://ipc.localhost` in the CSP (Tauri's local IPC scheme);

The core links no HTTP or TLS crate. This command prints nothing (checked 2026-12-09):

```bash
cargo tree -p logmind-core -e normal | grep -iE "ureq|reqwest|hyper|rustls|native-tls|keyring"
```

## 3. Dynamic check (run 2026-12-08)

The checks ran in a Linux network namespace with no external interface (`unshare -n`). The loopback was brought up with `scripts/lo-up.py`, and proxy variables were removed.

| Check | Result |
|---|---|
| `curl https://example.com` inside the namespace | fails (expected): **network unreachable** |
| `logmind analyze testdata/demo-project` | **PASS** |
| Full browser E2E suite (16 tests: analysis, fixes, reports, history, settings, assistant) | **PASS** 16/16 |
| Desktop app smoke test (`scripts/smoke-linux.sh`) | **PASS** |

The 2026-12-08 run above was made with version 0.1.0. Version 0.2.0 removes the only network code, so there is no remote path left to test; the offline namespace run was not repeated for 0.2.0 (**NOT RE-RUN**).
