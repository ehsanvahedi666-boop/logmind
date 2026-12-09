# 05 — Developer guide

## Data flow

```
UI (ui/js) ──invoke('api', {method, params})──▶ src-tauri::api ──▶ Service::call (service.rs)
                                                                   │
           job_status polling ◀──────────── start_job (thread) ◀───┤ v1.analyze_paths / analyze_text
                                                                   ▼
                     Engine::run: analyzers (rayon pool, catch_unwind per analyzer)
                       → project::correlate → dedupe → rca::investigate → sort
                                                                   ▼
                                     Store::save (SQLite) + LRU cache (3 analyses)
```

In tests, the same `Service` is reached through `logmind serve-dev`, an HTTP bridge on 127.0.0.1 that uses a per-run token. `ui/js/api.js` picks the transport automatically.

## Adding a rule

| Kind of rule | Where it goes |
|---|---|
| Line-based security rule | `RULES` table in `analyzers/security.rs`. Rules run on comment-stripped lines unless `raw: true`. |
| AST rule for Python or JS | `analyzers/code/python.rs` or `javascript.rs`. Get the shared tree with `parse_file(lang, f)`. |
| Log failure signature | `knowledge.rs` (`sig!`). Set `kind` (Root / Intermediate / Symptom) and `causes`; these drive RCA ordering. |

For every rule:

1. Build the finding with `Finding::new(rule_id, analyzer, category, severity, confidence, title, file, line, col)`, then add `.explain().cause().impact().recommend().evidence()`.
2. Add `.fix(FixProposal{..})` only when the edit is exact.
3. Add a fixture to `tests/dataset/` and its expected rule IDs to `expect.json`. Add a false-positive trap if the pattern is risky.

Confidence guidelines:

| Confidence | Use for |
|---|---|
| `verified` | parser facts, exact rules |
| `high` | precise patterns |
| `medium` | heuristics, signature-based links |
| `low` | weak hypotheses |

There is no AI component (removed in 0.2.0); every finding comes from a parser, rule, correlation or knowledge base.

## Adding an API method

1. Add an arm in `Service::dispatch`.
2. Use a `#[serde(deny_unknown_fields)]` parameter struct.
3. Return plain JSON.
4. Add a test in `service::tests`.
5. Call it from the UI with `call('v1.x', {...})`.

## UI conventions

- Build DOM only with `h()`. Never use `innerHTML` with data.
- Add every string to both `en` and `fa` in `i18n.js`.
- Use logical CSS properties (`inset-inline-start`, `padding-inline`) so RTL works.
- Code always renders LTR (`.ltr`).
- Views return an element; an optional `el._onState(topic)` handles store events without a full re-render.

## Release

Write the SHA-256 manifest:

```bash
scripts/release.sh
```

The manifest goes to `release/SHA256SUMS` and covers the CLI, the `.deb` and the Windows installer.
