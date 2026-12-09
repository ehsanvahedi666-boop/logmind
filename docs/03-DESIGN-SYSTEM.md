# LogMind — UI/UX Design System

## Direction: "Instrument panel"

LogMind should feel like a precision instrument, not an admin dashboard: a calm graphite surface,
one signal colour (cyan "probe" accent) used only for focus and primary actions, and severity colours
reserved strictly for severity. Information density comes from a strong typographic grid and
monospaced data, not from boxes inside boxes. Panels are separated by 1px hairlines, never by heavy
shadows. Every location in the product (file:line:col) is a clickable link that moves the code viewer.

## Tokens (`ui/css/tokens.css`)

| Token | Dark | Light | Use |
|---|---|---|---|
| `--bg-0` | `#0d1014` | `#f6f7f9` | window |
| `--bg-1` | `#13171d` | `#ffffff` | panels |
| `--bg-2` | `#1a1f27` | `#eef1f5` | raised / hover |
| `--line` | `#262c36` | `#dde2e9` | hairlines |
| `--text-0` | `#e8ecf1` | `#11151a` | primary text |
| `--text-1` | `#a3adbb` | `#4a5462` | secondary |
| `--text-2` | `#6b7685` | `#7b8594` | tertiary/meta |
| `--accent` | `#3cc9e6` | `#0a84a8` | focus, primary action |
| `--sev-critical` | `#ff4d6a` | `#d1173a` | |
| `--sev-high` | `#ff8a3d` | `#c85a0c` | |
| `--sev-medium` | `#f2c94c` | `#9a7400` | |
| `--sev-low` | `#5fb3ff` | `#1f6fc4` | |
| `--sev-info` | `#8b95a5` | `#6b7685` | |
| `--ok` | `#3ddc97` | `#178a5a` | verified/pass |

Contrast: all text tokens ≥ 4.5:1 on `--bg-1` in both themes (checked manually with the WCAG formula).

Typography: Inter (UI, 13px base, 1.45 line height), JetBrains Mono (code/data, 12.5px), Vazirmatn
(Persian UI, 13.5px — Persian glyphs need slightly larger size). Scale: 11 / 12 / 13 / 15 / 18 / 24 / 32.

Spacing: 4px grid — `--s1:4px … --s8:32px`. Radius: 6px controls, 10px cards/dialogs. Motion: 120ms
ease-out for hover/focus, 180ms for panels; disabled under `prefers-reduced-motion`.

## Layout (0.2.0)

```
┌ sidebar (232px, Ctrl+B collapses to 60px) ┬ top bar: breadcrumbs · command palette (Ctrl+K) · Paste · Open ┐
│ ANALYZE   Dashboard                        ├ files (248px) ┬ code / log viewer ──────────┬ inspector (440px) ─┤
│           Analysis workspace  [n]          │ tree with     │ (virtualised, markers)      │ issue header       │
│           Findings explorer                │ per-file      ├ splitter ───────────────────┤ Overview · Evidence│
│           Root cause                       │ counts        │ findings table + filters    │ Root cause · Fix   │
│ LIBRARY   History · Reports                │               │                             │                    │
│ Settings · About · Collapse                │               │                             │                    │
└────────────────────────────────────────────┴───────────────┴─────────────────────────────┴────────────────────┘
status bar: job progress · analysis summary · "Offline · no network access" · build mode
```

Design references (researched 2026-12-09) and what was taken from each:

- **Sentry issue details** — information hierarchy: the issue header (severity, confidence, role, title,
  location) comes first, then the code frame, then the step-by-step resolution; secondary metadata last.
- **Linear UI refresh** — navigation recedes: a quiet, labelled sidebar that collapses (automatically in
  the workspace below 1680 px), low-chroma neutral surfaces, a single accent, and a command palette.
- Severity colours are the only saturated hues, so problems stand out against neutral chrome.

The inspector's Overview tab shows, in order: what is wrong → code at this location → Windows reference
(code/event names) → numbered fix steps (`Finding.fix_steps`) → automatic-fix call-out → direct cause /
root cause / impact → details (ID, rule, category, verification).

All horizontal positions use logical properties (`margin-inline-start`, `inset-inline-end`), so RTL
mirrors automatically; code, diffs and paths are forced `dir="ltr"` inside RTL.

## Components (`ui/css/components.css`)

Buttons (`.btn`, `.btn-primary`, `.btn-ghost`, `.btn-danger`, sizes sm/md, icon-only with tooltip) ·
Inputs (text, search with clear, select, toggle, segmented control) · Cards · Panels with header
toolbars · Rail navigation · Tabs · Dialog (focus-trapped, Esc closes) · Tooltip (`data-tip`) ·
Severity badge · Confidence chip (`verified` solid, `high` outlined, `medium/low` dashed — visually
distinct from severity) · Role tag (ROOT CAUSE / PRIMARY / SECONDARY / SYMPTOM / INDEPENDENT) ·
Status dot · Progress bar · Toast · Empty state (icon, sentence, single action) · Loading skeleton ·
Error state (message + retry) · Drop zone · Tree (file explorer) · Virtualised code view · Diff view
(split/unified).

## Interaction rules

- Keyboard: `Ctrl+O` open files, `Ctrl+Shift+O` open folder, `Ctrl+V` on workspace pastes as input, `J/K` next/previous finding, `/` focus search, `Esc` close dialog/inspector.
- Selecting a finding scrolls the viewer to its line and highlights the exact column range.
- Destructive or file-writing actions always show what will happen and require explicit confirmation.
- Every list has an empty state; every async action has a loading state and an error state.
- Nothing decorative is clickable; disabled controls explain why in a tooltip.
