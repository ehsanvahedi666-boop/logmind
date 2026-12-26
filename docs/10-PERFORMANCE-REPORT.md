# 10 — Performance report

## 1. Measurement environment and the gap to the target

| | Measured on | Target (PRD) |
|---|---|---|
| CPU | Intel Xeon @ 2.10 GHz, 4 vCPU (container) | Intel Core i5-3470 (4C/4T, 3.2–3.6 GHz, 2012) |
| RAM | 16 GB | 4 GB |
| OS | Linux x86_64 | Windows 10/11 x64 |

**No measurement was made on the target hardware.** Status for the target: **NOT RUN**.

The i5-3470's single-thread speed is in the same range as this vCPU. The engine is limited to `min(cores−1, 3)` worker threads (3 on both machines). Expect numbers of the same order on the target, but treat this as an estimate: **NOT VERIFIED**.

## 2a. 0.3.0 measurements (`logmind bench --lines 200000`, release build, 3 threads, 8 runs)

| Input | Size | Time | Notes |
|---|---|---|---|
| Synthetic application log, 200k lines | 14.6 MB | 673–731 ms (~20 MiB/s) | Now also: timestamps on one clock, Drain mining, latency percentiles, burst statistics. Before the 0.3.0 tuning the same build took 1.4–1.6 s. |
| Python source, 5,000 functions | 388 KB | 188–226 ms | unchanged |
| JSON document | 5.5 MB | 221–240 ms (~23 MiB/s) | **0.2.0 needed about 300 s** for this file (quadratic line counting in the JSON doctor); fixed |
| Engine peak RSS for the three inputs | — | 200 MB | 0.2.0 build: 255 MB; the parsed JSON tree is now dropped before diagnosis |

Tuning in 0.3.0, measured with valgrind instruction counts on 20 000 lines: the operation name of a timed line is computed only when a latency finding is reported (and cached), frame patterns run only on indented lines, INFO/DEBUG lines skip header detection, ISO timestamps use a hand-written parser (checked against the regex by a differential test), level and duration patterns are ASCII-only. Log analysis per line went from ≈ 50 000 to ≈ 25 000 instructions.

## 2. Engine throughput, 0.1.0 (`logmind bench --lines 200000`, release build, 3 threads)

| Input | Size | Time | Throughput | Notes |
|---|---|---|---|---|
| Synthetic application log, 200k lines, with stack traces | 14.6 MB | 700–790 ms | ~18–20 MiB/s | Clustering into templates; INFO/DEBUG lines skip signature matching |
| Python source, 5,000 functions | 388 KB | 310 ms | — | 2,000-findings cap reached (synthetic defects in every function) |
| JSON document | 5.5 MB | 171 ms | ~30 MiB/s | |
| Demo project (7 files) | 2.1 KB | 30 ms | — | Includes correlation and RCA |
| LogMind's own sources (101 files) | ~1 MB | 120 ms wall | — | `logmind analyze crates ui src-tauri/src tests/dataset` |
| Worst case: 20,000 lines of syntax garbage (`def (:` repeated) | 140 KB | 5.0 s | — | tree-sitter error recovery is superlinear here; bounded by the 5 s parse budget, which reports Info "not parsed" |

## 3. Memory

| Measurement | Value |
|---|---|
| Engine idle RSS (CLI process) | 4.2 MB |
| Engine peak RSS while running the 3 benchmark inputs above | 155 MB |
| Desktop app (Tauri main process, Linux/WebKitGTK) after start | 168–172 MB RSS (WebKit web/network processes not included) |

On Windows the WebView2 processes add memory that is not measured here (**NOT RUN**). Typical WebView2 overhead is 100–250 MB.

The budget against 4 GB is reasonable but **NOT VERIFIED**:

- the whole file is read into memory, up to 64 MiB per file;
- the history cache keeps the 3 most recent analyses with their sources.

## 4. UI responsiveness

- The source and log viewer is virtualized: only the visible lines plus a 30-line margin are in the DOM.
- The findings table renders at most 1,500 rows, then asks you to filter.
- Analysis runs on a background thread. The UI polls job status every 200 ms and can cancel the job.

These properties were exercised by the E2E suite (real DOM, real engine). Frame timings were not measured.

## 5. How to reproduce

```bash
cargo build --release -p logmind-cli
```

```bash
./target/release/logmind bench --lines 200000
```

On the reference machine, also run `scripts/windows-acceptance.ps1` and record the working set (W5) and the timings above (W14).
