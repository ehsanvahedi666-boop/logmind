//! LogMind command-line interface: headless analysis, reports, benchmarks, and the localhost
//! development bridge used by the browser end-to-end tests.

use logmind_core::engine::{Engine, Progress};
use logmind_core::model::Severity;
use logmind_core::report::{self, ReportOptions};
use logmind_core::service::Service;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

const USAGE: &str = "LogMind CLI

USAGE:
  logmind analyze <path>... [--format txt|json|html|pdf] [--out FILE] [--no-context] [--fail-on SEVERITY]
  logmind matrix
  logmind bench [--lines N]
  logmind serve-dev [--port N] [--data DIR] [--ui DIR]   (development/testing only; binds 127.0.0.1)

Nothing is executed and no network connection is made by analyze/matrix/bench.";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("analyze") => analyze(&args[1..]),
        Some("matrix") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&logmind_core::service::support_matrix()).unwrap()
            );
            0
        }
        Some("bench") => bench(&args[1..]),
        Some("serve-dev") => serve(&args[1..]),
        Some("--version") | Some("-V") => {
            println!("logmind {}", logmind_core::ENGINE_VERSION);
            0
        }
        _ => {
            eprintln!("{}", USAGE);
            64
        }
    };
    std::process::exit(code);
}

fn analyze(args: &[String]) -> i32 {
    let mut paths = vec![];
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") {
            i += if args[i] == "--no-context" { 1 } else { 2 };
            continue;
        }
        paths.push(args[i].clone());
        i += 1;
    }
    if paths.is_empty() {
        eprintln!("{}", USAGE);
        return 64;
    }
    let format = arg(args, "--format").unwrap_or_else(|| "txt".into());
    let opts = ReportOptions {
        include_code_context: !args.iter().any(|a| a == "--no-context"),
        ..Default::default()
    };
    let engine = Engine::new(logmind_core::engine::default_threads());
    let (r, _) = match engine.analyze_paths(&paths, &Progress::default()) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let bytes = match report::render(&r, &format, &opts) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {}", e);
            return 64;
        }
    };
    match arg(args, "--out") {
        Some(o) => {
            if let Err(e) = std::fs::write(&o, &bytes) {
                eprintln!("error writing {}: {}", o, e);
                return 1;
            }
            eprintln!("wrote {} ({} findings)", o, r.findings.len());
        }
        None => {
            use std::io::Write;
            let _ = std::io::stdout().write_all(&bytes);
        }
    }
    if let Some(level) = arg(args, "--fail-on") {
        let threshold: Severity = match serde_json::from_value(json!(level)) {
            Ok(s) => s,
            Err(_) => {
                eprintln!("invalid severity");
                return 64;
            }
        };
        if r.findings.iter().any(|f| f.severity >= threshold) {
            return 2;
        }
    }
    0
}

fn peak_rss_kb() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find(|l| l.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}
fn rss_kb() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn bench(args: &[String]) -> i32 {
    let lines: usize = arg(args, "--lines")
        .and_then(|s| s.parse().ok())
        .unwrap_or(200_000);
    let dir = std::env::temp_dir().join(format!("logmind-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let idle = rss_kb();
    // Large log with periodic failures.
    let mut log = String::with_capacity(lines * 80);
    for i in 0..lines {
        let s = i % 60;
        let m = (i / 60) % 60;
        match i % 997 {
            0 => log.push_str(&format!("2024-03-01 10:{:02}:{:02} ERROR psycopg2.OperationalError: could not connect to server: Connection refused (db:5432)\n", m, s)),
            1 => log.push_str(&format!("2024-03-01 10:{:02}:{:02} ERROR GET /api/orders 503 Service Unavailable\n", m, s)),
            _ => log.push_str(&format!("2024-03-01 10:{:02}:{:02} INFO request id={} path=/api/items/{} took {}ms\n", m, s, i, i % 500, i % 900)),
        }
    }
    std::fs::write(dir.join("big.log"), &log).unwrap();
    let mut py = String::new();
    for i in 0..5000 {
        py.push_str(&format!(
            "def f{}(a, b=None):\n    if a == None:\n        return b\n    return a + {}\n\n",
            i, i
        ));
    }
    std::fs::write(dir.join("big.py"), &py).unwrap();
    let mut json = String::from("[");
    for i in 0..100_000 {
        json.push_str(&format!(
            "{}{{\"id\": {}, \"name\": \"item{}\", \"tags\": [\"a\", \"b\"]}}",
            if i > 0 { "," } else { "" },
            i,
            i
        ));
    }
    json.push(']');
    std::fs::write(dir.join("big.json"), &json).unwrap();
    let engine = Engine::new(logmind_core::engine::default_threads());
    let mut results = vec![];
    for name in ["big.log", "big.py", "big.json"] {
        let p = dir.join(name);
        let size = std::fs::metadata(&p).unwrap().len();
        let t = Instant::now();
        let (r, _) = engine
            .analyze_paths(&[p.to_string_lossy().into()], &Progress::default())
            .unwrap();
        let ms = t.elapsed().as_millis();
        results.push(json!({"file": name, "bytes": size, "ms": ms, "findings": r.findings.len(), "mib_per_s": (size as f64 / 1_048_576.0) / (ms.max(1) as f64 / 1000.0)}));
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("{}", serde_json::to_string_pretty(&json!({"threads": logmind_core::engine::default_threads(), "idle_rss_kb": idle, "peak_rss_kb": peak_rss_kb(), "results": results})).unwrap());
    0
}

// ───────────── Development bridge (localhost only, token-protected) ─────────────

fn serve(args: &[String]) -> i32 {
    let port: u16 = arg(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let data = PathBuf::from(arg(args, "--data").unwrap_or_else(|| {
        std::env::temp_dir()
            .join("logmind-dev-data")
            .to_string_lossy()
            .into()
    }));
    let ui = PathBuf::from(arg(args, "--ui").unwrap_or_else(|| "ui".into()));
    let ui = match ui.canonicalize() {
        Ok(u) => u,
        Err(_) => {
            eprintln!("ui directory not found");
            return 1;
        }
    };
    let svc = match Service::new(&data) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot open data dir: {}", e);
            return 1;
        }
    };
    let token = random_token();
    let server = match tiny_http::Server::http(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bind failed: {}", e);
            return 1;
        }
    };
    let addr = server.server_addr().to_ip().unwrap();
    println!("LOGMIND_DEV_URL=http://{}/index.html#token={}", addr, token);
    use std::io::Write;
    let _ = std::io::stdout().flush();
    for mut req in server.incoming_requests() {
        let url = req.url().to_string();
        if req.method() == &tiny_http::Method::Post && url == "/api" {
            let auth_ok = req.headers().iter().any(|h| {
                h.field.equiv("Authorization")
                    && constant_eq(h.value.as_str(), &format!("Bearer {}", token))
            });
            if !auth_ok {
                let _ = req.respond(
                    tiny_http::Response::from_string("unauthorized").with_status_code(401),
                );
                continue;
            }
            let mut body = String::new();
            if std::io::Read::take(req.as_reader(), 80 * 1024 * 1024)
                .read_to_string(&mut body)
                .is_err()
            {
                let _ = req
                    .respond(tiny_http::Response::from_string("bad request").with_status_code(400));
                continue;
            }
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let out = svc.call(v["method"].as_str().unwrap_or(""), v["params"].clone());
            let _ = req.respond(
                tiny_http::Response::from_string(out.to_string()).with_header(
                    "Content-Type: application/json"
                        .parse::<tiny_http::Header>()
                        .unwrap(),
                ),
            );
            continue;
        }
        if req.method() != &tiny_http::Method::Get {
            let _ = req.respond(
                tiny_http::Response::from_string("method not allowed").with_status_code(405),
            );
            continue;
        }
        let rel = url
            .split(['?', '#'])
            .next()
            .unwrap_or("/")
            .trim_start_matches('/');
        let rel = if rel.is_empty() { "index.html" } else { rel };
        match safe_join(&ui, rel) {
            Some(p) => {
                let ct = match p.extension().and_then(|e| e.to_str()) {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js") => "text/javascript",
                    Some("css") => "text/css",
                    Some("woff2") => "font/woff2",
                    Some("svg") => "image/svg+xml",
                    Some("png") => "image/png",
                    _ => "application/octet-stream",
                };
                let data = std::fs::read(&p).unwrap_or_default();
                let _ = req.respond(
                    tiny_http::Response::from_data(data).with_header(
                        format!("Content-Type: {}", ct)
                            .parse::<tiny_http::Header>()
                            .unwrap(),
                    ),
                );
            }
            None => {
                let _ = req
                    .respond(tiny_http::Response::from_string("not found").with_status_code(404));
            }
        }
    }
    0
}

fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains("..") || rel.contains('\\') || rel.contains('\0') {
        return None;
    }
    let p = root.join(rel).canonicalize().ok()?;
    (p.starts_with(root) && p.is_file()).then_some(p)
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut f, &mut b);
    } else {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        for (i, x) in b.iter_mut().enumerate() {
            *x = (t >> (i % 16 * 8)) as u8 ^ (i as u8).wrapping_mul(97);
        }
    }
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_join_blocks_traversal() {
        let d = tempfile_dir();
        std::fs::write(d.join("index.html"), "x").unwrap();
        assert!(safe_join(&d, "index.html").is_some());
        assert!(safe_join(&d, "../etc/passwd").is_none());
        assert!(safe_join(&d, "nope.js").is_none());
        assert!(constant_eq("abc", "abc") && !constant_eq("abc", "abd") && !constant_eq("a", "ab"));
        assert_eq!(random_token().len(), 64);
    }
    fn tempfile_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("lm-cli-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }
}
