//! Failure-signature knowledge base used by the log analyzer and the RCA engine.
//!
//! Each signature describes a recognisable failure, whether it is typically a *root cause*
//! (an upstream condition) or a *symptom* (a downstream effect), and which other signatures it can
//! cause. Causal links are domain knowledge, so correlations derived from them are reported as
//! `Confidence::Medium` hypotheses backed by the ordering evidence, never as verified facts.

use crate::model::Severity;
use once_cell::sync::Lazy;
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Typically an upstream condition.
    Root,
    /// Intermediate failure: can be caused by a root, can cause symptoms.
    Intermediate,
    /// Typically a downstream effect.
    Symptom,
}

pub struct Signature {
    pub id: &'static str,
    pub title: &'static str,
    pub kind: Kind,
    pub severity: Severity,
    pub explanation: &'static str,
    pub root_cause: &'static str,
    pub impact: &'static str,
    pub fix: &'static str,
    pub causes: &'static [&'static str],
    pub re: Regex,
}

macro_rules! sig {
    ($id:expr, $title:expr, $kind:expr, $sev:expr, $re:expr, $exp:expr, $root:expr, $impact:expr, $fix:expr, [$($c:expr),*]) => {
        Signature { id: $id, title: $title, kind: $kind, severity: $sev, explanation: $exp, root_cause: $root, impact: $impact, fix: $fix, causes: &[$($c),*], re: Regex::new($re).unwrap() }
    };
}

const DOWNSTREAM: &[&str] = &[
    "http.5xx",
    "net.timeout",
    "retry",
    "null.reference",
    "process.crash",
    "db.pool_exhausted",
    "generic.error",
];

pub static SIGNATURES: Lazy<Vec<Signature>> = Lazy::new(|| {
    use Kind::*;
    use Severity::*;
    vec![
        sig!("disk.full", "Disk full", Root, Critical, r"(?i)(No space left on device|ENOSPC|disk (is )?full|Disk quota exceeded|There is not enough space on the disk)",
            "A write failed because the file system has no free space.", "Storage exhausted (logs, temp files, database growth).",
            "All components that write (database, logs, uploads, caches) fail, which cascades into crashes and request errors.",
            "Free space (rotate/compress logs, clean temp), then add monitoring and log retention.", ["db.connection_refused", "db.write_failed", "process.crash", "http.5xx", "generic.error", "fs.write_failed"]),
        sig!("mem.oom", "Out of memory", Root, Critical, r"(?i)(OutOfMemoryError|out of memory|Cannot allocate memory|\bMemoryError\b|OOMKilled|oom-killer|Killed process \d+|JavaScript heap out of memory|std::bad_alloc|GC overhead limit exceeded)",
            "The process could not allocate memory and was terminated or threw.", "Memory leak, unbounded cache/queue, or a heap limit too small for the workload.",
            "The process dies or thrashes; in-flight requests fail and clients time out.", "Capture a heap profile, bound caches/queues, and size the heap/container limit for the workload.", ["process.crash", "http.5xx", "net.timeout", "generic.error"]),
        sig!("dns.failure", "DNS resolution failure", Root, High, r"(?i)(ENOTFOUND|getaddrinfo (failed|ENOTFOUND)|Name or service not known|Temporary failure in name resolution|no such host|UnknownHostException|Could not resolve host)",
            "A host name could not be resolved to an address.", "Wrong host name in configuration, DNS outage, or missing network access.",
            "Every dependency behind that host is unreachable.", "Verify the host name in configuration and DNS/network reachability (nslookup).", ["net.connection_refused", "db.connection_refused", "net.timeout", "http.5xx", "retry", "generic.error"]),
        sig!("tls.failure", "TLS / certificate failure", Root, High, r"(?i)(certificate verify failed|SSLHandshakeException|x509: certificate|CERT_HAS_EXPIRED|certificate has expired|self[- ]signed certificate|PKIX path building failed|unable to get local issuer certificate|SSL routines)",
            "The TLS handshake failed while validating the peer certificate.", "Expired certificate, missing intermediate/CA, or host name mismatch.",
            "Secure connections to the dependency fail.", "Check certificate expiry and chain (openssl s_client -connect host:443); install the correct CA bundle.", ["http.5xx", "retry", "generic.error"]),
        sig!("port.in_use", "Port already in use", Root, High, r"(?i)(EADDRINUSE|address already in use|Only one usage of each socket address|bind\(\) to .* failed|Failed to bind to)",
            "The server could not listen because another process holds the port.", "A previous instance still running, or two services configured with the same port.",
            "The service never starts; clients get connection refused.", "Stop the other process (netstat -ano / lsof -i) or change the configured port.", ["process.crash", "net.connection_refused", "generic.error"]),
        sig!("config.missing", "Missing or invalid configuration", Root, High, r#"(?i)(KeyError: ['"][A-Z][A-Z0-9_]+['"]|environment variable [`'"]?[A-Z0-9_]+[`'"]? (is )?(not set|missing|undefined|required)|Missing required (config|configuration|setting|environment)|ImproperlyConfigured|ConfigurationError|Invalid configuration)"#,
            "The application could not find or parse a required configuration value.", "Missing environment variable or config entry for this environment.",
            "Startup fails, or dependent components are initialised with empty values (connections to wrong hosts, auth failures).", "Define the value in the environment/config file used by this deployment; validate config at startup.", ["auth.failed", "db.connection_refused", "net.connection_refused", "null.reference", "process.crash", "http.5xx", "generic.error"]),
        sig!("dep.missing", "Missing module / dependency", Root, High, r"(?i)(ModuleNotFoundError|No module named|Cannot find module|ClassNotFoundException|NoClassDefFoundError|ImportError:|Could not load file or assembly|DLL load failed|error while loading shared libraries|cannot open shared object file)",
            "Code tried to load a module/library that is not installed or not on the search path.", "Dependency missing from the manifest/lock file, not installed in this environment, or wrong version.",
            "The importing component fails to start; every feature depending on it is unavailable.", "Add the dependency to the manifest with a pinned version and reinstall; check the runtime environment (venv, node_modules, PATH).", ["process.crash", "http.5xx", "generic.error"]),
        sig!("fs.permission", "Permission denied", Root, High, r"(?i)(Permission denied|EACCES|\bEPERM\b|Access is denied|Access to the path .* is denied|UnauthorizedAccessException|AccessDeniedException|Operation not permitted)",
            "The OS refused access to a file, directory, socket or device.", "The process runs as a user without the needed rights, or file ownership/ACLs changed.",
            "Reads/writes fail; components depending on the resource fail.", "Fix ownership/ACLs of the resource or run the service with an account that has least-privilege access.", ["process.crash", "fs.write_failed", "http.5xx", "generic.error"]),
        sig!("fs.not_found", "File or path not found", Intermediate, Medium, r"(?i)(No such file or directory|\bENOENT\b|FileNotFoundException|FileNotFoundError|cannot find the (file|path) specified|Could not find file)",
            "A file or directory that the program expects does not exist.", "Wrong path in configuration, missing deployment artifact, or wrong working directory.",
            "Feature depending on the file fails.", "Check the configured path and that the file is deployed; use absolute paths derived from configuration.", ["process.crash", "http.5xx", "generic.error"]),
        sig!("db.connection_refused", "Database unreachable", Intermediate, High, r"(?i)((connection refused|ECONNREFUSED|could not connect|Connection timed out|Can't connect|Communications link failure|server closed the connection unexpectedly|is the server running).*(postgres|mysql|maria|mongo|redis|sql|database|\bdb\b|:5432|:3306|:27017|:6379|:1433)|(postgres|mysql|mongo|redis|database|\bdb\b|psycopg2|sqlalchemy|hikari|jdbc).*(connection refused|ECONNREFUSED|could not connect|Can't connect|Communications link failure|is the server running|OperationalError))",
            "The application could not open a connection to its database.", "Database server down, wrong host/port in configuration, network/firewall, or the database itself failed (disk/memory).",
            "Every request that needs data fails; connection pools fill with retries.", "Check the database process and its logs, then the host/port/credentials used by the application.", ["db.pool_exhausted", "http.5xx", "net.timeout", "retry", "null.reference", "generic.error"]),
        sig!("net.connection_refused", "Connection refused", Intermediate, High, r"(?i)(connection refused|ECONNREFUSED|actively refused|No connection could be made)",
            "A TCP connection was rejected: nothing is listening at the target address.", "Target service down or misconfigured host/port.",
            "Requests to that dependency fail.", "Verify the target service is running and the configured address is correct.", ["http.5xx", "retry", "net.timeout", "generic.error"]),
        sig!("db.pool_exhausted", "Connection pool exhausted", Intermediate, High, r"(?i)(pool exhausted|too many connections|connection pool .*(timeout|timed out)|remaining connection slots are reserved|QueuePool limit|Timeout waiting for connection|HikariPool.*Connection is not available)",
            "No database connection was available within the timeout.", "Connections leak, queries are slow, or the database is unreachable so connections never complete.",
            "Requests queue and time out.", "Look for an earlier database failure or slow queries; make sure connections are returned to the pool.", ["http.5xx", "net.timeout", "generic.error"]),
        sig!("db.deadlock", "Database deadlock", Intermediate, Medium, r"(?i)(deadlock detected|Deadlock found|was deadlocked on)",
            "Two transactions waited on each other and one was aborted.", "Inconsistent lock ordering between transactions.", "Aborted transactions; retries add load.", "Access tables/rows in a consistent order and keep transactions short.", ["http.5xx", "retry"]),
        sig!("auth.failed", "Authentication / authorization failure", Intermediate, High, r"(?i)(authentication failed|password authentication failed|Access denied for user|invalid credentials|401 Unauthorized|403 Forbidden|invalid_grant|token (has )?expired|JWT expired|Login failed for user)",
            "Credentials were rejected by a dependency.", "Wrong, rotated or expired credentials, or missing configuration.", "All calls to that dependency fail.", "Check the credentials configured for this environment and their expiry.", ["http.5xx", "retry", "generic.error"]),
        sig!("null.reference", "Null / undefined dereference", Intermediate, High, r"(?i)(NullPointerException|NullReferenceException|Cannot read propert(y|ies) of (undefined|null)|'NoneType' object (has no attribute|is not subscriptable)|nil pointer dereference|undefined is not an object|null is not an object)",
            "Code used a value that was null/None/undefined.", "A previous step returned nothing (often because an earlier call failed) or a missing check.",
            "The request or job fails.", "Find where the value should have been set; check the earlier failure in the same request, and add explicit handling.", ["http.5xx", "process.crash", "generic.error"]),
        sig!("name.error", "Undefined name at runtime", Intermediate, High, r"(?i)(NameError: name '\w+' is not defined|ReferenceError: \w+ is not defined|cannot find symbol)",
            "Code referenced a variable or function that does not exist.", "Typo or missing import/definition in source code.", "The code path always fails.", "Fix the reference in the source file indicated by the stack trace.", ["http.5xx", "process.crash", "generic.error"]),
        sig!("process.crash", "Process crash / fatal error", Symptom, Critical, r"(?i)(core dumped|panicked at|^panic: |fatal error:|Unhandled exception|uncaughtException|Segmentation fault|SIGSEGV|SIGABRT|exited with code [1-9]|terminated unexpectedly)",
            "The process terminated abnormally.", "An unhandled error; see the preceding failure.", "Service unavailable until restarted.", "Fix the preceding error; add supervision and crash reporting.", ["http.5xx", "net.connection_refused", "generic.error"]),
        sig!("net.timeout", "Timeout", Symptom, Medium, r"(?i)(timed? ?out|ETIMEDOUT|deadline exceeded|Read timed out|SocketTimeoutException|TimeoutError|context deadline)",
            "An operation did not complete in the allowed time.", "A slow or unavailable dependency, resource exhaustion, or a timeout set too low.", "Requests fail or are retried, adding load.", "Look for an earlier failure in the dependency; tune timeouts only after the cause is understood.", ["http.5xx", "retry"]),
        sig!("http.5xx", "HTTP 5xx responses", Symptom, Medium, r#"(?i)(" 5\d\d \d|\bstatus[=: ]+5\d\d\b|\bHTTP/\d(\.\d)?"?\s+5\d\d\b|Internal Server Error|502 Bad Gateway|503 Service Unavailable|504 Gateway Time-?out|\b5\d\d (Internal|Bad Gateway|Service Unavailable))"#,
            "The server answered requests with an error status.", "A failure inside the server or one of its dependencies.", "Users see errors.", "Investigate the earliest error preceding the 5xx responses.", []),
        sig!("retry", "Retries / circuit breaker", Symptom, Low, r"(?i)(retrying|retry attempt|will retry|attempt \d+ of \d+|circuit breaker (is )?open|backing off)",
            "The application is retrying a failed operation.", "An upstream failure.", "Extra load and latency.", "Investigate the failure being retried.", []),
        sig!("build.error", "Build / compile error", Root, High, r"(?i)(error\[E\d{4}\]|error TS\d{4}|error CS\d{4}|\berror: |SyntaxError:|compilation failed|BUILD FAILED|npm ERR!|\[ERROR\] Failed to execute goal|make: \*\*\*)",
            "The build failed to compile or package the project.", "Source error, missing dependency, or toolchain mismatch.", "No artifact is produced; later build steps fail.", "Fix the first compiler error reported; later errors are often consequences.", ["build.followup", "generic.error"]),
        sig!("rate.limited", "Rate limited", Intermediate, Medium, r"(?i)(429 Too Many Requests|rate limit(ed)? exceeded|Too Many Requests|throttl(ed|ing))",
            "A dependency rejected requests because a quota was exceeded.", "Request volume above quota, or a retry storm.", "Requests to the dependency fail until the window resets.", "Respect Retry-After, add backoff/jitter, or raise the quota.", ["http.5xx", "retry"]),
        sig!("disk.failing", "Failing disk / storage errors", Root, Critical, r"(?i)(has a bad block|I/O device error|cyclic redundancy check|Reallocated.?Sector|uncorrectable (read )?error|blk_update_request: (critical medium|I/O) error|Buffer I/O error on dev|SMART (failure|error) predicted|KERNEL_DATA_INPAGE_ERROR|was retried|Reset to device, \\Device\\RaidPort)",
            "The storage device reported read/write errors or timeouts.", "A failing disk/SSD, cable, enclosure or storage controller driver.",
            "Reads and writes fail or stall; applications, services and the OS crash or freeze; data loss is possible.", "Back up data immediately, check SMART health, replace the cable or disk.", ["db.connection_refused", "process.crash", "service.failed", "win.bugcheck", "win.unexpected_shutdown", "fs.not_found", "generic.error", "net.timeout"]),
        sig!("hw.failure", "Hardware error", Root, Critical, r"(?i)(WHEA-Logger|WHEA_UNCORRECTABLE_ERROR|Machine Check Exception|mce: \[Hardware Error\]|A fatal hardware error has occurred)",
            "The CPU, memory or bus reported a hardware error.", "Unstable overclock/XMP, overheating, power or a failing component.",
            "Random crashes, blue screens and data corruption.", "Remove overclocks, check temperatures and power, test RAM, update BIOS.", ["win.bugcheck", "process.crash", "win.unexpected_shutdown", "generic.error"]),
        sig!("win.bugcheck", "Blue screen (bug check)", Intermediate, Critical, r"(?i)(rebooted from a bugcheck|The bugcheck was|\bBSOD\b|blue screen|STOP: 0x[0-9a-f]{8})",
            "Windows stopped with a bug check (blue screen).", "A kernel driver fault or hardware problem; see the stop code.",
            "The whole machine restarts; every service on it fails until it is back.", "Analyze the memory dump (WinDbg !analyze -v) and fix the driver/hardware it names.", ["win.unexpected_shutdown", "service.failed", "process.crash", "generic.error"]),
        sig!("win.unexpected_shutdown", "Unexpected shutdown / reboot", Symptom, High, r"(?i)(rebooted without cleanly shutting down|previous system shutdown at .{0,60} was unexpected)",
            "The system restarted without a clean shutdown.", "Power loss, hard hang or a crash.", "Unsaved work and in-flight transactions are lost.", "Find the trigger just before the reboot (power, bug check, disk, overheating).", []),
        sig!("fs.locked", "File in use / sharing violation", Intermediate, Medium, r"(?i)(being used by another process|sharing violation|\bEBUSY\b|resource busy|Text file busy)",
            "A file could not be opened, replaced or deleted because another process holds it.", "Another instance, an editor, antivirus, backup or indexer has the file open.",
            "Saves, updates, builds or installs fail.", "Find the locking process (Resource Monitor > Associated Handles) and close it, or retry with back-off.", ["install.failed", "build.error", "process.crash", "generic.error"]),
        sig!("config.invalid", "Invalid configuration file", Root, High, r"(?i)(configuration data for the page is invalid|Configuration system failed to initialize|Unrecognized configuration section|malformed configuration)",
            "A configuration file could not be parsed or contains an unknown section.", "Malformed XML/JSON or a section that requires a component that is not installed.",
            "The application or site cannot start.", "Validate the configuration file and install missing components.", ["process.crash", "http.5xx", "service.failed", "generic.error"]),
        sig!("service.failed", "Service failed", Intermediate, High, r"(?i)(service (failed to start|terminated unexpectedly|terminated with the following)|failed to start service|entered failed state|Failed with result 'exit-code'|application pool .{0,60} (is being automatically disabled|has been disabled))",
            "A background service did not start or stopped unexpectedly.", "Startup error, wrong account/credentials, missing dependency or crash.",
            "Everything that depends on the service fails.", "Read the service's own error and the crash events at the same time.", ["http.5xx", "net.connection_refused", "db.connection_refused", "net.timeout", "generic.error"]),
        sig!("install.failed", "Installation failed", Intermediate, High, r"(?i)(Installation failed|installation (was )?unsuccessful|Return value 3\b|Setup failed|Installation success or error status: 1603)",
            "An installer or update failed.", "A failing installer action, missing prerequisite, locked file or insufficient permissions.",
            "The software or update is missing or partially installed.", "Open the installer's verbose log and read the lines just before the failure.", ["dep.missing", "process.crash", "generic.error"]),
        sig!("perf.slow", "Slow operation", Symptom, Low, r"(?i)(slow query|took \d{4,}\s?ms|duration[=: ]+\d{4,}\s?ms|exceeded \d+\s?ms)",
            "An operation took longer than expected.", "Missing index, lock contention, resource pressure.", "Higher latency; may cascade into timeouts.", "Profile the operation; check indexes and resource usage.", ["net.timeout"]),
    ]
});

pub fn match_signatures(text: &str) -> Vec<&'static Signature> {
    let mut v: Vec<&Signature> = SIGNATURES.iter().filter(|s| s.re.is_match(text)).collect();
    // A database-specific match supersedes the generic connection refused.
    if v.iter().any(|s| s.id == "db.connection_refused") {
        v.retain(|s| s.id != "net.connection_refused");
    }
    v
}

pub fn get(id: &str) -> Option<&'static Signature> {
    SIGNATURES.iter().find(|s| s.id == id)
}

/// Can a failure with signature `a` plausibly cause a failure with signature `b`?
pub fn can_cause(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    match get(a) {
        Some(s) => {
            s.causes.contains(&b)
                || (s.kind == Kind::Root && DOWNSTREAM.contains(&b) && b != "db.pool_exhausted")
        }
        None => false,
    }
}

pub fn rank(kind: Kind) -> u8 {
    match kind {
        Kind::Root => 0,
        Kind::Intermediate => 1,
        Kind::Symptom => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signatures_match_examples() {
        let ids = |t: &str| match_signatures(t).iter().map(|s| s.id).collect::<Vec<_>>();
        assert_eq!(ids("psycopg2.OperationalError: could not connect to server: Connection refused (127.0.0.1:5432)"), vec!["db.connection_refused"]);
        assert!(ids("write /var/lib/x: no space left on device").contains(&"disk.full"));
        assert!(ids("GET /api 503 Service Unavailable").contains(&"http.5xx"));
        assert!(
            ids("TypeError: Cannot read properties of undefined (reading 'id')")
                .contains(&"null.reference")
        );
        assert!(ids("INFO server started").is_empty());
        assert!(can_cause("disk.full", "db.connection_refused"));
        assert!(can_cause("db.connection_refused", "http.5xx"));
        assert!(!can_cause("http.5xx", "db.connection_refused"));
    }
}
