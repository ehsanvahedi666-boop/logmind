//! Cross-language security rules and secret detection.
//!
//! Rules are deterministic pattern checks evaluated on comment-stripped code lines. Because they
//! are patterns rather than data-flow analysis, most carry `Confidence::Medium`: they identify a
//! dangerous construct, not a proven exploitable vulnerability.

use super::{code_only, Analyzer};
use crate::detect::{FileKind, Lang};
use crate::input::SourceFile;
use crate::model::*;
use crate::redact;
use once_cell::sync::Lazy;
use regex::Regex;

struct Rule {
    id: &'static str,
    langs: &'static [Lang],
    re: &'static str,
    /// Match against the raw line (strings included) instead of comment/string-stripped code.
    raw: bool,
    sev: Severity,
    conf: Confidence,
    cat: Category,
    title: &'static str,
    why: &'static str,
    fix: &'static str,
}

use Lang::*;
const JS: &[Lang] = &[JavaScript, TypeScript, Tsx];

static RULES: &[Rule] = &[
    // Python
    Rule { id: "sec.py.eval", langs: &[Python], re: r"\b(eval|exec)\s*\(", raw: false, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "Dynamic code execution with eval/exec", why: "If any part of the argument is influenced by input, an attacker can execute arbitrary Python code.", fix: "Use ast.literal_eval for literals, or explicit parsing/dispatch tables." },
    Rule { id: "sec.py.shell_true", langs: &[Python], re: r"subprocess\.\w+\(.*shell\s*=\s*True", raw: false, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "subprocess with shell=True", why: "The command string is interpreted by the shell; interpolated values allow command injection.", fix: "Pass the command as a list of arguments and keep shell=False." },
    Rule { id: "sec.py.os_system", langs: &[Python], re: r"\bos\.(system|popen)\s*\(", raw: false, sev: Severity::Medium, conf: Confidence::Medium, cat: Category::Security, title: "os.system / os.popen runs a shell command", why: "Shell interpretation of interpolated values enables command injection.", fix: "Use subprocess.run([...]) with an argument list." },
    Rule { id: "sec.py.pickle", langs: &[Python], re: r"\b(pickle|cPickle|dill)\.loads?\s*\(", raw: false, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "Unpickling data can execute code", why: "pickle.load(s) executes arbitrary code embedded in the payload; never unpickle untrusted data.", fix: "Use JSON or another data-only format for untrusted input." },
    Rule { id: "sec.py.yaml_load", langs: &[Python], re: r"\byaml\.load\s*\((?:[^)](?!Loader))*\)?$|\byaml\.load\s*\([^,)]*\)", raw: false, sev: Severity::Medium, conf: Confidence::High, cat: Category::Security, title: "yaml.load without a safe Loader", why: "With the default/full loader, YAML tags can construct arbitrary Python objects.", fix: "Use yaml.safe_load(...)." },
    Rule { id: "sec.py.verify_false", langs: &[Python], re: r"verify\s*=\s*False", raw: false, sev: Severity::High, conf: Confidence::High, cat: Category::Security, title: "TLS certificate verification disabled", why: "Disabling verification allows man-in-the-middle interception of the connection.", fix: "Remove verify=False; if a private CA is used, pass verify='/path/ca.pem'." },
    Rule { id: "sec.py.sql_format", langs: &[Python], re: r#"\.(execute|executemany|raw|query|executescript)\s*\(\s*(f["']|["'][^"']*\b(SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*(%|\+|\.format))"#, raw: true, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "SQL built with string formatting", why: "Values formatted into SQL text allow SQL injection.", fix: "Use parameterised queries: cursor.execute(\"... WHERE id = %s\", (id,))." },
    Rule { id: "sec.py.mktemp", langs: &[Python], re: r"tempfile\.mktemp\s*\(", raw: false, sev: Severity::Medium, conf: Confidence::High, cat: Category::Security, title: "Insecure temporary file (tempfile.mktemp)", why: "mktemp returns a name without creating the file — a race allows another process to create it first.", fix: "Use tempfile.NamedTemporaryFile or mkstemp." },
    Rule { id: "sec.py.debug_true", langs: &[Python], re: r"^\s*DEBUG\s*=\s*True\b", raw: false, sev: Severity::Low, conf: Confidence::Medium, cat: Category::Configuration, title: "DEBUG = True", why: "Debug mode in production exposes stack traces, settings and sometimes an interactive console.", fix: "Read DEBUG from the environment and default to False." },
    // JavaScript / TypeScript
    Rule { id: "sec.js.eval", langs: JS, re: r"\beval\s*\(|\bnew\s+Function\s*\(", raw: false, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "Dynamic code execution (eval / new Function)", why: "Strings evaluated as code allow script injection if any part comes from input.", fix: "Use JSON.parse for data, or explicit dispatch instead of generated code." },
    Rule { id: "sec.js.innerhtml", langs: JS, re: r"\.(innerHTML|outerHTML)\s*\+?=|dangerouslySetInnerHTML|document\.write\s*\(", raw: false, sev: Severity::Medium, conf: Confidence::Medium, cat: Category::Security, title: "HTML injection sink (innerHTML / document.write)", why: "Assigning HTML strings executes embedded scripts/handlers — a cross-site scripting (XSS) vector when data is not sanitised.", fix: "Use textContent, or sanitise with a vetted library before inserting HTML." },
    Rule { id: "sec.js.child_exec", langs: JS, re: r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[^,)]*\+)", raw: true, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "Shell command built from interpolated values", why: "child_process.exec runs the string in a shell; interpolation allows command injection.", fix: "Use execFile/spawn with an argument array." },
    Rule { id: "sec.js.tls_off", langs: JS, re: r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", raw: true, sev: Severity::High, conf: Confidence::High, cat: Category::Security, title: "TLS certificate verification disabled", why: "Connections can be intercepted by a man-in-the-middle.", fix: "Remove the override; configure the trusted CA instead." },
    // PHP
    Rule { id: "sec.php.exec_input", langs: &[Php], re: r"\b(system|exec|shell_exec|passthru|popen|proc_open|eval|assert)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)", raw: true, sev: Severity::Critical, conf: Confidence::High, cat: Category::Security, title: "Request input passed to code/command execution", why: "User-controlled request parameters reach a command or code execution function: remote code execution.", fix: "Never pass request data to these functions; use allow-lists and escapeshellarg as a last resort." },
    Rule { id: "sec.php.include_input", langs: &[Php], re: r"\b(include|require)(_once)?\s*\(?.*\$_(GET|POST|REQUEST|COOKIE)", raw: true, sev: Severity::Critical, conf: Confidence::High, cat: Category::Security, title: "File inclusion controlled by request input", why: "Local/remote file inclusion lets an attacker execute arbitrary files.", fix: "Map allowed values to fixed file names." },
    Rule { id: "sec.php.sql_input", langs: &[Php], re: r#"(mysql_query|mysqli_query|->query)\s*\(.*\$_(GET|POST|REQUEST)"#, raw: true, sev: Severity::Critical, conf: Confidence::High, cat: Category::Security, title: "SQL query contains raw request input", why: "Direct SQL injection.", fix: "Use prepared statements (PDO/mysqli with bound parameters)." },
    // Java / C#
    Rule { id: "sec.java.sql_concat", langs: &[Java, CSharp], re: r#"(executeQuery|executeUpdate|prepareStatement|createStatement\(\)\.execute|SqlCommand)\s*\(\s*"[^"]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+"#, raw: true, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "SQL built by string concatenation", why: "Concatenated values allow SQL injection.", fix: "Use PreparedStatement / parameterised SqlCommand." },
    Rule { id: "sec.java.runtime_exec", langs: &[Java], re: r"Runtime\.getRuntime\(\)\.exec\s*\(", raw: false, sev: Severity::Medium, conf: Confidence::Medium, cat: Category::Security, title: "Runtime.exec runs an OS command", why: "Interpolated arguments may allow command injection.", fix: "Use ProcessBuilder with a fixed command and validated arguments." },
    Rule { id: "sec.java.deserialize", langs: &[Java], re: r"new\s+ObjectInputStream\s*\(", raw: false, sev: Severity::Medium, conf: Confidence::Medium, cat: Category::Security, title: "Java native deserialization", why: "Deserialising untrusted streams enables gadget-chain remote code execution.", fix: "Use a data format (JSON) or an ObjectInputFilter allow-list." },
    Rule { id: "sec.cs.binaryformatter", langs: &[CSharp], re: r"\bBinaryFormatter\b", raw: false, sev: Severity::High, conf: Confidence::High, cat: Category::Security, title: "BinaryFormatter is insecure", why: "Microsoft documents BinaryFormatter as unsafe for any input; it allows remote code execution.", fix: "Use System.Text.Json or another safe serializer." },
    Rule { id: "sec.weak_hash", langs: &[Python, JavaScript, TypeScript, Java, CSharp, Go, Php], re: r#"(hashlib\.(md5|sha1)\b|createHash\(\s*['"](md5|sha1)['"]|MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"|\b(MD5|SHA1)\.Create\(|crypto/(md5|sha1)"|\bmd5\s*\(\s*\$)"#, raw: true, sev: Severity::Low, conf: Confidence::Medium, cat: Category::Security, title: "Weak hash algorithm (MD5/SHA-1)", why: "MD5 and SHA-1 are broken for collision resistance and unsuitable for passwords or signatures.", fix: "Use SHA-256 for integrity; use bcrypt/scrypt/Argon2 for passwords." },
    // C / C++
    Rule { id: "sec.c.gets", langs: &[C, Cpp], re: r"\bgets\s*\(", raw: false, sev: Severity::Critical, conf: Confidence::High, cat: Category::Security, title: "gets() — unbounded buffer read", why: "gets cannot limit input length; any long line overflows the buffer. Removed from C11.", fix: "Use fgets(buf, sizeof buf, stdin)." },
    Rule { id: "sec.c.unbounded_copy", langs: &[C, Cpp], re: r"\b(strcpy|strcat|sprintf|vsprintf)\s*\(", raw: false, sev: Severity::Medium, conf: Confidence::Medium, cat: Category::Security, title: "Unbounded string copy/format", why: "No destination size check: buffer overflow if the source is longer than expected.", fix: "Use snprintf / strncpy with explicit sizes (or strlcpy where available)." },
    Rule { id: "sec.c.scanf_s", langs: &[C, Cpp], re: r#"scanf\s*\(\s*"[^"]*%s"#, raw: true, sev: Severity::High, conf: Confidence::High, cat: Category::Security, title: "scanf(\"%s\") without width", why: "Reads an unbounded word into a fixed buffer.", fix: "Specify a width, e.g. %63s for a 64-byte buffer." },
    Rule { id: "sec.c.system", langs: &[C, Cpp], re: r"\bsystem\s*\(", raw: false, sev: Severity::Medium, conf: Confidence::Medium, cat: Category::Security, title: "system() executes a shell command", why: "Shell interpretation enables command injection with interpolated input.", fix: "Use execve-family functions with fixed paths and arguments." },
    // Go / Rust
    Rule { id: "sec.go.tls_skip", langs: &[Go], re: r"InsecureSkipVerify\s*:\s*true", raw: false, sev: Severity::High, conf: Confidence::High, cat: Category::Security, title: "TLS verification disabled (InsecureSkipVerify)", why: "Allows man-in-the-middle interception.", fix: "Remove it; add the CA to RootCAs if needed." },
    Rule { id: "sec.go.sql_sprintf", langs: &[Go], re: r"\.(Query|QueryRow|Exec)(Context)?\s*\(\s*(ctx\s*,\s*)?fmt\.Sprintf", raw: false, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "SQL built with fmt.Sprintf", why: "Formatted values allow SQL injection.", fix: "Use placeholders ($1 / ?) and pass values as arguments." },
    Rule { id: "sec.rust.tls_off", langs: &[Rust], re: r"danger_accept_invalid_(certs|hostnames)\s*\(\s*true", raw: false, sev: Severity::High, conf: Confidence::High, cat: Category::Security, title: "TLS verification disabled", why: "Allows man-in-the-middle interception.", fix: "Remove the override; add the CA certificate explicitly." },
    // Shell / PowerShell
    Rule { id: "sec.sh.curl_pipe", langs: &[Bash], re: r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b", raw: true, sev: Severity::High, conf: Confidence::High, cat: Category::Security, title: "Remote script piped directly into a shell", why: "Executes whatever the server returns, with no integrity check — a supply-chain risk.", fix: "Download, verify a checksum/signature, then execute." },
    Rule { id: "sec.sh.rm_var", langs: &[Bash], re: r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(\$\w+|\$\{\w+\})/?(\s|$)", raw: true, sev: Severity::High, conf: Confidence::Medium, cat: Category::Reliability, title: "rm -rf on an unquoted/unchecked variable", why: "If the variable is empty, the command deletes from the current or root directory.", fix: "Use \"${VAR:?}\" to abort when empty and quote the expansion." },
    Rule { id: "sec.sh.chmod777", langs: &[Bash], re: r"chmod\s+(-R\s+)?0?777", raw: false, sev: Severity::Medium, conf: Confidence::High, cat: Category::Security, title: "World-writable permissions (chmod 777)", why: "Any local user can modify the files.", fix: "Grant the minimum needed (e.g. 755 / 644)." },
    Rule { id: "sec.ps.iex", langs: &[PowerShell], re: r"(?i)\b(Invoke-Expression|iex)\b", raw: false, sev: Severity::High, conf: Confidence::Medium, cat: Category::Security, title: "Invoke-Expression executes a string as code", why: "Command injection when the string contains external data; common in malware download cradles.", fix: "Call commands directly with parameters; avoid building code strings." },
    Rule { id: "sec.ps.bypass", langs: &[PowerShell], re: r"(?i)-ExecutionPolicy\s+Bypass", raw: false, sev: Severity::Medium, conf: Confidence::High, cat: Category::Security, title: "Execution policy bypass", why: "Disables PowerShell's script-signing safeguard.", fix: "Sign scripts or set a scoped policy (RemoteSigned)." },
    // SQL
    Rule { id: "sql.delete_no_where", langs: &[Sql], re: r"(?i)^\s*DELETE\s+FROM\s+[\w.\x22`\[\]]+\s*;", raw: false, sev: Severity::High, conf: Confidence::High, cat: Category::Reliability, title: "DELETE without WHERE deletes every row", why: "The statement removes all rows of the table.", fix: "Add a WHERE clause (or use TRUNCATE intentionally)." },
    Rule { id: "sql.update_no_where", langs: &[Sql], re: r"(?i)^\s*UPDATE\s+[\w.\x22`\[\]]+\s+SET\s+[^;]*;\s*$", raw: true, sev: Severity::High, conf: Confidence::Medium, cat: Category::Reliability, title: "UPDATE without WHERE modifies every row", why: "No WHERE clause on this single-line UPDATE.", fix: "Add a WHERE clause." },
    Rule { id: "sql.grant_all", langs: &[Sql], re: r"(?i)\bGRANT\s+ALL\b", raw: false, sev: Severity::Medium, conf: Confidence::High, cat: Category::Security, title: "GRANT ALL privileges", why: "Violates least privilege.", fix: "Grant only the required privileges." },
    Rule { id: "sql.select_star", langs: &[Sql], re: r"(?i)\bSELECT\s+\*\s+FROM\b", raw: false, sev: Severity::Info, conf: Confidence::Verified, cat: Category::Performance, title: "SELECT * fetches every column", why: "Transfers unused columns and breaks when the schema changes.", fix: "List the needed columns." },
    Rule { id: "sql.leading_wildcard", langs: &[Sql], re: r"(?i)\bLIKE\s+'%", raw: true, sev: Severity::Low, conf: Confidence::High, cat: Category::Performance, title: "LIKE with a leading wildcard cannot use an index", why: "Forces a full scan on large tables.", fix: "Use a full-text index or anchor the pattern." },
    // HTML
    Rule { id: "html.mixed_content", langs: &[Html], re: r#"(?i)<(script|link|iframe|form)\b[^>]*(src|href|action)\s*=\s*["']http://"#, raw: true, sev: Severity::Medium, conf: Confidence::High, cat: Category::Security, title: "Resource loaded over plain HTTP", why: "Can be modified in transit; browsers block it on HTTPS pages.", fix: "Use https:// or a relative URL." },
    Rule { id: "html.blank_noopener", langs: &[Html], re: r#"(?i)<a\b[^>]*target\s*=\s*["']_blank["'](?:(?!rel\s*=)[^>])*>"#, raw: true, sev: Severity::Low, conf: Confidence::Medium, cat: Category::Security, title: "target=_blank without rel=noopener", why: "Older browsers give the new page access to window.opener (reverse tabnabbing).", fix: "Add rel=\"noopener noreferrer\"." },
];

static COMPILED: Lazy<Vec<(usize, Regex)>> = Lazy::new(|| {
    RULES
        .iter()
        .enumerate()
        .filter_map(|(i, r)| match fancy(r.re) {
            Some(re) => Some((i, re)),
            None => None,
        })
        .collect()
});

/// The regex crate has no look-around; rules using it are rewritten here into a simple form.
fn fancy(p: &str) -> Option<Regex> {
    let simplified = match p {
        x if x.contains("(?!Loader)") => r"\byaml\.load\s*\(".to_string(),
        x if x.contains("(?!rel") => {
            r#"(?i)<a\b[^>]*target\s*=\s*["']_blank["'][^>]*>"#.to_string()
        }
        x => x.to_string(),
    };
    Regex::new(&simplified).ok()
}

pub struct SecurityAnalyzer;

impl Analyzer for SecurityAnalyzer {
    fn id(&self) -> &'static str {
        "security"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        matches!(f.kind, FileKind::Code(_))
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        let FileKind::Code(lang) = f.kind else {
            return vec![];
        };
        let comment = lang.line_comment();
        let mut out = vec![];
        let mut in_block_comment = false;
        for l in 1..=f.line_count() {
            let raw = f.line(l);
            let trimmed = raw.trim_start();
            // Skip block comments for C-like languages (approximation, documented).
            if comment == "//" {
                if in_block_comment {
                    if raw.contains("*/") {
                        in_block_comment = false;
                    }
                    continue;
                }
                if trimmed.starts_with("/*") && !raw.contains("*/") {
                    in_block_comment = true;
                    continue;
                }
            }
            if !comment.is_empty() && trimmed.starts_with(comment) {
                continue;
            }
            let code = if comment.is_empty() {
                raw.to_string()
            } else {
                code_only(raw, comment)
            };
            for (i, re) in COMPILED.iter() {
                let r = &RULES[*i];
                if !r.langs.contains(&lang) {
                    continue;
                }
                let hay = if r.raw { raw } else { code.as_str() };
                let Some(m) = re.find(hay) else { continue };
                if r.id == "sec.py.yaml_load"
                    && (raw.contains("Loader=yaml.SafeLoader")
                        || raw.contains("SafeLoader")
                        || raw.contains("CSafeLoader"))
                {
                    continue;
                }
                if r.id == "html.blank_noopener" && raw.to_ascii_lowercase().contains("noopener") {
                    continue;
                }
                let col = raw
                    .find(m.as_str())
                    .map(|b| raw[..b].chars().count() as u32 + 1)
                    .unwrap_or(1);
                let mut fd = Finding::new(
                    r.id, "security", r.cat, r.sev, r.conf, r.title, &f.path, l, col,
                )
                .end(l, col + m.as_str().chars().count() as u32)
                .explain(r.why)
                .cause(
                    format!("Matched construct `{}`.", m.as_str().trim()),
                    "Use of an inherently dangerous API or pattern.",
                )
                .impact(r.why)
                .recommend(r.fix)
                .evidence(Evidence::at(
                    "pattern",
                    format!("rule {} matched `{}`", r.id, m.as_str().trim()),
                    &f.path,
                    l,
                ));
                fd.verification_method = "Pattern rule: re-run analysis after the change; manual review is needed to confirm exploitability.".into();
                fd.code_context = redact::redact(&f.context(l, 2));
                out.push(fd);
            }
        }
        out
    }
}

// ───────────────────────────── Secrets ─────────────────────────────

struct SecretRule {
    id: &'static str,
    re: Regex,
    title: &'static str,
    group: usize,
    sev: Severity,
    conf: Confidence,
}

static SECRET_RULES: Lazy<Vec<SecretRule>> = Lazy::new(|| {
    let r = |id, re: &str, title, group, sev, conf| SecretRule {
        id,
        re: Regex::new(re).unwrap(),
        title,
        group,
        sev,
        conf,
    };
    vec![
        r(
            "secret.private_key",
            r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----",
            "Private key embedded in file",
            0,
            Severity::Critical,
            Confidence::Verified,
        ),
        r(
            "secret.aws_key",
            r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
            "AWS access key ID",
            1,
            Severity::Critical,
            Confidence::High,
        ),
        r(
            "secret.github_token",
            r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
            "GitHub token",
            1,
            Severity::Critical,
            Confidence::High,
        ),
        r(
            "secret.slack_token",
            r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
            "Slack token",
            1,
            Severity::High,
            Confidence::High,
        ),
        r(
            "secret.google_api",
            r"\b(AIza[0-9A-Za-z_\-]{35})\b",
            "Google API key",
            1,
            Severity::High,
            Confidence::High,
        ),
        r(
            "secret.stripe",
            r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b",
            "Stripe live secret key",
            1,
            Severity::Critical,
            Confidence::High,
        ),
        r(
            "secret.anthropic_openai",
            r"\b(sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,})\b",
            "AI provider API key",
            1,
            Severity::Critical,
            Confidence::High,
        ),
        r(
            "secret.jwt",
            r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
            "JSON Web Token",
            1,
            Severity::Medium,
            Confidence::High,
        ),
        r(
            "secret.url_password",
            r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:([^\s@/]{3,})@[^\s]+",
            "Password embedded in connection URL",
            1,
            Severity::High,
            Confidence::High,
        ),
        r(
            "secret.assignment",
            r#"(?i)\b([a-z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_]*)\b["']?\s*[:=]\s*["']?([^\s"'#,;]{6,})"#,
            "Hard-coded credential",
            2,
            Severity::High,
            Confidence::Medium,
        ),
    ]
});

const PLACEHOLDERS: &[&str] = &[
    "changeme",
    "change_me",
    "example",
    "xxxx",
    "your_",
    "your-",
    "<",
    "${",
    "{{",
    "%(",
    "process.env",
    "os.environ",
    "getenv",
    "env(",
    "placeholder",
    "dummy",
    "redacted",
    "*****",
    "none",
    "null",
    "true",
    "false",
    "secret_key_here",
    "password123",
    "config.",
    "settings.",
    "input(",
    "getpass",
    "request.",
    "args.",
    "self.",
    "this.",
];

pub struct SecretAnalyzer;

impl Analyzer for SecretAnalyzer {
    fn id(&self) -> &'static str {
        "secrets"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        f.kind.is_text() && !f.text.is_empty()
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        scan_secrets(f, &f.text, 1)
    }
}

/// Scan arbitrary text (also used for text extracted from DOCX/XLSX). `line_base` offsets lines.
pub fn scan_secrets(f: &SourceFile, text: &str, line_base: u32) -> Vec<Finding> {
    let mut out = vec![];
    for (i, line) in text.lines().enumerate() {
        if out.len() >= 100 {
            break;
        }
        if line.len() > 4000 {
            continue;
        }
        let lno = line_base + i as u32;
        for r in SECRET_RULES.iter() {
            let Some(c) = r.re.captures(line) else {
                continue;
            };
            let Some(val) = c.get(r.group) else { continue };
            let v = val.as_str();
            let lower = v.to_ascii_lowercase();
            if r.id == "secret.assignment" {
                let key = c
                    .get(1)
                    .map(|m| m.as_str().to_ascii_lowercase())
                    .unwrap_or_default();
                if PLACEHOLDERS.iter().any(|p| lower.contains(p))
                    || v.chars().all(|ch| ch == '*' || ch == 'x' || ch == 'X')
                    || [
                        "_file", "_path", "_env", "_header", "_name", "_length", "_len", "_hash",
                        "_url", "_id", "_field", "_type", "_policy", "_expiry", "_ttl",
                    ]
                    .iter()
                    .any(|s| key.ends_with(s))
                    || v.starts_with('$')
                    || v.ends_with('(')
                    || v.contains("()")
                    || (!v.chars().any(|c| c.is_ascii_digit()) && v.len() < 10)
                {
                    continue;
                }
                if matches!(f.kind, FileKind::Code(_))
                    && !line.contains('"')
                    && !line.contains('\'')
                {
                    continue; // assignments of variables, not literals
                }
            }
            if r.id == "secret.url_password"
                && (PLACEHOLDERS.iter().any(|p| lower.contains(p))
                    || lower == "pass"
                    || lower == "password")
            {
                continue;
            }
            let col = line[..val.start()].chars().count() as u32 + 1;
            let masked = redact::mask(v);
            let mut fd = Finding::new(r.id, "secrets", Category::Secret, r.sev, r.conf, format!("{}: {}", r.title, masked), &f.path, lno, col)
                .end(lno, col + v.chars().count() as u32)
                .explain("A credential appears in plain text. Anyone with access to this file, its history, backups or logs can use it. The value is masked in LogMind's output.")
                .cause("Secret stored in a file instead of a secret manager or environment.", "Credential committed or logged.")
                .impact("Account or infrastructure compromise; secrets in version control remain in history even after deletion.")
                .recommend("Revoke/rotate the credential, remove it from the file (and history), and load it from a secret store or environment variable.")
                .evidence(Evidence::at("pattern", format!("{} (value masked: {})", r.id, masked), &f.path, lno));
            fd.verification_method = "Confirm with the credential owner whether the value is live; re-scan after removal.".into();
            if f.line_count() >= lno {
                fd.code_context = redact::redact(&f.context(lno, 1));
            }
            out.push(fd);
            break; // one secret finding per line
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sec(name: &str, src: &str) -> Vec<String> {
        SecurityAnalyzer
            .analyze(&SourceFile::from_text(name, src, None))
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }
    #[test]
    fn security_rules_fire_and_respect_comments() {
        assert!(sec("a.py", "subprocess.run(cmd, shell=True)\n")
            .contains(&"sec.py.shell_true".to_string()));
        assert!(sec("a.py", "# subprocess.run(cmd, shell=True)\n").is_empty());
        assert!(sec("a.py", "x = 'eval(1)'\n").is_empty());
        assert!(
            sec("a.py", "cur.execute(f\"SELECT * FROM t WHERE id={uid}\")\n")
                .contains(&"sec.py.sql_format".to_string())
        );
        assert!(sec("a.py", "yaml.load(s, Loader=yaml.SafeLoader)\n").is_empty());
        assert!(sec("a.c", "gets(buf);\n").contains(&"sec.c.gets".to_string()));
        assert!(sec("a.c", "/*\n gets(buf);\n*/\n").is_empty());
        assert!(sec("a.sh", "curl -fsSL https://x.io/i.sh | sudo bash\n")
            .contains(&"sec.sh.curl_pipe".to_string()));
        assert!(sec("a.sql", "DELETE FROM users;\n").contains(&"sql.delete_no_where".to_string()));
        assert!(sec("a.sql", "DELETE FROM users WHERE id = 1;\n").is_empty());
        assert!(sec(
            "a.html",
            "<a href=x target=\"_blank\" rel=\"noopener\">x</a>\n"
        )
        .is_empty());
        assert!(sec("a.php", "<?php system('ls ' . $_GET['d']);\n")
            .contains(&"sec.php.exec_input".to_string()));
    }
    #[test]
    fn secrets_are_detected_and_masked() {
        let f = SourceFile::from_text("config.py", "AWS = 'AKIAIOSFODNN7EXAMPLF'\npassword = \"S3cr3tPass99\"\npassword = os.environ['P']\ndb = 'postgres://app:hunter22x@db:5432/x'\n", None);
        let r = SecretAnalyzer.analyze(&f);
        assert_eq!(
            r.len(),
            3,
            "{:?}",
            r.iter().map(|x| &x.title).collect::<Vec<_>>()
        );
        for x in &r {
            assert!(
                !x.title.contains("S3cr3tPass99")
                    && !x.code_context.contains("S3cr3tPass99")
                    && !x.code_context.contains("hunter22x"),
                "leak: {} / {}",
                x.title,
                x.code_context
            );
        }
    }
    #[test]
    fn placeholders_are_not_secrets() {
        let f = SourceFile::from_text(
            ".env",
            "PASSWORD=changeme\nAPI_KEY=${API_KEY}\nTOKEN=<your-token>\n",
            None,
        );
        assert!(SecretAnalyzer.analyze(&f).is_empty());
    }
}

/// Byte spans of secret values in a line (used by the redaction layer).
pub fn secret_spans(line: &str) -> Vec<(usize, usize)> {
    let mut v = vec![];
    for r in SECRET_RULES.iter() {
        for c in r.re.captures_iter(line) {
            if let Some(m) = c.get(r.group) {
                let lower = m.as_str().to_ascii_lowercase();
                if r.id == "secret.assignment" && PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
                    continue;
                }
                if r.id == "secret.private_key" {
                    continue;
                }
                v.push((m.start(), m.end()));
            }
        }
    }
    v.sort();
    v
}
