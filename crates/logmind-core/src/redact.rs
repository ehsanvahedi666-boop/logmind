//! Redaction of secrets in any text that leaves the analysis engine (UI context and reports).

/// Mask a secret value: keep at most the first 3 characters and the length.
pub fn mask(v: &str) -> String {
    let n = v.chars().count();
    let keep = if n >= 12 { 3 } else { 0 };
    let head: String = v.chars().take(keep).collect();
    format!("{}…[{} chars redacted]", head, n)
}

/// Replace secret values inside free text. Private key blocks are removed entirely.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_key = false;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let _ = i;
        if line.contains("PRIVATE KEY") && line.contains("-----BEGIN") {
            in_key = true;
            out.push_str("[private key block redacted]\n");
            if line.contains("-----END") {
                in_key = false;
            }
            continue;
        }
        if in_key {
            if line.contains("-----END") {
                in_key = false;
            }
            continue;
        }
        let spans = crate::analyzers::security::secret_spans(line);
        if spans.is_empty() {
            out.push_str(line);
            continue;
        }
        let mut last = 0;
        for (s, e) in spans {
            if s < last {
                continue;
            }
            out.push_str(&line[last..s]);
            out.push_str(&mask(&line[s..e]));
            last = e;
        }
        out.push_str(&line[last..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_known_secret_shapes() {
        let t = "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789AB\nok line\n-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\nafter\n";
        let r = redact(t);
        assert!(!r.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"));
        assert!(!r.contains("MIIB"));
        assert!(r.contains("ok line") && r.contains("after"));
        assert_eq!(mask("short"), "…[5 chars redacted]");
        assert!(
            !redact("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYzQ8sP3vT1kLm")
                .contains("K7MDENG")
        );
    }
}
