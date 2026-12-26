//! Log template mining with a fixed-depth parse tree (the Drain algorithm: He, Zhu, Zheng, Lyu,
//! "Drain: An Online Log Parsing Approach with Fixed Depth Tree", ICWS 2017).
//!
//! Messages are first masked (numbers, ids, addresses, quoted values become placeholders), then
//! routed by token count and their first tokens to a small set of candidate templates. A message
//! joins the most similar template when at least `sim` of its tokens agree; the positions that
//! differ become `<*>`.
//!
//! Plain Drain would also merge "Failed to open file" with "Failed to parse file". A wrong merge
//! hides a distinct failure, which is worse for diagnosis than a duplicate group, so LogMind adds
//! one rule: a position may only become a wildcard when the differing tokens look like values
//! (contain a digit or punctuation such as `/ . : = @ _ -`, or are placeholders) or follow a
//! slot word ("user alice", "host db1", "table orders", "key=…"). Templates are also partitioned
//! by a caller-supplied key (the matched failure signatures), so messages that the knowledge base
//! tells apart are never merged.

use std::collections::HashMap;

pub const WILDCARD: &str = "<*>";

#[derive(Debug, Clone)]
pub struct Template {
    pub tokens: Vec<String>,
    pub size: usize,
}

impl Template {
    pub fn text(&self) -> String {
        self.tokens.join(" ")
    }
}

pub struct Drain {
    /// Number of leading tokens used for routing (Drain's depth − 2).
    prefix: usize,
    sim: f64,
    max_children: usize,
    pub templates: Vec<Template>,
    leaves: HashMap<(String, usize, Vec<String>), Vec<usize>>,
}

const SLOT_WORDS: &[&str] = &[
    "user",
    "username",
    "account",
    "host",
    "hostname",
    "server",
    "node",
    "service",
    "table",
    "database",
    "db",
    "schema",
    "queue",
    "topic",
    "bucket",
    "key",
    "file",
    "path",
    "dir",
    "directory",
    "id",
    "session",
    "client",
    "peer",
    "role",
    "group",
    "tenant",
    "project",
    "job",
    "task",
    "worker",
    "pod",
    "container",
    "image",
    "branch",
    "module",
    "package",
    "plugin",
    "device",
    "drive",
    "volume",
    "disk",
    "interface",
    "port",
    "endpoint",
    "route",
    "url",
    "uri",
    "domain",
    "region",
    "zone",
    "cluster",
    "namespace",
    "index",
    "collection",
    "channel",
    "customer",
    "order",
    "item",
    "sku",
    "product",
    "for",
    "from",
];

fn is_placeholder(t: &str) -> bool {
    t.len() >= 3 && t.starts_with('<') && t.ends_with('>')
}

fn valueish(t: &str) -> bool {
    is_placeholder(t)
        || t.chars().any(|c| c.is_ascii_digit())
        || t.chars().any(|c| {
            matches!(
                c,
                '/' | '\\' | '.' | ':' | '=' | '@' | '_' | '-' | '#' | '$' | '%' | '\'' | '"'
            )
        })
        || t.chars().filter(|c| c.is_alphabetic()).count() >= 20
}

fn slot_word(prev: &str) -> bool {
    let p = prev.trim_end_matches([':', '=']).to_ascii_lowercase();
    prev.ends_with([':', '=']) || SLOT_WORDS.contains(&p.as_str())
}

impl Default for Drain {
    fn default() -> Self {
        Drain::new(2, 0.5, 100)
    }
}

impl Drain {
    pub fn new(prefix: usize, sim: f64, max_children: usize) -> Drain {
        Drain {
            prefix,
            sim,
            max_children,
            templates: vec![],
            leaves: HashMap::new(),
        }
    }

    fn route(&self, toks: &[&str]) -> Vec<String> {
        toks.iter()
            .take(self.prefix)
            .map(|t| {
                if valueish(t) {
                    WILDCARD.to_string()
                } else {
                    t.to_string()
                }
            })
            .collect()
    }

    /// Similarity of a message to a template and whether they may merge.
    fn score(&self, tpl: &Template, toks: &[&str]) -> (f64, usize, bool) {
        let mut same = 0usize;
        let mut wild = 0usize;
        let mut mergeable = true;
        for (i, (a, b)) in tpl.tokens.iter().zip(toks).enumerate() {
            if a == WILDCARD {
                wild += 1;
                continue;
            }
            if a == b {
                same += 1;
            } else {
                let prev = if i > 0 { toks[i - 1] } else { "" };
                if !(valueish(a) || valueish(b) || slot_word(prev)) {
                    mergeable = false;
                }
            }
        }
        // Wildcards agree with anything but carry no evidence, so they count half.
        let s = (same as f64 + wild as f64 * 0.5) / toks.len().max(1) as f64;
        (s, wild, mergeable)
    }

    /// Adds a masked message under a partition key and returns its template index.
    pub fn add(&mut self, key: &str, masked: &str) -> usize {
        let toks: Vec<&str> = masked.split_whitespace().collect();
        let leaf_key = (key.to_string(), toks.len(), self.route(&toks));
        let candidates = self.leaves.get(&leaf_key).cloned().unwrap_or_default();
        let mut best: Option<(f64, usize, usize)> = None;
        for &c in &candidates {
            let (s, wild, ok) = self.score(&self.templates[c], &toks);
            if !ok || s < self.sim {
                continue;
            }
            let better = match best {
                None => true,
                Some((bs, bw, _)) => s > bs || (s == bs && wild < bw),
            };
            if better {
                best = Some((s, wild, c));
            }
        }
        if let Some((_, _, c)) = best {
            let t = &mut self.templates[c];
            for (a, b) in t.tokens.iter_mut().zip(&toks) {
                if a != b {
                    *a = WILDCARD.to_string();
                }
            }
            t.size += 1;
            return c;
        }
        let id = self.templates.len();
        self.templates.push(Template {
            tokens: toks.iter().map(|t| t.to_string()).collect(),
            size: 1,
        });
        let leaf = self.leaves.entry(leaf_key).or_default();
        if leaf.len() < self.max_children {
            leaf.push(id);
        }
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn merges_values_and_slot_words() {
        let mut d = Drain::default();
        let a = d.add("", "Login failed for user alice from <ip>");
        let b = d.add("", "Login failed for user bob from <ip>");
        assert_eq!(a, b);
        assert_eq!(d.templates[a].text(), "Login failed for user <*> from <ip>");
        let c = d.add("", "Timeout reading /var/lib/a.db after <n> ms");
        let e = d.add("", "Timeout reading /srv/b.db after <n> ms");
        assert_eq!(c, e);
        assert_eq!(d.templates[c].size, 2);
    }
    #[test]
    fn does_not_merge_different_verbs() {
        let mut d = Drain::default();
        let a = d.add("", "Failed to open file config.yml");
        let b = d.add("", "Failed to parse file config.yml");
        assert_ne!(a, b, "open and parse are different failures");
        let c = d.add("", "Connection refused by upstream");
        let e = d.add("", "Connection reset by upstream");
        assert_ne!(c, e);
    }
    #[test]
    fn partitions_by_key_and_length() {
        let mut d = Drain::default();
        let a = d.add("db", "error on node <n>");
        let b = d.add("net", "error on node <n>");
        assert_ne!(a, b);
        let c = d.add("db", "error on node <n> again");
        assert_ne!(a, c);
    }
    #[test]
    fn low_similarity_starts_new_template() {
        let mut d = Drain::default();
        let a = d.add("", "worker <n> started job alpha");
        let b = d.add("", "worker <n> crashed with signal SIGSEGV");
        assert_ne!(a, b);
    }
}
