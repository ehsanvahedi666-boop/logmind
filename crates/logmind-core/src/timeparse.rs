//! Timestamp parsing for log lines.
//!
//! Logs carry times in many shapes. To order events across files, measure gaps between them and
//! compute error rates, every recognised timestamp is converted to milliseconds since the Unix
//! epoch. Times without a zone are taken as written (no local-zone guessing), which keeps the
//! order and the gaps inside one source exact. A [`Stamp`] is `precise` only when it carries a
//! full calendar date; stamps without a year or a date (syslog, `HH:MM:SS`) are only compared
//! with stamps from the same file.

use once_cell::sync::Lazy;
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    /// Milliseconds since 1970-01-01T00:00:00 (UTC when the source gave a zone or offset).
    pub ms: i64,
    /// A full date (year, month, day) was present.
    pub precise: bool,
}

pub const MINUTE: i64 = 60_000;
pub const HOUR: i64 = 60 * MINUTE;
pub const DAY: i64 = 24 * HOUR;

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian; H. Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

fn month_abbr(s: &str) -> Option<u32> {
    let m = match s.get(..3)?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    Some(m)
}

#[allow(clippy::too_many_arguments)]
fn build(
    y: i64,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    frac: &str,
    offset_min: i64,
) -> Option<i64> {
    if !(1900..=2200).contains(&y)
        || !(1..=12).contains(&mo)
        || d == 0
        || d > days_in_month(y, mo)
        || h > 23
        || mi > 59
        || s > 60
    {
        return None;
    }
    let ms_frac: i64 = {
        let digits: String = frac
            .chars()
            .filter(|c| c.is_ascii_digit())
            .take(3)
            .collect();
        if digits.is_empty() {
            0
        } else {
            format!("{:0<3}", digits).parse().unwrap_or(0)
        }
    };
    let secs =
        days_from_civil(y, mo, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s.min(59) as i64;
    Some(secs * 1000 + ms_frac - offset_min * MINUTE)
}

fn offset(z: &str) -> i64 {
    let z = z.trim();
    if z.is_empty() || z.eq_ignore_ascii_case("z") || z.eq_ignore_ascii_case("utc") || z == "GMT" {
        return 0;
    }
    let sign = if z.starts_with('-') { -1 } else { 1 };
    let digits: String = z.chars().filter(|c| c.is_ascii_digit()).collect();
    let (h, m) = match digits.len() {
        1 | 2 => (digits.parse::<i64>().unwrap_or(0), 0),
        3 | 4 => {
            let (a, b) = digits.split_at(digits.len() - 2);
            (a.parse().unwrap_or(0), b.parse().unwrap_or(0))
        }
        _ => (0, 0),
    };
    if h > 14 || m > 59 {
        return 0;
    }
    sign * (h * 60 + m)
}

static ISO: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[T ]|\s+)(\d{1,2}):(\d{2})(?::(\d{2}))?(?:[.,](\d{1,9}))?\s?(Z|UTC|GMT|[+-]\d{2}:?\d{2})?").unwrap()
});
static CLF: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s([+-]\d{4}))?")
        .unwrap()
});
static US: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(\d{1,2})/(\d{1,2})/(\d{4})[ ,]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:[.,](\d{1,9}))?(?:\s?(AM|PM))?").unwrap()
});
static DOTTED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\b(\d{1,2})\.(\d{1,2})\.(\d{4})[ ,]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:[.,](\d{1,9}))?",
    )
    .unwrap()
});
static RFC: Lazy<Regex> = Lazy::new(|| {
    // "Tue, 05 Mar 2024 10:00:00 GMT" and Java/Go default "Mon Jan 02 15:04:05 UTC 2006"
    Regex::new(r"(?i)\b(\d{1,2}) ([A-Za-z]{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2})(?:\s(GMT|UTC|[+-]\d{4}))?|\b[A-Za-z]{3} ([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))? (?:([A-Z]{2,5}|[+-]\d{4}) )?(\d{4})\b").unwrap()
});
static SYSLOG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?:<\d+>)?([A-Za-z]{3})\s+(\d{1,2})\s(\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?")
        .unwrap()
});
static TIME_ONLY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\[?(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\b").unwrap());
static EPOCH_FIELD: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)"(?:ts|time|timestamp|@timestamp|t|date|eventtime)"\s*:\s*"?(\d{9,10}|\d{13})(?:\.(\d+))?"?"#).unwrap()
});

fn num<T: std::str::FromStr>(c: &regex::Captures, i: usize) -> Option<T> {
    c.get(i)?.as_str().parse().ok()
}

#[derive(Debug, PartialEq)]
struct IsoParts<'a> {
    y: i64,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    frac: &'a str,
    zone: &'a str,
}

/// Hand-written parser for the overwhelmingly common case: an ISO-style stamp at the start of an
/// ASCII line (optionally after '['). It returns exactly what the `ISO` pattern would capture, or
/// `None` to let the pattern decide (the `iso_fast_agrees_with_the_pattern` test checks this on
/// a large generated set). About 20× faster than the capturing regex.
fn iso_fast(head: &str) -> Option<IsoParts<'_>> {
    if !head.is_ascii() {
        return None;
    }
    let b = head.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'['));
    let digits = |i: usize, max: usize| -> usize {
        b[i.min(b.len())..]
            .iter()
            .take(max)
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    let num = |a: usize, n: usize| -> u32 { head[a..a + n].parse().unwrap_or(0) };
    // \b(\d{4})[-/](\d{1,2})[-/](\d{1,2})
    if digits(i, 4) != 4 || !b.get(i + 4).is_some_and(|c| matches!(c, b'-' | b'/')) {
        return None;
    }
    let y = num(i, 4) as i64;
    i += 5;
    let n = digits(i, 2);
    if n == 0 || !b.get(i + n).is_some_and(|c| matches!(c, b'-' | b'/')) {
        return None;
    }
    let mo = num(i, n);
    i += n + 1;
    let n = digits(i, 2);
    if n == 0 {
        return None;
    }
    let d = num(i, n);
    i += n;
    // (?:[T ]|\s+)
    match b.get(i) {
        Some(b'T' | b't') => i += 1,
        Some(c) if c.is_ascii_whitespace() || *c == 0x0B => {
            while b
                .get(i)
                .is_some_and(|c| c.is_ascii_whitespace() || *c == 0x0B)
            {
                i += 1;
            }
        }
        _ => return None,
    }
    // (\d{1,2}):(\d{2})
    let n = digits(i, 2);
    if n == 0 || b.get(i + n) != Some(&b':') {
        return None;
    }
    let h = num(i, n);
    i += n + 1;
    if digits(i, 2) != 2 {
        return None;
    }
    let mi = num(i, 2);
    i += 2;
    // (?::(\d{2}))?
    let mut s = 0;
    if b.get(i) == Some(&b':') && digits(i + 1, 2) == 2 {
        s = num(i + 1, 2);
        i += 3;
    }
    // (?:[.,](\d{1,9}))?
    let mut frac = "";
    if b.get(i).is_some_and(|c| matches!(c, b'.' | b',')) {
        let n = digits(i + 1, 9);
        if n > 0 {
            frac = &head[i + 1..i + 1 + n];
            i += 1 + n;
        }
    }
    // \s?(Z|UTC|GMT|[+-]\d{2}:?\d{2})?  (case-insensitive)
    let zone_at = |j: usize| -> usize {
        let r = &b[j.min(b.len())..];
        match r.first() {
            Some(b'Z' | b'z') => 1,
            Some(b'+' | b'-') => {
                if digits(j + 1, 2) != 2 {
                    0
                } else if r.get(3) == Some(&b':') && digits(j + 4, 2) == 2 {
                    6
                } else if digits(j + 3, 2) == 2 {
                    5
                } else {
                    0
                }
            }
            _ if r.len() >= 3
                && (r[..3].eq_ignore_ascii_case(b"UTC") || r[..3].eq_ignore_ascii_case(b"GMT")) =>
            {
                3
            }
            _ => 0,
        }
    };
    let sp = usize::from(
        b.get(i)
            .is_some_and(|c| c.is_ascii_whitespace() || *c == 0x0B),
    );
    // When \s? takes a space and no zone follows, the zone is empty (a space is never a zone).
    let z = zone_at(i + sp);
    let zone = &head[i + sp..i + sp + z];
    Some(IsoParts {
        y,
        mo,
        d,
        h,
        mi,
        s,
        frac,
        zone,
    })
}

/// The first timestamp in `line` (only the first 200 bytes are searched).
/// `year` is used for formats without a year (syslog); without it they are not `precise`.
pub fn find(line: &str, year: Option<i64>) -> Option<Stamp> {
    let mut end = line.len().min(200);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    let head = &line[..end];
    let iso = match iso_fast(head) {
        Some(p) => Some(p),
        None => match ISO.captures(head) {
            Some(c) => Some(IsoParts {
                y: num(&c, 1)?,
                mo: num(&c, 2)?,
                d: num(&c, 3)?,
                h: num(&c, 4)?,
                mi: num(&c, 5)?,
                s: num(&c, 6).unwrap_or(0),
                frac: c.get(7).map(|m| m.as_str()).unwrap_or(""),
                zone: c.get(8).map(|m| m.as_str()).unwrap_or(""),
            }),
            None => None,
        },
    };
    if let Some(p) = iso {
        if let Some(ms) = build(p.y, p.mo, p.d, p.h, p.mi, p.s, p.frac, offset(p.zone)) {
            return Some(Stamp { ms, precise: true });
        }
    }
    if let Some(c) = CLF.captures(head) {
        if let Some(ms) = build(
            num(&c, 3)?,
            month_abbr(&c[2])?,
            num(&c, 1)?,
            num(&c, 4)?,
            num(&c, 5)?,
            num(&c, 6)?,
            "",
            offset(c.get(7).map(|m| m.as_str()).unwrap_or("")),
        ) {
            return Some(Stamp { ms, precise: true });
        }
    }
    if let Some(c) = RFC.captures(head) {
        let ms = if c.get(1).is_some() {
            build(
                num(&c, 3)?,
                month_abbr(&c[2])?,
                num(&c, 1)?,
                num(&c, 4)?,
                num(&c, 5)?,
                num(&c, 6)?,
                "",
                offset(c.get(7).map(|m| m.as_str()).unwrap_or("")),
            )
        } else {
            build(
                num(&c, 15)?,
                month_abbr(&c[8])?,
                num(&c, 9)?,
                num(&c, 10)?,
                num(&c, 11)?,
                num(&c, 12)?,
                c.get(13).map(|m| m.as_str()).unwrap_or(""),
                offset(
                    c.get(14)
                        .map(|m| m.as_str())
                        .filter(|z| z.starts_with(['+', '-']))
                        .unwrap_or(""),
                ),
            )
        };
        if let Some(ms) = ms {
            return Some(Stamp { ms, precise: true });
        }
    }
    if let Some(c) = US.captures(head) {
        let mut h: u32 = num(&c, 4)?;
        match c.get(8).map(|m| m.as_str().to_ascii_uppercase()).as_deref() {
            Some("PM") if h < 12 => h += 12,
            Some("AM") if h == 12 => h = 0,
            _ => {}
        }
        // Month/day order: US (M/D/Y) unless the first number cannot be a month.
        let (a, b): (u32, u32) = (num(&c, 1)?, num(&c, 2)?);
        let (mo, d) = if a > 12 && b <= 12 { (b, a) } else { (a, b) };
        if let Some(ms) = build(
            num(&c, 3)?,
            mo,
            d,
            h,
            num(&c, 5)?,
            num(&c, 6).unwrap_or(0),
            c.get(7).map(|m| m.as_str()).unwrap_or(""),
            0,
        ) {
            return Some(Stamp { ms, precise: true });
        }
    }
    if let Some(c) = DOTTED.captures(head) {
        if let Some(ms) = build(
            num(&c, 3)?,
            num(&c, 2)?,
            num(&c, 1)?,
            num(&c, 4)?,
            num(&c, 5)?,
            num(&c, 6).unwrap_or(0),
            c.get(7).map(|m| m.as_str()).unwrap_or(""),
            0,
        ) {
            return Some(Stamp { ms, precise: true });
        }
    }
    if let Some(c) = EPOCH_FIELD.captures(head) {
        let n: i64 = num(&c, 1)?;
        let frac = c.get(2).map(|m| m.as_str()).unwrap_or("");
        let ms = if c[1].len() == 13 {
            n
        } else {
            let f: String = frac.chars().take(3).collect();
            n * 1000
                + if f.is_empty() {
                    0
                } else {
                    format!("{:0<3}", f).parse::<i64>().unwrap_or(0)
                }
        };
        // 2000 .. 2286: anything else is a counter, not a time.
        if (946_684_800_000..10_000_000_000_000).contains(&ms) {
            return Some(Stamp { ms, precise: true });
        }
    }
    let trimmed = head.trim_start_matches(['[', ' ']);
    if let Some(c) = SYSLOG.captures(trimmed) {
        if let Some(mo) = month_abbr(&c[1]) {
            let y = year.unwrap_or(2000);
            if let Some(ms) = build(
                y,
                mo,
                num(&c, 2)?,
                num(&c, 3)?,
                num(&c, 4)?,
                num(&c, 5)?,
                c.get(6).map(|m| m.as_str()).unwrap_or(""),
                0,
            ) {
                return Some(Stamp {
                    ms,
                    precise: year.is_some(),
                });
            }
        }
    }
    if let Some(c) = TIME_ONLY.captures(head.trim_start()) {
        let (h, mi, s): (i64, i64, i64) = (num(&c, 1)?, num(&c, 2)?, num(&c, 3)?);
        if h <= 23 && mi <= 59 && s <= 60 {
            let f: String = c
                .get(4)
                .map(|m| m.as_str())
                .unwrap_or("")
                .chars()
                .take(3)
                .collect();
            let frac = if f.is_empty() {
                0
            } else {
                format!("{:0<3}", f).parse::<i64>().unwrap_or(0)
            };
            return Some(Stamp {
                ms: (h * 3600 + mi * 60 + s.min(59)) * 1000 + frac,
                precise: false,
            });
        }
    }
    None
}

/// Makes the timestamps of one file monotonic where the format cannot carry a date: a time-only
/// clock that jumps back by more than 12 hours has rolled over midnight, a syslog stamp that
/// jumps back by more than six months has rolled over a year.
#[derive(Default)]
pub struct Clock {
    last: Option<Stamp>,
    carry: i64,
}

impl Clock {
    pub fn push(&mut self, s: Stamp) -> Stamp {
        if s.precise {
            self.last = Some(s);
            self.carry = 0;
            return s;
        }
        let mut ms = s.ms + self.carry;
        if let Some(prev) = self.last.filter(|p| !p.precise) {
            let rollover = if s.ms < DAY { 12 * HOUR } else { 180 * DAY };
            if ms + rollover < prev.ms {
                let step = if s.ms < DAY { DAY } else { 365 * DAY };
                self.carry += step;
                ms += step;
            }
        }
        let out = Stamp { ms, precise: false };
        self.last = Some(out);
        out
    }
}

/// ISO 8601 form (UTC / as written), for evidence and reports.
pub fn iso(ms: i64) -> String {
    let days = ms.div_euclid(DAY);
    let rem = ms.rem_euclid(DAY);
    let (y, m, d) = civil_from_days(days);
    let (h, mi, s, f) = (
        rem / HOUR,
        rem % HOUR / MINUTE,
        rem % MINUTE / 1000,
        rem % 1000,
    );
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
        y, m, d, h, mi, s, f
    )
}

/// Display form: "2024-05-01 10:00:00" for dated stamps, "10:00:00" for clock-only ones.
pub fn show(ms: i64, precise: bool) -> String {
    let s = iso(ms);
    if precise {
        s[..19].replace('T', " ")
    } else {
        s[11..19].to_string()
    }
}

/// Human description of a gap, e.g. "1.2 s", "4 min 5 s", "2 h 3 min".
pub fn human_gap(ms: i64) -> String {
    let ms = ms.abs();
    if ms < 1000 {
        format!("{} ms", ms)
    } else if ms < MINUTE {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else if ms < HOUR {
        format!("{} min {} s", ms / MINUTE, ms % MINUTE / 1000)
    } else if ms < DAY {
        format!("{} h {} min", ms / HOUR, ms % HOUR / MINUTE)
    } else {
        format!("{} d {} h", ms / DAY, ms % DAY / HOUR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iso_regex(head: &str) -> Option<IsoParts<'_>> {
        let c = ISO.captures(head)?;
        Some(IsoParts {
            y: num(&c, 1)?,
            mo: num(&c, 2)?,
            d: num(&c, 3)?,
            h: num(&c, 4)?,
            mi: num(&c, 5)?,
            s: num(&c, 6).unwrap_or(0),
            frac: c.get(7).map(|m| m.as_str()).unwrap_or(""),
            zone: c.get(8).map(|m| m.as_str()).unwrap_or(""),
        })
    }

    #[test]
    fn iso_fast_agrees_with_the_pattern() {
        // Differential test: random strings built from the pieces of ISO stamps, near-misses
        // included. Whenever the fast parser answers, the pattern must capture exactly the same.
        let parts = [
            "2024",
            "1999",
            "20245",
            "-",
            "/",
            "05",
            "5",
            "123",
            "01",
            "T",
            "t",
            " ",
            "  ",
            "\t",
            "\x0b",
            "10",
            "9",
            ":",
            "00",
            "59",
            "7",
            ".",
            ",",
            "123",
            "123456789012",
            "Z",
            "z",
            "UTC",
            "gmt",
            "+02",
            "+0200",
            "+02:00",
            "-05:3",
            "+2",
            "[",
            "]",
            "x",
            "é",
            "\u{a0}",
        ];
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rnd = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let mut answered = 0;
        for k in 0..200_000 {
            let mut s = String::new();
            if k % 2 == 0 {
                s.push_str(["2024-05-01 10:00", "[2024/5/1T9:07", "1999-12-31"][rnd(3)]);
            }
            for _ in 0..rnd(9) {
                s.push_str(parts[rnd(parts.len())]);
            }
            if let Some(fast) = iso_fast(&s) {
                answered += 1;
                assert_eq!(Some(&fast), iso_regex(&s).as_ref(), "input {:?}", s);
            }
        }
        assert!(answered > 20_000, "fast path answered only {}", answered);
    }
    fn ms(s: &str) -> i64 {
        find(s, None).unwrap().ms
    }
    #[test]
    fn civil_roundtrip() {
        for d in [
            -1000i64, -1, 0, 1, 59, 60, 365, 10_957, 19_723, 30_000, 80_000,
        ] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(iso(0), "1970-01-01T00:00:00.000");
    }
    #[test]
    fn iso_variants_agree() {
        let base = ms("2024-05-01T10:00:00Z");
        assert_eq!(base, 1_714_557_600_000);
        assert_eq!(ms("2024-05-01 10:00:00"), base);
        assert_eq!(ms("[2024-05-01 10:00:00,250] ERROR x"), base + 250);
        assert_eq!(ms("2024-05-01T12:00:00+02:00 x"), base);
        assert_eq!(ms("2024-05-01T05:30:00-0430"), base);
        assert_eq!(ms("2024/05/01 10:00:00.5"), base + 500);
        assert_eq!(ms("2024-05-01 10:00"), base);
    }
    #[test]
    fn other_formats() {
        let base = ms("2024-05-01T10:00:00Z");
        assert_eq!(
            ms(r#"10.0.0.1 - - [01/May/2024:12:00:00 +0200] "GET / HTTP/1.1""#),
            base
        );
        assert_eq!(ms("5/1/2024 10:00:00 AM"), base);
        assert_eq!(ms("5/1/2024 10:00:00 PM"), base + 12 * HOUR);
        assert_eq!(ms("13/5/2024 10:00:00"), ms("2024-05-13 10:00:00"));
        assert_eq!(ms("01.05.2024 10:00:00"), base);
        assert_eq!(ms("Wed, 01 May 2024 10:00:00 GMT"), base);
        assert_eq!(ms("Wed May 01 10:00:00 UTC 2024 boom"), base);
        assert_eq!(ms(r#"{"ts":1714557600.25,"level":"error"}"#), base + 250);
        assert_eq!(ms(r#"{"timestamp":1714557600000}"#), base);
        let sys = find("May  1 10:00:00 host sshd[1]: x", Some(2024)).unwrap();
        assert_eq!(
            sys,
            Stamp {
                ms: base,
                precise: true
            }
        );
        assert!(!find("May  1 10:00:00 host x", None).unwrap().precise);
        let t = find("10:00:01.5 INFO", None).unwrap();
        assert_eq!(
            t,
            Stamp {
                ms: 36_001_500,
                precise: false
            }
        );
    }
    #[test]
    fn rejects_impossible_dates_and_counters() {
        assert!(find("2024-02-30 10:00:00", None).is_none());
        assert!(find("2024-13-01 10:00:00", None).is_none());
        assert!(find("version 1.2.3 build 25:61:00", None).is_none());
        assert!(find(r#"{"t": 12345}"#, None).is_none());
        assert!(find("0001-01-01 00:00:00", None).is_none());
        assert!(find("2024-02-29 10:00:00", None).is_some());
    }
    #[test]
    fn clock_rolls_over_midnight() {
        let mut c = Clock::default();
        let a = c.push(find("23:59:58 a", None).unwrap());
        let b = c.push(find("00:00:03 b", None).unwrap());
        assert_eq!(b.ms - a.ms, 5_000);
        let p = c.push(find("2024-01-01 00:00:00", None).unwrap());
        assert!(p.precise);
    }
    #[test]
    fn gaps() {
        assert_eq!(human_gap(950), "950 ms");
        assert_eq!(human_gap(65_000), "1 min 5 s");
        assert_eq!(human_gap(2 * HOUR + 3 * MINUTE), "2 h 3 min");
    }
}
