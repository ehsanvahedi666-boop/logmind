//! Minimal dependency-free PDF 1.4 writer for text reports (A4, base-14 Courier/Helvetica fonts).
//! Limitation: base-14 fonts only cover Latin-1; other characters are replaced with '?'.

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '(' | ')' | '\\' => {
                o.push('\\');
                o.push(c);
            }
            c if (c as u32) < 0x20 => o.push(' '),
            c if (c as u32) < 0x7F => o.push(c),
            c if (0xA0..=0xFF).contains(&(c as u32)) => o.push_str(&format!("\\{:03o}", c as u32)),
            '—' | '–' => o.push('-'),
            '…' => o.push_str("..."),
            '→' => o.push_str("->"),
            '×' => o.push_str("\\327"),
            _ => o.push('?'),
        }
    }
    o
}

fn wrap(line: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= width {
        return vec![line.to_string()];
    }
    let indent: usize = chars.iter().take_while(|c| **c == ' ').count().min(12);
    let mut out = vec![];
    let mut start = 0;
    while start < chars.len() {
        let w = if out.is_empty() {
            width
        } else {
            width - indent - 2
        };
        let mut end = (start + w).min(chars.len());
        if end < chars.len() {
            if let Some(sp) = (start + w / 2..end).rev().find(|&i| chars[i] == ' ') {
                end = sp + 1;
            }
        }
        let seg: String = chars[start..end].iter().collect();
        out.push(if out.is_empty() {
            seg
        } else {
            format!("{}  {}", " ".repeat(indent), seg.trim_start())
        });
        start = end;
    }
    out
}

pub fn from_text(title: &str, body: &str) -> Vec<u8> {
    const W: f32 = 595.0;
    const H: f32 = 842.0;
    const LINE: f32 = 11.0;
    const PER_PAGE: usize = 68;
    let mut lines: Vec<String> = vec![];
    for l in body.lines() {
        lines.extend(wrap(l, 96));
    }
    let pages: Vec<&[String]> = if lines.is_empty() {
        vec![&[][..]]
    } else {
        lines.chunks(PER_PAGE).collect()
    };
    let n = pages.len();
    // Object numbering: 1 catalog, 2 pages, 3 font Courier, 4 font Helvetica-Bold, then (page, content) pairs.
    let mut objs: Vec<String> = vec![];
    objs.push("<< /Type /Catalog /Pages 2 0 R >>".into());
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 5 + i * 2)).collect();
    objs.push(format!(
        "<< /Type /Pages /Kids [{}] /Count {} >>",
        kids.join(" "),
        n
    ));
    objs.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>".into(),
    );
    objs.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
            .into(),
    );
    for (i, page) in pages.iter().enumerate() {
        let mut c = String::new();
        c.push_str(&format!(
            "BT /F2 10 Tf 40 {} Td ({}) Tj ET\n",
            H - 30.0,
            esc(title)
        ));
        c.push_str(&format!(
            "BT /F2 8 Tf {} 20 Td (Page {} of {}) Tj ET\n",
            W - 110.0,
            i + 1,
            n
        ));
        c.push_str(&format!("BT /F1 8.5 Tf {} TL 40 {} Td\n", LINE, H - 55.0));
        for l in page.iter() {
            c.push_str(&format!("({}) Tj T*\n", esc(l)));
        }
        c.push_str("ET\n");
        objs.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>", W, H, 6 + i * 2));
        objs.push(format!("<< /Length {} >>\nstream\n{}endstream", c.len(), c));
    }
    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = vec![];
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", i + 1, o).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in offsets {
        out.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            objs.len() + 1,
            xref
        )
        .as_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wraps_and_escapes() {
        assert_eq!(esc("a(b)\\"), "a\\(b\\)\\\\");
        assert_eq!(esc("سلام"), "????");
        assert!(wrap(&"x ".repeat(100), 40)
            .iter()
            .all(|l| l.chars().count() <= 42));
        let p = from_text("t", &"line\n".repeat(200));
        assert!(String::from_utf8_lossy(&p).contains("/Count 3"));
    }
}
