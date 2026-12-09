//! Documents: Markdown structure checks, DOCX/XLSX text extraction (secret scan), PDF identification.

use super::{security, with_ctx, Analyzer};
use crate::detect::FileKind;
use crate::input::SourceFile;
use crate::model::*;
use std::io::Read;

pub struct DocumentAnalyzer;

impl Analyzer for DocumentAnalyzer {
    fn id(&self) -> &'static str {
        "document"
    }
    fn supports(&self, f: &SourceFile) -> bool {
        matches!(
            f.kind,
            FileKind::Markdown
                | FileKind::Docx
                | FileKind::Xlsx
                | FileKind::Pdf
                | FileKind::Binary
                | FileKind::Unknown
        )
    }
    fn analyze(&self, f: &SourceFile) -> Vec<Finding> {
        match f.kind {
            FileKind::Markdown => markdown(f),
            FileKind::Docx | FileKind::Xlsx => office(f),
            FileKind::Pdf => vec![Finding::new("doc.pdf_not_analyzed", "document", Category::Unsupported, Severity::Info, Confidence::Verified, "PDF identified — content is not analyzed in this version", &f.path, 1, 1).explain("LogMind identifies PDF files by signature but does not extract their text yet. Export the text (or the original source) and analyze that instead.")],
            FileKind::Binary if [".evtx", ".dmp", ".etl"].iter().any(|e| f.path.to_ascii_lowercase().ends_with(e)) => vec![], // explained by winfiles
            FileKind::Binary => vec![Finding::new("doc.binary", "document", Category::Unsupported, Severity::Info, Confidence::Verified, "Binary file — not decoded and never executed", &f.path, 1, 1).explain("The file contains binary data. LogMind does not interpret binary files as text and never executes uploaded files.")],
            FileKind::Unknown if [".reg", ".bat", ".cmd"].iter().any(|e| f.path.to_ascii_lowercase().ends_with(e)) => vec![], // analysed by winfiles
            FileKind::Unknown => vec![Finding::new("doc.unknown_format", "document", Category::Unsupported, Severity::Info, Confidence::Verified, "Unrecognised text format — only secret scanning was applied", &f.path, 1, 1).explain("No dedicated analyzer exists for this format. Paste it with an explicit type, or rename the file with the correct extension.")],
            _ => vec![],
        }
    }
}

fn markdown(f: &SourceFile) -> Vec<Finding> {
    let mut out = vec![];
    let mut fence: Option<(u32, String)> = None;
    let link = regex::Regex::new(r"\[[^\]]*\]\(\s*\)").unwrap();
    let mut last_level = 0usize;
    for l in 1..=f.line_count() {
        let t = f.line(l).trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            let marker = t[..3].to_string();
            match &fence {
                Some((_, m)) if *m == marker => fence = None,
                None => fence = Some((l, marker)),
                _ => {}
            }
            continue;
        }
        if fence.is_some() {
            continue;
        }
        if let Some(m) = link.find(t) {
            out.push(with_ctx(
                Finding::new(
                    "md.empty_link",
                    "document",
                    Category::Data,
                    Severity::Low,
                    Confidence::Verified,
                    "Link with an empty target",
                    &f.path,
                    l,
                    m.start() as u32 + 1,
                )
                .explain("The link has no URL and will not navigate anywhere."),
                f,
            ));
        }
        let hashes = t.chars().take_while(|c| *c == '#').count();
        if hashes > 0 && hashes <= 6 && t[hashes..].starts_with(' ') {
            if last_level > 0 && hashes > last_level + 1 {
                out.push(with_ctx(Finding::new("md.heading_skip", "document", Category::Style, Severity::Info, Confidence::Verified, format!("Heading level jumps from {} to {}", last_level, hashes), &f.path, l, 1).explain("Skipping heading levels breaks the document outline and accessibility tools."), f));
            }
            last_level = hashes;
        }
    }
    if let Some((l, _)) = fence {
        out.push(with_ctx(
            Finding::new(
                "md.unclosed_fence",
                "document",
                Category::Syntax,
                Severity::Medium,
                Confidence::Verified,
                "Code fence is never closed",
                &f.path,
                l,
                1,
            )
            .explain("Everything after this line is rendered as code.")
            .recommend("Add the closing ``` fence."),
            f,
        ));
    }
    out
}

/// Extract visible text from DOCX (word/document.xml) or XLSX (xl/sharedStrings.xml) with strict limits.
pub fn extract_office_text(bytes: &[u8], kind: FileKind) -> Result<String, String> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("not a valid ZIP container: {}", e))?;
    if z.len() > 5000 {
        return Err("too many entries in archive".into());
    }
    let name = if kind == FileKind::Docx {
        "word/document.xml"
    } else {
        "xl/sharedStrings.xml"
    };
    let mut entry = z.by_name(name).map_err(|_| format!("{} not found", name))?;
    if entry.size() > 64 * 1024 * 1024 {
        return Err("document part too large (possible zip bomb)".into());
    }
    let mut xml = String::new();
    entry
        .by_ref()
        .take(64 * 1024 * 1024)
        .read_to_string(&mut xml)
        .map_err(|e| e.to_string())?;
    let mut r = quick_xml::Reader::from_str(&xml);
    let mut text = String::new();
    loop {
        match r.read_event() {
            Ok(quick_xml::events::Event::Text(t)) => {
                text.push_str(&t.unescape().unwrap_or_default())
            }
            Ok(quick_xml::events::Event::End(e)) if matches!(e.name().as_ref(), b"w:p" | b"si") => {
                text.push('\n')
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(e) => return Err(e.to_string()),
            _ => {}
        }
    }
    Ok(text)
}

fn office(f: &SourceFile) -> Vec<Finding> {
    let Some(raw) = &f.raw else { return vec![] };
    match extract_office_text(raw, f.kind) {
        Ok(text) => {
            let mut v = security::scan_secrets(f, &text, 1);
            for x in v.iter_mut() {
                x.title = format!("{} (in extracted document text, paragraph {})", x.title, x.line);
                x.code_context.clear();
            }
            v.push(Finding::new("doc.office_text_extracted", "document", Category::Unsupported, Severity::Info, Confidence::Verified, format!("Document text extracted ({} characters) — scanned for secrets only", text.chars().count()), &f.path, 1, 1).explain("Office documents are scanned for embedded credentials. Paragraph numbers are reported instead of page/line positions."));
            v
        }
        Err(e) => vec![Finding::new("doc.office_unreadable", "document", Category::Data, Severity::Low, Confidence::Verified, format!("Document could not be read: {}", e), &f.path, 1, 1).explain("The file has an Office extension but its container is damaged or not a supported document.")],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn markdown_checks() {
        let f = SourceFile::from_text("r.md", "# T\n### skip\n[x]()\n```\ncode\n", None);
        let ids: Vec<_> = DocumentAnalyzer
            .analyze(&f)
            .into_iter()
            .map(|x| x.rule_id)
            .collect();
        assert_eq!(ids.len(), 3, "{:?}", ids);
    }
    #[test]
    fn docx_extraction() {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            w.start_file(
                "word/document.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            w.write_all(b"<w:document><w:body><w:p><w:r><w:t>password = \"Zx9Secret77\"</w:t></w:r></w:p></w:body></w:document>").unwrap();
            w.finish().unwrap();
        }
        let f = SourceFile::from_bytes("a.docx", None, buf.into_inner(), None);
        assert_eq!(f.kind, FileKind::Docx);
        let r = DocumentAnalyzer.analyze(&f);
        assert!(
            r.iter().any(|x| x.category == Category::Secret),
            "{:?}",
            r.iter().map(|x| &x.title).collect::<Vec<_>>()
        );
        let bad = SourceFile::from_bytes("b.docx", None, b"PK\x03\x04garbage".to_vec(), None);
        assert_eq!(
            DocumentAnalyzer.analyze(&bad)[0].rule_id,
            "doc.office_unreadable"
        );
    }
}
