use revayat_scientific::{pdf, render};
use std::{fmt::Write, fs, path::PathBuf};

pub(super) fn run() -> anyhow::Result<()> {
    let work = tempfile::tempdir()?;
    let fonts = work.path().join("fonts");
    fs::create_dir(&fonts)?;
    for (name, bytes) in [
        (
            "Vazirmatn-Regular.ttf",
            include_bytes!("../../assets/fonts/Vazirmatn-Regular.ttf").as_slice(),
        ),
        (
            "Vazirmatn-Bold.ttf",
            include_bytes!("../../assets/fonts/Vazirmatn-Bold.ttf").as_slice(),
        ),
    ] {
        fs::write(fonts.join(name), bytes)?;
    }
    let template = include_str!("../../../../skills/revayat-scientific/assets/rtl-document.html")
        .replace("210mm 297mm", "148mm 210mm")
        .replace("margin: 2.2cm", "margin: 18mm");
    let (head, _) = template.split_once("<body>").expect("template body");
    let identifiers = [
        format!("IDENTSTART{}IDENTEND", "ABCDEFGH0123456789".repeat(6)),
        format!("PLAINSTART{}PLAINEND", "XYZ789".repeat(14)),
        format!("LINKSTART{}LINKEND", "JKLMN456".repeat(12)),
    ];
    let mut body = String::from(
        "<h1>آزمایش جدول</h1><table><thead><tr><th dir=\"ltr\">ROWLABEL</th><th>شناسه</th><th dir=\"ltr\">ENDLABEL</th></tr></thead><tbody>",
    );
    for row in 1..=36 {
        let cell = match row {
            1 => format!("<code>{}</code>", identifiers[0]),
            2 => identifiers[1].clone(),
            3 => format!("<a href=\"#table-after\">{}</a>", identifiers[2]),
            _ => row.to_string(),
        };
        write!(
            body,
            "<tr><td><span dir=\"ltr\">ROW{row:03}</span></td><td><span dir=\"ltr\">{cell}</span></td><td class=\"num\">END{row:03}</td></tr>"
        )?;
    }
    body.push_str("</tbody></table><p id=\"table-after\" dir=\"ltr\">TABLEAFTER</p>");
    let source_text = format!("{head}<body>{body}</body></html>");
    let source = work.path().join("table.html");
    let delivery = work.path().join("table.pdf");
    fs::write(&source, &source_text)?;
    let browser = render::discover_browser(None)?;
    render::render_html(&source, &delivery, &browser, None)?;
    let doc = pdf::open_pdf(&delivery, false)?;
    let pages = pdf::geometry(&doc)?;
    assert!(pages.len() > 1, "fixture must exercise page breaks");
    for page in &pages {
        let [x0, y0, x1, y1] = page.mediabox;
        assert!(((x1 - x0) - 148.0 / 25.4 * 72.0).abs() < 1.0);
        assert!(((y1 - y0) - 210.0 / 25.4 * 72.0).abs() < 1.0);
        let text = pdf::page_text(&doc, page.page)?;
        if (1..=36).any(|row| text.contains(&format!("ROW{row:03}"))) {
            assert!(text.contains("ROWLABEL") && text.contains("ENDLABEL"));
        }
    }
    let text = pdf::stored_pdf_text(&delivery)?;
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    for identifier in &identifiers {
        assert!(
            compact.contains(identifier),
            "identifier clipped or changed: {identifier}"
        );
    }
    for row in 1..=36 {
        for marker in [format!("ROW{row:03}"), format!("END{row:03}")] {
            assert!(compact.contains(&marker), "table cell missing: {marker}");
        }
    }
    assert!(compact.contains("TABLEAFTER"));
    assert_eq!(fs::read_to_string(source)?, source_text);
    if let Some(evidence) = std::env::var_os("SCIENTIFIC_EVIDENCE_DIR") {
        let dir = PathBuf::from(evidence);
        fs::create_dir_all(&dir)?;
        let output = dir.join("html-print-table.pdf");
        anyhow::ensure!(
            !revayat_scientific::identity::is_link(&output)?,
            "linked evidence output refused"
        );
        fs::copy(&delivery, output)?;
        let first = dir.join("html-print-table-page-1.png");
        anyhow::ensure!(
            !revayat_scientific::identity::is_link(&first)?,
            "linked evidence output refused"
        );
        pdf::render_page(&delivery, 1, 100, &first)?;
    }
    Ok(())
}
