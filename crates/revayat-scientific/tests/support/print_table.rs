use revayat_scientific::{pdf, render};
use std::{
    fmt::Write,
    fs,
    path::{Path, PathBuf},
};

// These exact controls retain the source text and the legacy CSS, including
// its generic link wrapping. Only the newly added print-table rules differ.
const PRINT_TABLE_RULE: &str = r#"    @media print {
      /* Auto table sizing lets a single unbroken identifier expand the
         table past the page and clip neighboring cells. Fixed print
         sizing also preserves legible short columns. Use colgroup for
         reviewed source-specific column proportions. */
      table {
        table-layout: fixed;
      }
      th, td, th a, td a {
        overflow-wrap: break-word;
        overflow-wrap: anywhere;
      }
    }
"#;
const TABLE_WRAP_RULE: &str = r#"      th, td, th a, td a {
        overflow-wrap: break-word;
        overflow-wrap: anywhere;
      }
"#;

fn compact_stored_text(path: &Path) -> anyhow::Result<String> {
    Ok(pdf::stored_pdf_text(path)?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect())
}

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
    let compact = compact_stored_text(&delivery)?;
    for identifier in &identifiers {
        assert!(
            compact.contains(identifier),
            "identifier missing or changed in stored text: {identifier}"
        );
    }
    for row in 1..=36 {
        for marker in [format!("ROW{row:03}"), format!("END{row:03}")] {
            assert!(compact.contains(&marker), "table cell missing: {marker}");
        }
    }
    assert!(compact.contains("TABLEAFTER"));
    assert_eq!(fs::read_to_string(source)?, source_text);

    // Stored stream text is not a geometric clipping detector. Qualify the
    // presence check against the same Chromium fixture with the exact old CSS
    // and with fixed table layout but no new wrapping rule. A browser that
    // starts retaining clipped glyphs would make this negative control fail
    // rather than silently turn the positive check into false reassurance.
    assert_eq!(source_text.matches(PRINT_TABLE_RULE).count(), 1);
    assert_eq!(source_text.matches(TABLE_WRAP_RULE).count(), 1);
    for (name, removed_rule, missing_end_cells) in [
        ("auto-layout", PRINT_TABLE_RULE, true),
        ("fixed-no-wrap", TABLE_WRAP_RULE, false),
    ] {
        let control_html = source_text.replacen(removed_rule, "", 1);
        let control_source = work.path().join(format!("{name}.html"));
        let control_pdf = work.path().join(format!("{name}.pdf"));
        fs::write(&control_source, &control_html)?;
        render::render_html(&control_source, &control_pdf, &browser, None)?;
        let stored = compact_stored_text(&control_pdf)?;
        assert!(
            identifiers
                .iter()
                .any(|identifier| !stored.contains(identifier)),
            "{name}: stored-text check did not distinguish an unwrapped identifier"
        );
        if missing_end_cells {
            assert!(
                (1..=36).any(|row| !stored.contains(&format!("END{row:03}"))),
                "{name}: stored-text check did not distinguish a missing adjacent cell"
            );
        }
        assert_eq!(fs::read_to_string(control_source)?, control_html);
    }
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
