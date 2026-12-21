use super::*;
use revayat_scientific::{build, lint};
#[test]
fn inline_figure_admission_is_consistent() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = source(tmp.path(), "<img src='data:image/png;base64,YWJj'>");
    assert_eq!(ResourcePolicy::new(&path)?.requests, 1);
    for data in [
        "data:image/png;base64,YWJj",
        "DATA:image/png;base64,!",
        "data:image/png,%00",
    ] {
        fs::write(&path, format!("<img src='{data}'>"))?;
        let findings = lint::check(&lint::Source::load(&path)?, &[], None, "system-docs")?;
        assert!(
            findings
                .iter()
                .any(|f| f.check == "inline-figure" && f.line == 1)
        );
        assert!(!findings.iter().any(|f| f.check == "missing-image"));
        assert!(
            build::document_inputs(&path, &[], None)
                .unwrap_err()
                .to_string()
                .contains("figure 1")
        );
    }
    fs::write(&path, "<img src='named.png'>")?;
    image::RgbImage::from_pixel(8, 8, image::Rgb([255; 3])).save(tmp.path().join("named.png"))?;
    build::validate_assets(&path)
}
