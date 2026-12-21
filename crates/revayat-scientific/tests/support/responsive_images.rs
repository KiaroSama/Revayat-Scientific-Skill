use super::*;
use revayat_scientific::{build, lint};

#[test]
fn responsive_images_enter_manifest_and_review() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let path = source(
        root,
        r#"<picture><source srcset="alt.png 2x, alt.png 3x"><img src="a.png" srcset="a.png 1x, b.png 2x"></picture>"#,
    );
    for file in ["a.png", "b.png", "alt.png"] {
        image::RgbImage::from_pixel(8, 8, image::Rgb([255; 3])).save(root.join(file))?;
    }
    let inputs = build::document_inputs(&path, &[], None)?;
    assert_eq!(inputs.len(), 4);
    let manifest = ["a.png".into(), "b.png".into(), "alt.png".into()];
    let findings = lint::check(
        &lint::Source::load(&path)?,
        &[],
        Some(&manifest),
        "system-docs",
    )?;
    assert!(findings.iter().all(|f| f.check != "missing-image"));
    build::validate_assets(&path)?;
    let alt = root.join("alt.png");
    image::RgbImage::from_pixel(8, 8, image::Rgb([0; 3])).save(&alt)?;
    assert!(build::validate_assets(&path).is_err());
    fs::write(
        root.join("alt.png.review.json"),
        serde_json::to_vec(
            &serde_json::json!({"version":1,"sha256":build::file_hash(&alt)?,"decision":"preserve-dark-original","note":"Checked"}),
        )?,
    )?;
    build::validate_assets(&path)?;
    fs::remove_file(root.join("b.png"))?;
    assert!(build::document_inputs(&path, &[], None).is_err());
    Ok(())
}
