use super::*;

#[test]
fn full_unicode_casefold_archive_collisions_are_rejected() {
    let f = Fixture::new();
    for (left, right) in [
        ("Straße", "STRASSE"),
        ("Σ", "ς"),
        ("ﬓ", "մն"),
        ("ﬃ", "FFI"),
        ("Ა", "ა"),
    ] {
        let mut members = base();
        members.insert(format!("word/{left}.bin"), b"first opaque part".to_vec());
        members.insert(format!("word/{right}.bin"), b"second opaque part".to_vec());
        f.write(&members);
        assert!(
            d::read_package(&f.source)
                .unwrap_err()
                .to_string()
                .contains("duplicate archive member")
        );
    }
}

#[test]
fn duplicate_json_keys_and_oversized_inputs_are_rejected_before_creation() {
    let f = Fixture::new();
    let input = f.root.join("input.json");
    for bytes in [
        br#"{"sections":[],"sections":[]}"#.as_slice(),
        br#"{"sections":[{"width_mm":210,"width_mm":220}]}"#.as_slice(),
    ] {
        fs::write(&input, bytes).unwrap();
        assert!(d::load_json(&input).is_err());
    }
    fs::write(&input, vec![b' '; 8 * 1024 * 1024 + 1]).unwrap();
    assert!(
        d::load_json(&input)
            .unwrap_err()
            .to_string()
            .contains("8 MiB")
    );
    assert!(!f.output.exists());
}

#[test]
fn corrupt_member_crc_is_rejected_without_publication() {
    let f = Fixture::new();
    f.base();
    let mut bytes = fs::read(&f.source).unwrap();
    let mut archive = ZipArchive::new(File::open(&f.source).unwrap()).unwrap();
    let member = archive.by_name("word/document.xml").unwrap();
    let offset = (member.data_start().unwrap() + member.compressed_size() / 2) as usize;
    bytes[offset] ^= 1;
    fs::write(&f.source, &bytes).unwrap();
    fs::write(&f.output, b"previous delivery").unwrap();
    assert!(d::read_package(&f.source).is_err());
    assert!(
        d::edit_package(
            &f.source,
            &f.output,
            &patch("Original text", "Changed"),
            &[]
        )
        .is_err()
    );
    assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
    f.clean();
}

#[test]
fn markup_compatibility_prefixes_and_untouched_story_bytes_survive() {
    let f = Fixture::new();
    let mut members = base();
    let xml = format!(
        r#"<?xml version="1.0"?><doc:document xmlns:doc="{}" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" mc:Ignorable="w14"><doc:body><!--keep--><doc:p w14:paraId="00112233"><doc:r><doc:t xml:space='default'>Original text</doc:t></doc:r></doc:p></doc:body></doc:document>"#,
        d::W
    );
    members.insert("word/document.xml".into(), xml.as_bytes().to_vec());
    f.write(&members);
    f.patch("word/document.xml", "Original text", " متن ");
    let expected = xml
        .replace("xml:space='default'", "xml:space=\"preserve\"")
        .replace("Original text", " متن ");
    exact_except(
        &members,
        &read_zip(&f.output),
        "word/document.xml",
        expected.as_bytes(),
    );
}

#[test]
fn comments_processing_instructions_and_nested_text_markup_are_not_editable() {
    let f = Fixture::new();
    for content in [
        "Original<!--comment--> text",
        "Original<?data private?> text",
        "Original<w:br/> text",
    ] {
        let mut members = base();
        replace(&mut members, "word/document.xml", "Original text", content);
        f.write(&members);
        fs::write(&f.output, b"previous delivery").unwrap();
        let report = d::inspect_package(&f.source).unwrap();
        let old = report["text_nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["part"] == "word/document.xml")
            .unwrap()["text"]
            .as_str()
            .unwrap();
        assert!(d::edit_package(&f.source, &f.output, &patch(old, "Changed"), &[]).is_err());
        assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
        f.clean();
    }
}

#[test]
fn source_revision_change_during_publication_preserves_external_revision_and_delivery() {
    let f = Fixture::new();
    f.base();
    fs::write(&f.output, b"previous delivery").unwrap();
    let mut changed = false;
    let result = d::edit_package_observed(
        &f.source,
        &f.output,
        &patch("Original text", "Changed"),
        &[],
        |event| {
            if matches!(
                event,
                d::EditEvent::Publication {
                    boundary: Boundary::BackupReady,
                    ..
                }
            ) {
                fs::write(&f.source, b"new external source revision")?;
                changed = true;
            }
            Ok(())
        },
    );
    assert!(changed);
    assert!(result.unwrap_err().to_string().contains("source changed"));
    assert_eq!(
        fs::read(&f.source).unwrap(),
        b"new external source revision"
    );
    assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
    f.clean();
}

#[test]
fn content_and_image_aliases_and_unsafe_image_paths_preserve_inputs() {
    let f = Fixture::new();
    let image_path = f.root.join("figure.png");
    image::RgbImage::from_pixel(2, 2, image::Rgb([1, 2, 3]))
        .save(&image_path)
        .unwrap();
    let image_before = fs::read(&image_path).unwrap();
    let mut specification = content(json!({"text":"Scientific text"}));
    specification["sections"][0]["blocks"] =
        json!([{"type":"image","path":"figure.png","width_mm":10}]);
    let input = f.root.join("content.json");
    fs::write(&input, serde_json::to_vec(&specification).unwrap()).unwrap();
    let content_before = fs::read(&input).unwrap();
    assert!(d::create_document(&input, &input).is_err());
    assert!(d::create_document(&input, &image_path).is_err());
    assert_eq!(fs::read(&input).unwrap(), content_before);
    assert_eq!(fs::read(&image_path).unwrap(), image_before);
    for path in ["../figure.png", "/figure.png", "C:\\figure.png"] {
        specification["sections"][0]["blocks"][0]["path"] = json!(path);
        fs::write(&input, serde_json::to_vec(&specification).unwrap()).unwrap();
        fs::write(&f.output, b"previous delivery").unwrap();
        assert!(d::create_document(&input, &f.output).is_err());
        assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
    }
    f.clean();
}

#[test]
fn tall_inline_figure_requires_a_width_that_fits_the_section() {
    let f = Fixture::new();
    let figure = f.root.join("tall.png");
    image::RgbImage::from_pixel(10, 40, image::Rgb([25, 80, 120]))
        .save(&figure)
        .unwrap();
    let original = fs::read(&figure).unwrap();
    let input = f.root.join("content.json");
    let mut specification = content(json!({"text":"Scientific text"}));
    specification["sections"][0]["blocks"] =
        json!([{"type":"image","path":"tall.png","width_mm":80}]);
    fs::write(&input, serde_json::to_vec(&specification).unwrap()).unwrap();
    fs::write(&f.output, b"previous delivery").unwrap();
    let error = d::create_document(&input, &f.output).unwrap_err();
    assert!(
        error.to_string().contains("exceeds usable section height"),
        "{error:#}"
    );
    assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
    assert_eq!(fs::read(&figure).unwrap(), original);

    specification["sections"][0]["blocks"][0]["width_mm"] = json!(50);
    fs::write(&input, serde_json::to_vec(&specification).unwrap()).unwrap();
    d::create_document(&input, &f.source).unwrap();
    let members = read_zip(&f.source);
    assert_eq!(members["word/media/image1.png"], original);
    let body = String::from_utf8(members["word/document.xml"].clone()).unwrap();
    let xml = roxmltree::Document::parse(&body).unwrap();
    let extent = xml.descendants().find(|n| {
        n.has_tag_name(("http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing", "extent"))
    }).unwrap();
    assert_eq!(extent.attribute("cx"), Some("1800000"));
    assert_eq!(extent.attribute("cy"), Some("7200000"));
    f.clean();
}

#[test]
fn docx_rejects_late_input_change() {
    let f = Fixture::new();
    let patch_path = f.root.join("patch.json");
    let patches = patch("Original text", "Changed");
    for boundary in [
        Boundary::BeforeCommit,
        Boundary::BeforeReplace,
        Boundary::AfterCommit,
        Boundary::BeforeFinalize,
    ] {
        for source in [&f.source, &patch_path] {
            f.base();
            fs::write(&patch_path, serde_json::to_vec(&patches).unwrap()).unwrap();
            fs::write(&f.output, b"previous delivery").unwrap();
            let result = d::edit_package_observed(
                &f.source,
                &f.output,
                &patches,
                std::slice::from_ref(&patch_path),
                |event| {
                    if matches!(event, d::EditEvent::Publication { boundary: observed, .. } if observed == boundary)
                    {
                        fs::write(source, b"external revision")?;
                    }
                    Ok(())
                },
            );
            assert!(result.is_err(), "{boundary:?} {source:?}");
            assert_eq!(fs::read(source).unwrap(), b"external revision");
            assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
            f.clean();
        }
    }
    f.base();
    d::edit_package(&f.source, &f.output, &patches, &[]).unwrap();
    let content_path = f.root.join("content.json");
    let figure = f.root.join("figure.png");
    let mut specification = content(json!({"text":"Scientific text"}));
    specification["sections"][0]["blocks"] =
        json!([{"type":"image","path":"figure.png","width_mm":10}]);
    for source in [&content_path, &figure] {
        image::RgbImage::from_pixel(2, 2, image::Rgb([1, 2, 3]))
            .save(&figure)
            .unwrap();
        fs::write(&content_path, serde_json::to_vec(&specification).unwrap()).unwrap();
        fs::write(&f.output, b"previous delivery").unwrap();
        assert!(
            d::create_document_observed(&content_path, &f.output, |boundary, _| {
                if boundary == Boundary::BeforeFinalize {
                    fs::write(source, b"external revision")?;
                }
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read(source).unwrap(), b"external revision");
        assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
    }
    image::RgbImage::from_pixel(2, 2, image::Rgb([1, 2, 3]))
        .save(&figure)
        .unwrap();
    fs::write(&content_path, serde_json::to_vec(&specification).unwrap()).unwrap();
    d::create_document(&content_path, &f.output).unwrap();
    let report = d::inspect_package(&f.source).unwrap();
    let report_output = f.root.join("report.json");
    fs::write(&report_output, b"prior report").unwrap();
    assert!(
        d::write_report_observed(&report, &report_output, &f.source, |boundary, _| {
            if boundary == Boundary::BeforeFinalize {
                fs::write(&f.source, b"external revision")?;
            }
            Ok(())
        })
        .is_err()
    );
    assert_eq!(fs::read(&report_output).unwrap(), b"prior report");
    assert_eq!(fs::read(&f.source).unwrap(), b"external revision");
    f.base();
    d::write_report(&report, &report_output, &f.source).unwrap();
    f.clean();
}

#[test]
fn creation_limits_apply_before_zip() {
    let f = Fixture::new();
    let input = f.root.join("content.json");
    fs::write(&f.output, b"previous delivery").unwrap();
    let mut spec = content(json!({"text":"ordinary text"}));
    // Escape expansion exceeds the XML limit even though the input fits in 8 MiB.
    let runs = vec![json!({"text":"&".repeat(100_000)}); 35];
    spec["sections"][0]["blocks"] = json!([{"type":"paragraph","runs":runs}]);
    fs::write(&input, serde_json::to_vec(&spec).unwrap()).unwrap();
    let err = d::create_document(&input, &f.output).unwrap_err();
    assert!(err.to_string().contains("16 MiB"), "{err:#}");
    assert_eq!(fs::read(&f.output).unwrap(), b"previous delivery");
    f.clean();
    let spec = content(json!({"text":"ordinary text"}));
    fs::write(&input, serde_json::to_vec(&spec).unwrap()).unwrap();
    d::create_document(&input, &f.output).unwrap();
    assert!(d::inspect_package(&f.output).is_ok());
}
