#[path = "common/pdf.rs"]
mod common;
use common::*;
use lopdf::{
    Object,
    content::{Content, Operation},
    dictionary,
};
use revayat_scientific::{pdf as p, pdf_forms as f, pdf_ocr};
use std::fs;
fn layer(paint: Option<&str>) -> lopdf::Document {
    let mut d = document(1);
    let page = pages(&d)[0];
    let mut content = Content::decode(&d.get_page_content(page)).unwrap();
    for operation in &mut content.operations {
        if operation.operator == "Tj" {
            operation.operands = vec![Object::string_literal("OCRMarker Untouched source 1")];
        }
    }
    content
        .operations
        .insert(1, Operation::new("Tr", vec![3.into()]));
    d.change_page_content(page, content.encode().unwrap())
        .unwrap();
    if let Some(paint) = paint {
        d.add_page_contents(page, paint.as_bytes().to_vec())
            .unwrap();
    }
    d
}
fn painted_source() -> lopdf::Document {
    let mut doc = blank();
    let page = pages(&doc)[0];
    doc.add_page_contents(
        page,
        b"q 0.2 0.4 0.8 rg 20 20 90 90 re f 0.8 0.1 0.2 RG 3 w 30 150 m 220 150 l S Q".to_vec(),
    )
    .unwrap();
    doc
}
fn refuse(layer: lopdf::Document) {
    let x = Fixture::new();
    x.save(painted_source());
    x.previous();
    let before = fs::read(&x.source).unwrap();
    assert!(pdf_ocr::ocr_with_backend(&x.source, &x.output, |_, _| Ok(layer.clone())).is_err());
    x.preserved();
    assert_eq!(fs::read(&x.source).unwrap(), before);
    assert_eq!(fs::read_dir(x.temp.path()).unwrap().count(), 2);
}
#[test]
fn test_filled_stroked_and_shaded_layers_are_rejected() {
    for paint in [
        "q 0 0 100 100 re f Q",
        "q 0 0 100 100 re S Q",
        "q /Paint sh Q",
    ] {
        refuse(layer(Some(paint)));
    }
}
#[test]
fn test_nested_form_painting_is_rejected() {
    let mut d = layer(None);
    let form=d.add_object(lopdf::Stream::new(dictionary!{"Type"=>"XObject","Subtype"=>"Form","BBox"=>vec![0.into(),0.into(),400.into(),500.into()]},b"0 0 400 500 re f".to_vec()));
    let page = pages(&d)[0];
    let mut resources = f::inherited(&d, page, b"Resources")
        .unwrap()
        .unwrap()
        .as_dict()
        .unwrap()
        .clone();
    resources.set("XObject", dictionary! {"Paint"=>form});
    d.get_object_mut(page)
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set("Resources", resources);
    d.add_page_contents(page, b"q /Paint Do Q".to_vec())
        .unwrap();
    refuse(d);
}
#[test]
fn test_visible_text_and_images_still_fail() {
    refuse(layer(Some("BT 0 Tr /F1 12 Tf (visible) Tj ET")));
    let mut d = layer(None);
    image_page(&mut d, 10, 10, vec![0; 300], false);
    refuse(d);
}
#[test]
fn test_empty_layer_is_not_claimed_as_success() {
    refuse(blank());
}

#[test]
fn ocr_layer_positions_ignore_source_graphics_state() {
    let x = Fixture::new();
    let mut source = blank();
    let page = pages(&source)[0];
    source
        .add_page_contents(page, b"20 230 360 50 re S 2 0 0 2 0 0 cm".to_vec())
        .unwrap();
    x.save(source);
    let before = fs::read(&x.source).unwrap();

    pdf_ocr::ocr_with_backend(&x.source, &x.output, |_, _| Ok(layer(None))).unwrap();
    let report_path = x.temp.path().join("tables.json");
    revayat_scientific::pdf_extract::extract_tables(&x.output, &report_path).unwrap();
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(report_path).unwrap()).unwrap();
    assert_eq!(
        report["pages"][0]["tables"][0]["cells"],
        serde_json::json!([["OCRMarker Untouched source 1"]])
    );
    assert_eq!(fs::read(&x.source).unwrap(), before);
}

#[test]
fn mixed_ocr_reports_empty_pages() {
    let x = Fixture::new();
    let mut d = document(3);
    for page in pages(&d).into_iter().skip(1) {
        d.change_page_content(page, Vec::new()).unwrap();
    }
    x.save(d);
    let mut summary = String::new();
    pdf_ocr::ocr_with_backend_observed(
        &x.source,
        &x.output,
        |index, _| Ok(if index == 1 { layer(None) } else { blank() }),
        |message| summary = message.to_owned(),
    )
    .unwrap();
    assert_eq!(
        summary,
        "OCR existing-text pages [1]; recognized pages [2]; empty pages [3]"
    );
    assert!(!summary.contains("OCRMarker"));
    assert_eq!(
        p::geometry(&p::open_pdf(&x.output, false).unwrap())
            .unwrap()
            .len(),
        3
    );
    let prior = fs::read(&x.output).unwrap();
    summary.clear();
    assert!(
        pdf_ocr::ocr_with_backend_observed(
            &x.source,
            &x.output,
            |_, _| Ok(blank()),
            |message| summary = message.to_owned()
        )
        .is_err()
    );
    assert!(summary.is_empty());
    assert_eq!(fs::read(&x.output).unwrap(), prior);
    let blocked = x.temp.path().join("blocked.pdf");
    let mut called = false;
    assert!(
        pdf_ocr::ocr_with_backend_observed(
            &x.source,
            &blocked,
            |index, _| {
                if index == 1 {
                    called = true;
                    fs::create_dir(&blocked)?;
                }
                Ok(layer(None))
            },
            |message| summary = message.to_owned()
        )
        .is_err()
    );
    assert!(called);
    assert!(summary.is_empty());
}

#[test]
fn ocr_reuses_one_immutable_render_source() {
    use revayat_scientific::runtime::{CommandOutput, CommandSpec};
    use std::path::PathBuf;
    let x = Fixture::new();
    let mut d = document(3);
    let ids = pages(&d);
    for (index, id) in ids.iter().copied().enumerate().skip(1) {
        d.change_page_content(id, Vec::new()).unwrap();
        let page = d.get_dictionary_mut(id).unwrap();
        page.set("Rotate", (90 * index) as i64);
        page.set(
            "CropBox",
            vec![10.into(), 20.into(), 390.into(), 480.into()],
        );
    }
    let expected = p::geometry(&d).unwrap();
    x.save(d);
    let before = fs::read(&x.source).unwrap();
    let mut render_sources = Vec::new();
    let tool = |spec: &CommandSpec| -> anyhow::Result<CommandOutput> {
        if spec.args == ["--list-langs"] {
            return Ok(CommandOutput {
                code: 0,
                stdout: b"eng\n".to_vec(),
                stderr: vec![],
            });
        }
        assert_eq!(spec.args[7], "textonly_pdf=1");
        let mut layer = layer(None);
        let page = pages(&layer)[0];
        layer
            .get_dictionary_mut(page)?
            .set("MediaBox", vec![0.into(), 0.into(), 380.into(), 460.into()]);
        layer.save(PathBuf::from(&spec.args[1]).with_extension("pdf"))?;
        Ok(CommandOutput {
            code: 0,
            stdout: vec![],
            stderr: vec![],
        })
    };
    pdf_ocr::ocr_with_tools_rendered(
        &x.source,
        &x.output,
        "eng",
        72,
        30,
        (|| Ok(PathBuf::from("test-tesseract")), tool),
        |path, geometry, page, _dpi, image| {
            assert_eq!(geometry[page - 1].rect, [0., 0., 380., 460.]);
            assert!(geometry.iter().all(|g| g.rotation == 0));
            let bytes = fs::read(path)?;
            render_sources.push((path.to_owned(), bytes, page));
            fs::write(image, b"synthetic raster")?;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(render_sources.len(), 2);
    assert_eq!(render_sources[0].0, render_sources[1].0);
    assert_eq!(render_sources[0].1, render_sources[1].1);
    assert_eq!([render_sources[0].2, render_sources[1].2], [2, 3]);
    assert!(!render_sources[0].0.exists());
    assert_eq!(fs::read(&x.source).unwrap(), before);
    let output = p::open_pdf(&x.output, false).unwrap();
    assert_eq!(p::geometry(&output).unwrap(), expected);
    for page in 2..=3 {
        assert!(p::page_text(&output, page).unwrap().contains("OCRMarker"));
    }

    let previous = fs::read(&x.output).unwrap();
    let mut failed_source = None;
    assert!(
        pdf_ocr::ocr_with_tools_rendered(
            &x.source,
            &x.output,
            "eng",
            72,
            30,
            (|| Ok(PathBuf::from("test-tesseract")), tool),
            |path, _, _, _, _| {
                failed_source = Some(path.to_owned());
                anyhow::bail!("injected raster failure")
            },
        )
        .is_err()
    );
    assert!(!failed_source.unwrap().exists());
    assert_eq!(fs::read(&x.output).unwrap(), previous);

    let searchable = Fixture::new();
    searchable.save(document(1));
    pdf_ocr::ocr_with_tools_rendered(
        &searchable.source,
        &searchable.output,
        "eng",
        72,
        30,
        (|| Ok(PathBuf::from("test-tesseract")), tool),
        |_, _, _, _, _| panic!("text-only PDF must not normalize or render"),
    )
    .unwrap();
}
#[test]
#[ignore = "requires Poppler"]
fn test_valid_invisible_text_keeps_every_pixel_and_source_byte() {
    let x = Fixture::new();
    x.save(painted_source());
    let before = fs::read(&x.source).unwrap();
    let pixels = render(&x.source, 1);
    pdf_ocr::ocr_with_backend(&x.source, &x.output, |_, _| Ok(layer(None))).unwrap();
    assert_eq!(render(&x.output, 1), pixels);
    assert!(p::pdf_text(&x.output).unwrap().contains("OCRMarker"));
    assert!(p::pdf_text(&x.output).unwrap().contains("Untouched source"));
    assert_eq!(
        p::geometry(&p::open_pdf(&x.output, false).unwrap()).unwrap(),
        p::geometry(&p::open_pdf(&x.source, false).unwrap()).unwrap()
    );
    assert_eq!(fs::read(&x.source).unwrap(), before);
}
#[test]
fn test_late_bad_layer_rolls_back_whole_document() {
    let x = Fixture::new();
    let mut d = painted_source();
    let first = pages(&d)[0];
    let parent = d
        .get_dictionary(first)
        .unwrap()
        .get(b"Parent")
        .unwrap()
        .as_reference()
        .unwrap();
    let page = d.add_object(d.get_dictionary(first).unwrap().clone());
    let root = d.get_object_mut(parent).unwrap().as_dict_mut().unwrap();
    root.set(
        "Kids",
        vec![Object::Reference(first), Object::Reference(page)],
    );
    root.set("Count", 2);
    x.save(d);
    x.previous();
    let before = fs::read(&x.source).unwrap();
    let mut calls = Vec::new();
    assert!(
        pdf_ocr::ocr_with_backend(&x.source, &x.output, |index, _| {
            calls.push(index);
            Ok(layer(if index == 0 {
                None
            } else {
                Some("0 0 400 500 re f")
            }))
        })
        .is_err()
    );
    assert_eq!(calls, vec![0, 1]);
    x.preserved();
    assert_eq!(fs::read(&x.source).unwrap(), before);
    assert!(
        !fs::read_dir(x.temp.path())
            .unwrap()
            .any(|entry| entry.unwrap().path().is_dir())
    );
}
#[test]
#[ignore = "requires Poppler"]
fn test_rotation_and_nonzero_crop_keep_geometry_and_pixels() {
    for rotation in [0, 90, 180, 270] {
        let x = Fixture::new();
        let mut d = painted_source();
        let page = pages(&d)[0];
        let page = d.get_object_mut(page).unwrap().as_dict_mut().unwrap();
        page.set(
            "CropBox",
            vec![20.into(), 30.into(), 380.into(), 470.into()],
        );
        page.set("Rotate", rotation);
        x.save(d);
        let before = fs::read(&x.source).unwrap();
        let geometry = p::geometry(&p::open_pdf(&x.source, false).unwrap()).unwrap();
        let pixels = render(&x.source, 1);
        pdf_ocr::ocr_with_backend(&x.source, &x.output, |_, _| {
            let mut d = layer(None);
            d.get_object_mut(pages(&d)[0])?
                .as_dict_mut()?
                .set("MediaBox", vec![0.into(), 0.into(), 360.into(), 440.into()]);
            Ok(d)
        })
        .unwrap();
        assert_eq!(render(&x.output, 1), pixels);
        assert!(p::pdf_text(&x.output).unwrap().contains("OCRMarker"));
        assert!(p::pdf_text(&x.output).unwrap().contains("Untouched source"));
        assert_eq!(
            p::geometry(&p::open_pdf(&x.output, false).unwrap()).unwrap(),
            geometry
        );
        assert_eq!(fs::read(&x.source).unwrap(), before);
    }
}
#[test]
fn test_dimension_mismatch_remains_blocking() {
    let mut d = layer(None);
    d.get_object_mut(pages(&d)[0])
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set("MediaBox", vec![0.into(), 0.into(), 410.into(), 500.into()]);
    refuse(d);
}
#[test]
fn ocr_refuses_unmapped_layer_geometry() {
    for clipped in [false, true] {
        let mut d = layer(None);
        let page = pages(&d)[0];
        let page = d.get_dictionary_mut(page).unwrap();
        if clipped {
            page.set("MediaBox", vec![0.into(), 0.into(), 420.into(), 520.into()]);
            page.set(
                "CropBox",
                vec![10.into(), 10.into(), 410.into(), 510.into()],
            );
        } else {
            page.set("MediaBox", vec![0.into(), 0.into(), 500.into(), 400.into()]);
            page.set("Rotate", 90);
        }
        refuse(d);
    }
    let mut d = layer(None);
    let page = pages(&d)[0];
    d.get_dictionary_mut(page).unwrap().set(
        "MediaBox",
        vec![5.into(), 10.into(), 405.into(), 510.into()],
    );
    let x = Fixture::new();
    x.save(painted_source());
    pdf_ocr::ocr_with_backend(&x.source, &x.output, |_, _| Ok(d.clone())).unwrap();
    assert!(p::pdf_text(&x.output).unwrap().contains("OCRMarker"));
}
#[test]
fn test_backend_failure_and_deadline_keep_previous_output() {
    let x = Fixture::new();
    x.save(painted_source());
    x.previous();
    let before = fs::read(&x.source).unwrap();
    for deadline in [false, true] {
        let result = pdf_ocr::ocr_with_backend(&x.source, &x.output, |_, _| {
            if deadline {
                Err(revayat_scientific::runtime::DeadlineExceeded {
                    idle: false,
                    limit: std::time::Duration::from_secs(1),
                }
                .into())
            } else {
                anyhow::bail!("injected backend failure")
            }
        });
        assert!(result.is_err());
        if !deadline {
            assert!(
                result
                    .as_ref()
                    .unwrap_err()
                    .to_string()
                    .contains("injected backend failure")
            );
        }
        if deadline {
            assert!(
                result
                    .unwrap_err()
                    .downcast_ref::<revayat_scientific::runtime::DeadlineExceeded>()
                    .is_some()
            );
        }
        x.preserved();
        assert_eq!(fs::read(&x.source).unwrap(), before);
    }
}
#[test]
fn test_original_alias_refuses_before_backend_invocation() {
    let x = Fixture::new();
    x.save(painted_source());
    let before = fs::read(&x.source).unwrap();
    let mut called = false;
    assert!(
        pdf_ocr::ocr_with_backend(&x.source, &x.source, |_, _| {
            called = true;
            Ok(layer(None))
        })
        .is_err()
    );
    assert!(!called);
    assert_eq!(fs::read(&x.source).unwrap(), before);
}
