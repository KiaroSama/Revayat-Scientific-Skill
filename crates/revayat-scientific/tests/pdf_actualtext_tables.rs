#[path = "common/pdf.rs"]
mod common;
use lopdf::{
    Object, Stream,
    content::{Content, Operation},
    dictionary,
};
use std::fs;

#[test]
fn outer_actualtext_replaces_form_once() {
    use revayat_scientific::{pdf, pdf_content, pdf_extract};

    let x = common::Fixture::new();
    let mut d = common::blank();
    let page = common::pages(&d)[0];
    let form = |data: &[u8]| {
        Stream::new(
            dictionary! {
                "Type"=>"XObject", "Subtype"=>"Form", "BBox"=>vec![0.into(), 0.into(), 500.into(), 500.into()],
            },
            data.to_vec(),
        )
    };
    let inner = d.add_object(form(
        b"/Span << /ActualText (inner) >> BDC BT /F1 12 Tf 40 410 Td (painted) Tj ET EMC",
    ));
    let outer = d.add_object(form(b"/Inner Do"));
    let visible = d.add_object(form(b"BT /F1 12 Tf 40 250 Td (visible) Tj ET"));
    let resources = d
        .get_dictionary(page)
        .unwrap()
        .get(b"Resources")
        .unwrap()
        .as_reference()
        .unwrap();
    d.get_object_mut(resources)
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set(
            "XObject",
            dictionary! {"Outer"=>outer,"Inner"=>inner,"Visible"=>visible},
        );
    d.change_page_content(page, b"30 340 300 100 re S\n/Span << /ActualText (-0.25 mV) >> BDC\n/Outer Do\nEMC\nBT /F1 12 Tf 40 300 Td (following) Tj ET\n/Visible Do\n".to_vec()).unwrap();
    x.save(d);

    let d = pdf::open_pdf(&x.source, false).unwrap();
    for value in [
        pdf_content::stored_page_text(&d, page).unwrap(),
        pdf_content::page_text(&d, page).unwrap(),
    ] {
        assert_eq!(value.matches("-0.25 mV").count(), 1, "{value:?}");
        assert!(
            !value.contains("inner") && !value.contains("painted"),
            "{value:?}"
        );
        assert!(
            value.contains("following") && value.contains("visible"),
            "{value:?}"
        );
    }
    pdf_extract::extract_tables(&x.source, &x.output).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&fs::read(&x.output).unwrap()).unwrap();
    assert_eq!(
        report["pages"][0]["tables"][0]["cells"],
        serde_json::json!([["-0.25 mV"]])
    );
}

#[test]
fn actualtext_before_text_position_keeps_table_cell_value() {
    for rotation in [0, 90, 180, 270] {
        let fixture = common::Fixture::new();
        let mut doc = common::blank();
        let page = common::pages(&doc)[0];
        let mut operations = Vec::new();
        for x in [30, 330] {
            operations.extend([
                Operation::new("m", vec![x.into(), 340.into()]),
                Operation::new("l", vec![x.into(), 440.into()]),
                Operation::new("S", vec![]),
            ]);
        }
        for y in [340, 440] {
            operations.extend([
                Operation::new("m", vec![30.into(), y.into()]),
                Operation::new("l", vec![330.into(), y.into()]),
                Operation::new("S", vec![]),
            ]);
        }
        operations.extend([
            Operation::new(
                "BDC",
                vec![
                    Object::Name(b"Span".to_vec()),
                    Object::Dictionary(dictionary! {
                        "ActualText" => Object::string_literal("-0.25 mV")
                    }),
                ],
            ),
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), 12.into()]),
            Operation::new(
                "Tm",
                vec![
                    1.into(),
                    0.into(),
                    0.into(),
                    1.into(),
                    40.into(),
                    410.into(),
                ],
            ),
            Operation::new("Tj", vec![Object::string_literal("painted glyphs")]),
            Operation::new("ET", vec![]),
            Operation::new("EMC", vec![]),
        ]);
        doc.change_page_content(page, Content { operations }.encode().unwrap())
            .unwrap();
        doc.get_object_mut(page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Rotate", rotation);
        fixture.save(doc);
        let original = fs::read(&fixture.source).unwrap();
        assert_eq!(
            revayat_scientific::pdf::pdf_text(&fixture.source)
                .unwrap()
                .trim(),
            "-0.25 mV"
        );
        revayat_scientific::pdf_extract::extract_tables(&fixture.source, &fixture.output).unwrap();
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(&fixture.output).unwrap()).unwrap();
        assert_eq!(
            report["pages"][0]["tables"][0]["cells"],
            serde_json::json!([["-0.25 mV"]]),
            "ActualText cell was lost at page rotation {rotation}"
        );
        assert_eq!(fs::read(&fixture.source).unwrap(), original);

        // PDF paint order is independent of visual order. Exercise separate
        // Tm fragments and opaque ActualText blocks on the same baseline.
        for (paint, expected) in [
            (
                "BT /F1 12 Tf 1 0 0 1 40 410 Tm (23.) Tj 1 0 0 1 57 410 Tm (5) Tj ET",
                "23.5",
            ),
            (
                "BT /F1 12 Tf 1 0 0 1 57 410 Tm (5) Tj 1 0 0 1 40 410 Tm (23.) Tj ET",
                "23.5",
            ),
            (
                "BT /F1 12 Tf 1 0 0 1 52 410 Tm (3.5) Tj 1 0 0 1 40 410 Tm (-2) Tj ET",
                "-23.5",
            ),
            (
                "/Span << /ActualText (25) >> BDC BT /F1 12 Tf 46 410 Td (X) Tj ET EMC \
                 /Span << /ActualText (-0.) >> BDC BT /F1 12 Tf 40 410 Td (Y) Tj ET EMC",
                "-0.25",
            ),
            // Different physical baselines retain the previous cell policy.
            (
                "BT /F1 12 Tf 1 0 0 1 57 380 Tm (second) Tj 1 0 0 1 40 410 Tm (first) Tj ET",
                "secondfirst",
            ),
        ] {
            let mut document = common::blank();
            let page = common::pages(&document)[0];
            document
                .get_object_mut(page)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("Rotate", rotation);
            document
                .change_page_content(
                    page,
                    format!("30 340 300 100 re S 180 340 m 180 440 l S {paint}").into_bytes(),
                )
                .unwrap();
            fixture.save(document);
            let source = fs::read(&fixture.source).unwrap();
            revayat_scientific::pdf_extract::extract_tables(&fixture.source, &fixture.output)
                .unwrap();
            let report: serde_json::Value =
                serde_json::from_slice(&fs::read(&fixture.output).unwrap()).unwrap();
            assert_eq!(
                report["pages"][0]["tables"][0]["cells"],
                serde_json::json!([[expected, ""]]),
                "rotation {rotation}: {paint}"
            );
            assert_eq!(fs::read(&fixture.source).unwrap(), source);
        }
    }
}

#[test]
fn single_tj_keeps_distinct_cell_values() {
    for rotation in [0, 90, 180, 270] {
        let x = common::Fixture::new();
        let mut d = common::blank();
        let page = common::pages(&d)[0];
        d.get_object_mut(page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Rotate", rotation);
        d.change_page_content(page,b"30 340 300 100 re S 180 340 m 180 440 l S BT /F1 12 Tf 40 410 Td [(-1) 10 (.2) -12000 (+3)] TJ ET".to_vec()).unwrap();
        x.save(d);
        revayat_scientific::pdf_extract::extract_tables(&x.source, &x.output).unwrap();
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(&x.output).unwrap()).unwrap();
        assert_eq!(
            report["pages"][0]["tables"][0]["cells"],
            serde_json::json!([["-1.2", "+3"]])
        );
    }
}
