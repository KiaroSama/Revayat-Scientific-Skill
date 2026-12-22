use super::*;
#[test]
fn fill_verifies_split_field_owner() {
    let x = Fixture::new();
    let mut d = document(1);
    let group = d.add_object(
        dictionary! {"T"=>Object::string_literal("Group"),"V"=>Object::string_literal("untouched")},
    );
    let split = [
        ("Quantity", "Tx", "12"),
        ("Selection", "Ch", "Large"),
        ("Approved", "Btn", "Yes"),
    ];
    let mut terminals = Vec::new();
    for (name, kind, _) in split {
        let widgets = [0, 1].map(|_| {
            if kind == "Btn" {
                checkbox(&mut d, name, "Yes")
            } else {
                textfield(&mut d, name)
            }
        });
        let owner = d.add_object(dictionary! {
            "T"=>Object::string_literal(name), "FT"=>kind, "V"=>Object::string_literal("old"),
            "Parent"=>group, "Kids"=>widgets.map(Object::Reference).to_vec(),
        });
        if kind == "Ch" {
            d.get_object_mut(owner).unwrap().as_dict_mut().unwrap().set(
                "Opt",
                vec![
                    Object::string_literal("Small"),
                    Object::string_literal("Large"),
                ],
            );
        }
        for id in widgets {
            let widget = d.get_object_mut(id).unwrap().as_dict_mut().unwrap();
            widget.remove(b"T");
            widget.remove(b"FT");
            widget.set("Parent", owner);
        }
        terminals.push((owner, widgets));
    }
    d.get_object_mut(group).unwrap().as_dict_mut().unwrap().set(
        "Kids",
        terminals
            .iter()
            .map(|(id, _)| Object::Reference(*id))
            .collect::<Vec<_>>(),
    );
    d.catalog_mut().unwrap().set(
        "AcroForm",
        dictionary! {"Fields"=>vec![Object::Reference(group)]},
    );
    let merged = textfield(&mut d, "Merged");
    let (radio_owner, radio_widgets) = radio(&mut d, "Mode", &["One", "Two"]);
    let values = fields(
        json!({"Group.Quantity":12,"Group.Selection":"Large","Group.Approved":true,"Merged":"changed","Mode":"Two"}),
    );
    let plan = f::plan_fill(&d, &values).unwrap();
    x.save(d);
    p::fill_pdf(&x.source, &x.output, &values, &[]).unwrap();
    let output = p::open_pdf(&x.output, false).unwrap();
    for ((owner, widgets), (_, _, expected)) in terminals.iter().zip(split) {
        let stored = output.get_dictionary(*owner).unwrap().get(b"V").unwrap();
        assert_eq!(f::text(stored).unwrap(), expected);
        for id in widgets {
            assert!(!output.get_dictionary(*id).unwrap().has(b"V"));
            assert_eq!(
                f::stored_value(&output, *id).unwrap().as_deref(),
                Some(expected)
            );
        }
    }
    assert_eq!(
        f::stored_value(&output, group).unwrap().as_deref(),
        Some("untouched")
    );
    assert_eq!(
        f::stored_value(&output, merged).unwrap().as_deref(),
        Some("changed")
    );
    assert_eq!(
        f::stored_value(&output, radio_owner).unwrap().as_deref(),
        Some("Two")
    );
    assert_eq!(
        output
            .get_dictionary(radio_widgets[0])
            .unwrap()
            .get(b"AS")
            .unwrap()
            .as_name()
            .unwrap(),
        b"Off"
    );
    assert_eq!(
        output
            .get_dictionary(radio_widgets[1])
            .unwrap()
            .get(b"AS")
            .unwrap()
            .as_name()
            .unwrap(),
        b"Two"
    );
    f::verify_fill(&output, &plan).unwrap();

    let mut changed = false;
    let before = fs::read(&x.output).unwrap();
    assert!(
        p::fill_pdf_observed(&x.source, &x.output, &values, &[], |boundary, path| {
            if boundary == p::PdfBoundary::StageWritten {
                let mut staged = p::open_pdf(path, false)?;
                staged
                    .get_object_mut(terminals[0].0)?
                    .as_dict_mut()?
                    .set("V", Object::string_literal("stale"));
                assert!(f::verify_fill(&staged, &plan).is_err());
                staged.save(path)?;
                changed = true;
            }
            Ok(())
        })
        .is_err()
    );
    assert!(changed);
    assert_eq!(fs::read(&x.output).unwrap(), before);
}

fn values(doc: &lopdf::Document, id: lopdf::ObjectId) -> Vec<String> {
    let ap = n::resolved(doc, doc.get_dictionary(id).unwrap().get(b"AP").unwrap())
        .unwrap()
        .as_dict()
        .unwrap();
    let normal = n::resolved(doc, ap.get(b"N").unwrap())
        .unwrap()
        .as_stream()
        .unwrap();
    Content::decode(&c::decoded(normal).unwrap())
        .unwrap()
        .operations
        .iter()
        .filter(|op| op.operator == "BDC")
        .filter_map(|op| op.operands.get(1)?.as_dict().ok()?.get(b"ActualText").ok())
        .map(|o| f::text(o).unwrap())
        .collect()
}

#[test]
fn refill_keeps_one_current_actualtext() {
    let x = Fixture::new();
    let mut d = document(1);
    let id = textfield(&mut d, "note");
    let border = d.add_object(lopdf::Stream::new(dictionary! {}, b"0 0 5 5 re S".to_vec()));
    let rollover = appearance(&mut d, true);
    d.get_object_mut(id)
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set("AP", dictionary! {"N"=>border,"R"=>rollover});
    x.save(d);
    p::fill_pdf(&x.source, &x.output, &fields(json!({"note":"قدیمی"})), &[]).unwrap();
    let path = x.temp.path().join("again.pdf");
    p::fill_pdf(&x.output, &path, &fields(json!({"note":"جدید"})), &[]).unwrap();
    let mut saved = p::open_pdf(&path, false).unwrap();
    assert_eq!(values(&saved, id), ["جدید"]);
    let ap = saved
        .get_dictionary(id)
        .unwrap()
        .get(b"AP")
        .unwrap()
        .as_dict()
        .unwrap();
    assert_eq!(ap.get(b"R").unwrap().as_reference().unwrap(), rollover);
    let normal = ap.get(b"N").unwrap().as_reference().unwrap();
    let stream = saved.get_object(normal).unwrap().as_stream().unwrap();
    let content = Content::decode(&c::decoded(stream).unwrap()).unwrap();
    for operator in ["S", "q", "W", "Q"] {
        assert_eq!(
            content
                .operations
                .iter()
                .filter(|op| op.operator == operator)
                .count(),
            1
        );
    }
    saved.objects.insert(
        normal,
        Object::Stream(lopdf::Stream::new(
            dictionary! {},
            b"/Span << /ActualText (stale) >> BDC BT /RvForm 12 Tf ET".to_vec(),
        )),
    );
    let plan = f::plan_fill(&saved, &fields(json!({"note":"change"}))).unwrap();
    assert!(f::apply_fill(&mut saved, &plan).is_err());
}

#[test]
fn choice_appearance_uses_display_label() {
    let x = Fixture::new();
    let mut d = document(1);
    let id = textfield(&mut d, "size");
    let choice = d.get_object_mut(id).unwrap().as_dict_mut().unwrap();
    choice.set("FT", "Ch");
    let label = Object::String(
        [0xfeff]
            .into_iter()
            .chain("درشت".encode_utf16())
            .flat_map(u16::to_be_bytes)
            .collect(),
        lopdf::StringFormat::Hexadecimal,
    );
    let pair = Object::Array(vec![Object::string_literal("L"), label]);
    choice.set("Opt", vec![Object::string_literal("S"), pair.clone()]);
    choice.set("I", vec![Object::Integer(0)]);
    choice.set("Ff", (1 << 17) | (1 << 18));
    x.save(d);
    for (code, display, index) in [
        ("L", "درشت", Some(1)),
        ("S", "S", Some(0)),
        ("free", "free", None),
    ] {
        p::fill_pdf(&x.source, &x.output, &fields(json!({"size":code})), &[]).unwrap();
        let d = p::open_pdf(&x.output, false).unwrap();
        assert_eq!(values(&d, id), [display]);
        assert_eq!(f::stored_value(&d, id).unwrap().unwrap(), code);
        assert_eq!(
            d.get_dictionary(id)
                .unwrap()
                .get(b"I")
                .ok()
                .map(|x| x.as_array().unwrap()[0].as_i64().unwrap()),
            index
        );
    }
    let mut d = p::open_pdf(&x.source, false).unwrap();
    for bad in [
        vec![pair.clone(), pair.clone()],
        vec![Object::Array(vec![Object::string_literal("L")])],
    ] {
        d.get_object_mut(id)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Opt", bad);
        assert!(f::plan_fill(&d, &fields(json!({"size":"L"}))).is_err());
    }
}

#[test]
fn inspect_typed_signature_and_multiselect() {
    let mut d = document(1);
    let sig = d.add_object(
        dictionary! {"Type"=>"Sig","Contents"=>Object::string_literal("private-synthetic-marker")},
    );
    for name in ["filled", "empty", "list", "plain"] {
        let id = textfield(&mut d, name);
        let w = d.get_object_mut(id).unwrap().as_dict_mut().unwrap();
        match name {
            "filled" => {
                w.set("FT", "Sig");
                w.set("V", sig);
            }
            "empty" => {
                w.set("FT", "Sig");
                w.remove(b"V");
            }
            "list" => {
                w.set("FT", "Ch");
                w.set("Ff", 1 << 21);
                w.set(
                    "V",
                    vec![Object::string_literal("A"), Object::string_literal("B")],
                );
            }
            _ => {}
        }
    }
    let rows = f::inventory(&d).unwrap();
    assert!(!json!(rows).to_string().contains("private-synthetic-marker"));
    assert_eq!(rows[0]["signed"], true);
    assert_eq!(rows[1]["signed"], false);
    assert_eq!(rows[2]["value"], json!(["A", "B"]));
    assert_eq!(rows[3]["value"], "old");
    assert!(f::ensure_transformable(&d).is_err());
    assert!(f::plan_fill(&d, &fields(json!({"list":"A"}))).is_err());
}

#[test]
fn multiple_fields_share_one_font_stream() {
    for count in [2, 3] {
        let x = Fixture::new();
        let mut d = document(1);
        let mut fields = serde_json::Map::new();
        let mut ids = Vec::new();
        for name in ["A", "B", "C"].into_iter().take(count) {
            ids.push(textfield(&mut d, name));
            fields.insert(name.into(), json!(if name == "A" { "آمد" } else { "text" }));
        }
        x.save(d);
        p::fill_pdf(&x.source, &x.output, &fields, &[]).unwrap();
        let saved = p::open_pdf(&x.output, false).unwrap();
        let files = saved
            .objects
            .values()
            .filter_map(|o| {
                o.as_dict()
                    .ok()?
                    .get(b"FontFile2")
                    .ok()?
                    .as_reference()
                    .ok()
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(files.len(), 1);
        for id in ids {
            assert_eq!(
                values(&saved, id),
                [f::stored_value(&saved, id).unwrap().unwrap()]
            );
        }
    }
}

#[test]
fn partial_selection_avoids_omitted_widgets() {
    let x = Fixture::new();
    let mut d = document(2);
    let (_, kids) = radio(&mut d, "which", &["keep", "omitted-marker"]);
    let pages = pages(&d);
    let page = d.get_object_mut(pages[0]).unwrap().as_dict_mut().unwrap();
    page.set("Annots", vec![Object::Reference(kids[0])]);
    append_annot(&mut d, pages[1], kids[1]);
    for (kid, page) in kids.iter().zip(pages) {
        d.get_object_mut(*kid)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("P", page);
    }
    x.save(d);
    p::extract_pages(&x.source, &x.output, 1, 2).unwrap();
    let before = fs::read(&x.output).unwrap();
    match p::extract_pages(&x.source, &x.output, 1, 1) {
        Err(_) => assert_eq!(fs::read(&x.output).unwrap(), before),
        Ok(()) => {
            let doc = p::open_pdf(&x.output, false).unwrap();
            assert!(!doc.objects.contains_key(&kids[1]));
            assert_eq!(
                doc.objects
                    .values()
                    .filter(|o| o.as_dict().is_ok_and(|d| d
                        .get(b"Type")
                        .and_then(Object::as_name)
                        .ok()
                        == Some(b"Page")))
                    .count(),
                1
            );
        }
    }
}

#[test]
fn shaping_cluster_lookup_preserves_marks() {
    for text in ["مُهر 12", "A\u{301}BA", "آزمون test"] {
        let mut d = document(1);
        let (font, ops) =
            revayat_scientific::pdf_font::appearance(&mut d, text, 210., 42.).unwrap();
        let cmap = d
            .get_dictionary(font)
            .unwrap()
            .get(b"ToUnicode")
            .unwrap()
            .as_reference()
            .unwrap();
        let bytes = c::decoded(d.get_object(cmap).unwrap().as_stream().unwrap()).unwrap();
        assert!(bytes.windows(11).any(|w| w == b"beginbfchar"));
        assert!(ops.iter().any(|op| op.operator == "Tj"));
    }
}

#[test]
fn refill_rejects_ambiguous_value_runs_before_publication() {
    for example in [
        None,
        Some(
            "/Span << /ActualText (label) >> BDC BT (label) Tj ET EMC /Span << /ActualText (value) >> BDC BT (value) Tj ET EMC",
        ),
        Some("BT (label) Tj ET BT (value) Tj ET"),
        Some("/Span << /ActualText (label) >> BDC BT (label) Tj ET EMC"),
    ] {
        let x = Fixture::new();
        let mut doc = document(1);
        let id = textfield(&mut doc, "note");
        let normal = if let Some(content) = example {
            Object::Reference(doc.add_object(lopdf::Stream::new(
                dictionary! {},
                content.as_bytes().to_vec(),
            )))
        } else {
            Object::Dictionary(dictionary! {"Off"=>appearance(&mut doc, false)})
        };
        doc.get_object_mut(id)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("AP", dictionary! {"N"=>normal});
        x.save(doc);
        fs::write(&x.output, b"existing delivery").unwrap();
        let source = fs::read(&x.source).unwrap();
        assert!(p::fill_pdf(&x.source, &x.output, &fields(json!({"note":"جدید"})), &[]).is_err());
        assert_eq!(fs::read(&x.output).unwrap(), b"existing delivery");
        assert_eq!(fs::read(&x.source).unwrap(), source);
    }
}

#[test]
fn refill_rejects_named_appearance_properties_without_replacing_delivery() {
    for resolved in [true, false] {
        let x = Fixture::new();
        let mut doc = document(1);
        let id = textfield(&mut doc, "note");
        let mut resources = dictionary! {};
        if resolved {
            resources.set(
                "Properties",
                dictionary! {"Old"=>dictionary! {
                    "ActualText"=>Object::string_literal("old")
                }},
            );
        }
        let normal = doc.add_object(lopdf::Stream::new(
            dictionary! {"Type"=>"XObject","Subtype"=>"Form","Resources"=>resources},
            b"/Span /Old BDC BT /F1 12 Tf (old) Tj ET EMC".to_vec(),
        ));
        doc.get_object_mut(id)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("AP", dictionary! {"N"=>normal});
        x.save(doc);
        x.previous();
        let before = fs::read(&x.source).unwrap();
        let err =
            p::fill_pdf(&x.source, &x.output, &fields(json!({"note":"new"})), &[]).unwrap_err();
        assert!(
            format!("{err:#}").contains("cannot verify the field's accessible text"),
            "{err:#}"
        );
        x.preserved();
        assert_eq!(fs::read(&x.source).unwrap(), before);
    }
}

#[test]
fn refill_preserves_transformed_appearance_artwork() {
    let x = Fixture::new();
    let mut doc = document(1);
    let id = textfield(&mut doc, "note");
    let normal = doc.add_object(lopdf::Stream::new(
        dictionary! {
            "Type"=>"XObject", "Subtype"=>"Form",
            "BBox"=>vec![10.into(), 20.into(), 35.into(), 240.into()],
            "Matrix"=>vec![0.into(), 1.into(), (-1).into(), 0.into(), 240.into(), (-10).into()]
        },
        b"10 20 25 220 re S".to_vec(),
    ));
    doc.get_dictionary_mut(id)
        .unwrap()
        .set("AP", dictionary! {"N"=>normal});
    x.save(doc.clone());
    let original = fs::read(&x.source).unwrap();
    let second = x.temp.path().join("second.pdf");
    for (input, output, value) in [
        (&x.source, &x.output, "first"),
        (&x.output, &second, "second"),
    ] {
        p::fill_pdf(input, output, &fields(json!({"note":value})), &[]).unwrap();
        let saved = p::open_pdf(output, false).unwrap();
        assert_eq!(values(&saved, id), [value]);
        let widget = saved.get_dictionary(id).unwrap();
        let ap = n::resolved(&saved, widget.get(b"AP").unwrap())
            .unwrap()
            .as_dict()
            .unwrap();
        let stream = n::resolved(&saved, ap.get(b"N").unwrap())
            .unwrap()
            .as_stream()
            .unwrap();
        assert_eq!(
            p::rectangle(stream.dict.get(b"BBox").unwrap()).unwrap(),
            [0., 0., 220., 25.]
        );
        let ops = Content::decode(&c::decoded(stream).unwrap())
            .unwrap()
            .operations;
        let transform = ops
            .iter()
            .filter(|op| op.operator == "cm")
            .collect::<Vec<_>>();
        assert_eq!(transform.len(), 1);
        assert_eq!(
            transform[0]
                .operands
                .iter()
                .map(|n| n.as_float().unwrap())
                .collect::<Vec<_>>(),
            [0., 1., -1., 0., 240., -10.]
        );
        assert_eq!(ops.iter().filter(|op| op.operator == "S").count(), 1);
        assert_eq!(ops.iter().filter(|op| op.operator == "W").count(), 2);
        assert_eq!(ops.iter().filter(|op| op.operator == "q").count(), 2);
        assert_eq!(ops.iter().filter(|op| op.operator == "Q").count(), 2);
    }
    assert_eq!(fs::read(&x.source).unwrap(), original);

    let prior = fs::read(&second).unwrap();
    let Object::Stream(stream) = doc.get_object_mut(normal).unwrap() else {
        panic!("normal appearance is not a stream");
    };
    stream.dict.set("Matrix", vec![Object::Integer(0); 6]);
    x.save(doc);
    let degenerate = fs::read(&x.source).unwrap();
    assert!(p::fill_pdf(&x.source, &second, &fields(json!({"note":"blocked"})), &[]).is_err());
    assert_eq!(fs::read(&x.source).unwrap(), degenerate);
    assert_eq!(fs::read(&second).unwrap(), prior);
}

#[test]
fn refill_refuses_unrepresentable_artwork_geometry() {
    let mut accepted = Vec::new();
    for (bbox, matrix) in [
        ([0., 0., 25., 220.], [1e38, 1e38, 1e-38, 2e-38, 0., 0.]),
        ([-3e38, 0., 3e38, 1.], [1., 0., 0., 1., 0., 0.]),
    ] {
        let x = Fixture::new();
        let mut doc = document(1);
        let id = textfield(&mut doc, "note");
        let normal = doc.add_object(lopdf::Stream::new(
            dictionary! {
                "Type"=>"XObject", "Subtype"=>"Form",
                "BBox"=>bbox.map(Object::Real).to_vec(),
                "Matrix"=>matrix.map(Object::Real).to_vec()
            },
            b"0 0 1 1 re S".to_vec(),
        ));
        doc.get_dictionary_mut(id)
            .unwrap()
            .set("AP", dictionary! {"N"=>normal});
        x.save(doc);
        p::open_pdf(&x.source, false).unwrap();
        let original = fs::read(&x.source).unwrap();
        x.previous();
        if p::fill_pdf(
            &x.source,
            &x.output,
            &fields(json!({"note":"blocked"})),
            &[],
        )
        .is_ok()
        {
            accepted.push((bbox, matrix));
        } else {
            x.preserved();
        }
        assert_eq!(fs::read(&x.source).unwrap(), original);
    }
    assert!(
        accepted.is_empty(),
        "unrepresentable geometry accepted: {accepted:?}"
    );
}
