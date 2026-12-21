#[path = "common/pdf.rs"]
mod common;
use lopdf::{Stream, dictionary};
use revayat_scientific::{pdf::PdfBoundary, pdf_extract};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn fixture() -> common::Fixture {
    let fixture = common::Fixture::new();
    let mut doc = common::blank();
    let page = common::pages(&doc)[0];
    let image = doc.add_object(Stream::new(dictionary! {"Type"=>"XObject", "Subtype"=>"Image", "Width"=>2, "Height"=>2, "BitsPerComponent"=>8, "ColorSpace"=>"DeviceRGB"}, vec![10_u8; 12]));
    doc.get_dictionary_mut(page).unwrap().set(
        "Resources",
        dictionary! {"XObject"=>dictionary! {"I"=>image}},
    );
    doc.change_page_content(page, b"q 20 0 0 20 0 0 cm /I Do Q".to_vec())
        .unwrap();
    fixture.save(doc);
    fixture
}
fn contents(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (path.file_name().unwrap().into(), fs::read(path).unwrap())
        })
        .collect()
}

#[test]
fn image_export_rejects_a_valid_earlier_stage_substitution() {
    let f = fixture();
    let output = f.temp.path().join("images");
    pdf_extract::extract_images(&f.source, &output).unwrap();
    let previous = contents(&output);
    let original = fs::read(&f.source).unwrap();
    let mut first = None::<PathBuf>;
    let mut reached = false;
    let result = pdf_extract::extract_images_observed(&f.source, &output, |boundary, path| {
        if boundary == PdfBoundary::StageWritten {
            if let Some(first) = &first {
                image::RgbImage::from_pixel(2, 2, image::Rgb([250, 0, 0])).save(first)?;
                reached = true;
            } else if path.extension().is_some_and(|e| e == "png") {
                first = Some(path.to_owned());
            }
        }
        Ok(())
    });
    assert!(
        reached,
        "a complete encoded image must be substituted at a later stage boundary"
    );
    assert!(
        result.is_err(),
        "a substituted extracted image was published"
    );
    assert_eq!(contents(&output), previous);
    assert_eq!(fs::read(&f.source).unwrap(), original);
}

#[test]
fn unchanged_image_export_preserves_native_content_and_manifest() {
    let f = fixture();
    let output = f.temp.path().join("images");
    pdf_extract::extract_images(&f.source, &output).unwrap();
    let previous = contents(&output);
    pdf_extract::extract_images(&f.source, &output).unwrap();
    assert_eq!(contents(&output), previous);
    assert!(previous.contains_key(Path::new("images.json")));
}

#[test]
fn image_batch_includes_manifest_in_limit() {
    let f = fixture();
    let output = f.temp.path().join("images");
    pdf_extract::extract_images(&f.source, &output).unwrap();
    let previous = contents(&output);
    let total = previous.values().map(Vec::len).sum::<usize>();
    pdf_extract::extract_images_with_budget(&f.source, &output, total, |_, _| Ok(())).unwrap();
    assert!(
        pdf_extract::extract_images_with_budget(&f.source, &output, total - 1, |_, _| Ok(()))
            .is_err()
    );
    assert_eq!(contents(&output), previous);

    let mut d = revayat_scientific::pdf::open_pdf(&f.source, false).unwrap();
    let page = common::pages(&d)[0];
    let id = revayat_scientific::pdf_content::artwork(&d, 1).unwrap().1[0].xref;
    let mask = d.add_object(Stream::new(dictionary! {"Type"=>"XObject", "Subtype"=>"Image", "Width"=>2, "Height"=>2, "BitsPerComponent"=>8, "ColorSpace"=>"DeviceGray"}, vec![128; 4]));
    d.get_object_mut((id, 0))
        .unwrap()
        .as_stream_mut()
        .unwrap()
        .dict
        .set("SMask", mask);
    d.change_page_content(page, b"q 20 0 0 20 0 0 cm /I Do /I Do Q".to_vec())
        .unwrap();
    f.save(d);
    pdf_extract::extract_images(&f.source, &output).unwrap();
    let previous = contents(&output);
    let manifest: serde_json::Value =
        serde_json::from_slice(&previous[Path::new("images.json")]).unwrap();
    assert_eq!(manifest["images"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["placements"].as_array().unwrap().len(), 2);
    let total = previous.values().map(Vec::len).sum::<usize>();
    let preview = previous
        .iter()
        .find(|(path, _)| path.to_string_lossy().ends_with("white-preview.png"))
        .unwrap()
        .1
        .len();
    pdf_extract::extract_images_with_budget(&f.source, &output, total, |_, _| Ok(())).unwrap();
    assert!(
        pdf_extract::extract_images_with_budget(&f.source, &output, total - preview, |_, _| Ok(()))
            .is_err()
    );
    assert_eq!(contents(&output), previous);
}

#[test]
fn image_and_mask_keep_nonzero_generation() {
    let f = common::Fixture::new();
    let mut doc = common::blank();
    doc.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;
    let page = common::pages(&doc)[0];
    let color = |name: &str| dictionary! {"Type"=>"XObject", "Subtype"=>"Image", "Width"=>2, "Height"=>2, "BitsPerComponent"=>8, "ColorSpace"=>lopdf::Object::Name(name.as_bytes().to_vec())};
    let mask = (doc.new_object_id().0, 3);
    doc.objects
        .insert(mask, Stream::new(color("DeviceGray"), vec![255; 4]).into());
    let image = (doc.new_object_id().0, 2);
    let mut dict = color("DeviceRGB");
    dict.set("SMask", mask);
    doc.objects
        .insert(image, Stream::new(dict, vec![10; 12]).into());
    doc.get_dictionary_mut(page).unwrap().set(
        "Resources",
        dictionary! {"XObject"=>dictionary! {"I"=>image}},
    );
    doc.change_page_content(page, b"q 20 0 0 20 0 0 cm /I Do /I Do Q".to_vec())
        .unwrap();
    f.save(doc);
    let reopened = revayat_scientific::pdf::open_pdf(&f.source, false).unwrap();
    assert!(reopened.get_object(image).is_ok() && reopened.get_object(mask).is_ok());
    let output = f.temp.path().join("images");
    pdf_extract::extract_images(&f.source, &output).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("images.json")).unwrap()).unwrap();
    let images = manifest["images"].as_array().unwrap();
    assert_eq!(images.len(), 2);
    assert_eq!(images[0]["xref"], image.0);
    assert_eq!(images[0]["generation"], image.1);
    assert_eq!(images[0]["smask_generation"], mask.1);
    assert_eq!(images[1]["xref"], mask.0);
    assert_eq!(images[1]["generation"], mask.1);
    let placements = manifest["placements"].as_array().unwrap();
    assert_eq!(placements.len(), 2);
    assert!(placements.iter().all(|p| p["generation"] == image.1));
    for (row, expected) in [(&images[0], vec![10; 12]), (&images[1], vec![255; 4])] {
        assert_eq!(
            fs::read(output.join(row["original_stream"].as_str().unwrap())).unwrap(),
            expected
        );
    }
    assert_ne!(images[0]["file"], images[1]["file"]);
}
