#[path = "common/image.rs"]
mod common;
#[path = "common/pdf.rs"]
mod pdf_fixture;
use common::*;
use image::{GenericImageView, ImageEncoder};
use revayat_scientific::{crop, images};
use std::fs;
fn snapshot(dir: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|p| p.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into(),
                fs::read(p).unwrap(),
            )
        })
        .collect()
}
#[test]
fn test_collision_preserves_entire_batch() {
    let f = F::new();
    image::RgbaImage::from_pixel(12, 10, image::Rgba([0, 255, 0, 120]))
        .save(&f.image)
        .unwrap();
    image::RgbImage::from_pixel(12, 10, image::Rgb([255, 0, 0]))
        .save(f.image.with_extension("jpg"))
        .unwrap();
    let before = snapshot(f._t.path());
    assert!(images::prepare(&[f._t.path().to_owned()], false).is_err());
    assert_eq!(snapshot(f._t.path()), before);
}
#[test]
fn figure_destinations_refuse_folded_aliases() {
    let f = F::new();
    let root = f._t.path();
    let pdf = root.join("source.pdf");
    pdf_fixture::document(1).save(&pdf).unwrap();
    let map = root.join("map.tsv");
    let write_map = |name| {
        fs::write(
            &map,
            format!("figure_id\tpdf_page\tx0\ty0\tx1\ty1\n{name}\t1\t10\t10\t30\t30\n"),
        )
        .unwrap();
    };
    let args = crop::Args {
        pdf,
        out: root.join("crops"),
        map: Some(map.clone()),
        cover: false,
        cover_page: 1,
        author_page: 0,
        dpi: 72,
    };
    fs::create_dir(&args.out).unwrap();

    image::RgbaImage::from_pixel(12, 10, image::Rgba([0, 255, 0, 120]))
        .save(&f.image)
        .unwrap();
    let original = fs::read(&f.image).unwrap();
    assert_eq!(
        images::prepare(std::slice::from_ref(&f.image), false).unwrap(),
        1
    );
    assert_eq!(fs::read(root.join("figure.png.orig")).unwrap(), original);
    assert_eq!(
        image::open(&f.image).unwrap().color(),
        image::ColorType::Rgb8
    );

    write_map("exact");
    let exact = args.out.join("fig-exact.png");
    fs::write(&exact, b"previous crop").unwrap();
    assert_eq!(crop::crop_document(&args).unwrap(), 1);
    assert_eq!(image::open(exact).unwrap().dimensions(), (20, 20));

    let expected = "output collides with an existing case-variant filename";
    let mut prepare_errors = Vec::new();
    for (name, variant) in [("sample", "SAMPLE"), ("oﬃce", "office")] {
        let input = root.join(format!("{name}.jpg"));
        image::RgbImage::from_pixel(12, 10, image::Rgb([255, 0, 0]))
            .save(&input)
            .unwrap();
        fs::write(root.join(format!("{variant}.png")), b"previous figure").unwrap();
        fs::write(
            args.out.join(format!("fig-{variant}.png")),
            b"previous crop",
        )
        .unwrap();
        write_map(name);

        let before = snapshot(root);
        let crops = snapshot(&args.out);
        let error = images::prepare(&[input], false).unwrap_err();
        prepare_errors.push(error.to_string());
        assert_eq!(
            crop::crop_document(&args).unwrap_err().to_string(),
            expected
        );
        assert_eq!(snapshot(root), before);
        assert_eq!(snapshot(&args.out), crops);
    }
    assert_eq!(prepare_errors, [expected; 2]);
}

#[test]
fn test_depth_frames_and_invalid_profile_refuse_without_mutation() {
    let f = F::new();
    {
        let mut info = png::Info::with_size(5, 5);
        info.color_type = png::ColorType::Rgba;
        info.bit_depth = png::BitDepth::Eight;
        info.icc_profile = Some(b"invalid".as_slice().into());
        png::Encoder::with_info(fs::File::create(&f.image).unwrap(), info)
            .unwrap()
            .write_header()
            .unwrap()
            .write_image_data(&[255; 100])
            .unwrap();
    }
    let before = snapshot(f._t.path());
    assert!(images::prepare(std::slice::from_ref(&f.image), false).is_err());
    assert_eq!(snapshot(f._t.path()), before);
    let tiff = f.image.with_extension("tiff");
    {
        let mut enc = tiff::encoder::TiffEncoder::new(fs::File::create(&tiff).unwrap()).unwrap();
        enc.write_image::<tiff::encoder::colortype::Gray16>(4, 1, &[256, 512, 1024, 65535])
            .unwrap();
    }
    let before = snapshot(f._t.path());
    assert!(images::inspect(&tiff).is_err());
    assert!(images::prepare(std::slice::from_ref(&tiff), false).is_err());
    assert_eq!(snapshot(f._t.path()), before);
    {
        let mut enc = tiff::encoder::TiffEncoder::new(fs::File::create(&tiff).unwrap()).unwrap();
        enc.write_image::<tiff::encoder::colortype::RGB8>(2, 2, &[0; 12])
            .unwrap();
        enc.write_image::<tiff::encoder::colortype::RGB8>(2, 2, &[255; 12])
            .unwrap();
    }
    let before = snapshot(f._t.path());
    assert!(images::inspect(&tiff).is_err());
    assert!(images::prepare(std::slice::from_ref(&tiff), false).is_err());
    assert_eq!(snapshot(f._t.path()), before);
}
#[test]
fn test_rgb16_png_is_refused_before_lazy_metadata_decodes_pixels() {
    let f = F::new();
    {
        let mut encoder = png::Encoder::new(fs::File::create(&f.image).unwrap(), 1, 1);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Sixteen);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&[1, 0, 2, 0, 4, 0])
            .unwrap();
    }
    let original = fs::read(&f.image).unwrap();
    assert!(images::inspect(&f.image).is_err());
    assert!(images::prepare(std::slice::from_ref(&f.image), true).is_err());
    for arguments in [
        vec!["figures", f.image.to_str().unwrap(), "--check"],
        vec!["figures", f.image.to_str().unwrap(), "--invert-dark"],
    ] {
        let output = revayat_scientific::runtime::run(
            &revayat_scientific::runtime::CommandSpec::new(env!(
                "CARGO_BIN_EXE_revayat-scientific"
            ))
            .args(arguments),
        )
        .unwrap();
        assert!(!output.success());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("bit depth")
        );
    }
    assert_eq!(fs::read(&f.image).unwrap(), original);
    assert!(!f.image.with_file_name("figure.png.orig").exists());
}
#[test]
fn test_transparency_forms_and_check_only() {
    for kind in 0..5 {
        let f = F::new();
        {
            let mut info = png::Info::with_size(8, 6);
            info.bit_depth = png::BitDepth::Eight;
            let data = match kind {
                0 => {
                    info.color_type = png::ColorType::Rgba;
                    [10, 20, 30, 0].repeat(48)
                }
                1 => {
                    info.color_type = png::ColorType::GrayscaleAlpha;
                    [10, 0].repeat(48)
                }
                2 => {
                    info.color_type = png::ColorType::Indexed;
                    info.palette = Some(vec![0, 0, 0].into());
                    info.trns = Some(vec![0].into());
                    vec![0; 48]
                }
                3 => {
                    info.color_type = png::ColorType::Grayscale;
                    info.trns = Some(vec![0, 0].into());
                    vec![0; 48]
                }
                _ => {
                    info.color_type = png::ColorType::Rgb;
                    info.trns = Some(vec![0, 10, 0, 20, 0, 30].into());
                    [10, 20, 30].repeat(48)
                }
            };
            png::Encoder::with_info(fs::File::create(&f.image).unwrap(), info)
                .unwrap()
                .write_header()
                .unwrap()
                .write_image_data(&data)
                .unwrap();
        }
        let before = fs::read(&f.image).unwrap();
        assert!(f.check().requires_review);
        assert_eq!(fs::read(&f.image).unwrap(), before);
        images::prepare(std::slice::from_ref(&f.image), false).unwrap();
        assert_eq!(
            fs::read(f.image.with_file_name("figure.png.orig")).unwrap(),
            before
        );
        assert_eq!(
            image::open(&f.image).unwrap().to_rgb8().get_pixel(0, 0).0,
            [255; 3]
        );
        assert!(!f.check().requires_review);
        let prepared = snapshot(f._t.path());
        assert_eq!(
            images::prepare(std::slice::from_ref(&f.image), false).unwrap(),
            0
        );
        assert_eq!(snapshot(f._t.path()), prepared);
    }
}
fn exif_orientation() -> Vec<u8> {
    let mut data = vec![
        b'I', b'I', 42, 0, 8, 0, 0, 0, 2, 0, 0x12, 1, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0x0e, 1, 2, 0,
        9, 0, 0, 0, 38, 0, 0, 0, 0, 0, 0, 0,
    ];
    data.extend_from_slice(b"reviewed\0");
    data
}

#[test]
fn test_unsupported_color_and_orientation_metadata_preserve_original() {
    let f = F::new();
    {
        let mut info = png::Info::with_size(8, 4);
        info.color_type = png::ColorType::Rgba;
        info.bit_depth = png::BitDepth::Eight;
        info.exif_metadata = Some(exif_orientation().into());
        let mut encoder =
            png::Encoder::with_info(fs::File::create(&f.image).unwrap(), info).unwrap();
        encoder.set_source_gamma(png::ScaledFloat::new(0.45455));
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&[30; 128])
            .unwrap();
    }
    let before = snapshot(f._t.path());
    assert!(images::prepare(std::slice::from_ref(&f.image), false).is_err());
    assert_eq!(snapshot(f._t.path()), before);
    {
        let mut info = png::Info::with_size(8, 4);
        info.color_type = png::ColorType::Rgba;
        info.bit_depth = png::BitDepth::Eight;
        info.exif_metadata = Some(exif_orientation().into());
        info.utf8_text.push(png::text_metadata::ITXtChunk::new(
            "XML:com.adobe.xmp",
            "<tiff:Orientation>6</tiff:Orientation>",
        ));
        png::Encoder::with_info(fs::File::create(&f.image).unwrap(), info)
            .unwrap()
            .write_header()
            .unwrap()
            .write_image_data(&[30; 128])
            .unwrap();
    }
    let before = fs::read(&f.image).unwrap();
    assert!(images::prepare(std::slice::from_ref(&f.image), false).is_err());
    assert_eq!(fs::read(&f.image).unwrap(), before);
    {
        let mut info = png::Info::with_size(8, 4);
        info.color_type = png::ColorType::Rgba;
        info.bit_depth = png::BitDepth::Eight;
        info.utf8_text.push(png::text_metadata::ITXtChunk::new(
            "XML:com.adobe.xmp",
            "<xmp:Label>Reviewed</xmp:Label>",
        ));
        png::Encoder::with_info(fs::File::create(&f.image).unwrap(), info)
            .unwrap()
            .write_header()
            .unwrap()
            .write_image_data(&[30; 128])
            .unwrap();
    }
    images::prepare(std::slice::from_ref(&f.image), false).unwrap();
    let reader = png::Decoder::new(std::io::Cursor::new(fs::read(&f.image).unwrap()))
        .read_info()
        .unwrap();
    assert_eq!(
        reader.info().utf8_text[0].get_text().unwrap(),
        "<xmp:Label>Reviewed</xmp:Label>"
    );
}
#[test]
fn test_metadata_orientation_and_source_preservation() {
    let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let source = t.path().join("portrait.jpg");
    let profile = include_bytes!("../../../tests/fixtures/native-image-srgb.icc").to_vec();
    let mut pixels = image::RgbImage::from_pixel(8, 4, image::Rgb([100, 150, 200]));
    pixels.put_pixel(0, 0, image::Rgb([20, 230, 40]));
    {
        let mut encoder = image::codecs::jpeg::JpegEncoder::new(fs::File::create(&source).unwrap());
        encoder.set_pixel_density(image::codecs::jpeg::PixelDensity {
            density: (144, 288),
            unit: image::codecs::jpeg::PixelDensityUnit::Inches,
        });
        encoder.set_exif_metadata(exif_orientation()).unwrap();
        encoder.set_icc_profile(profile.clone()).unwrap();
        encoder.encode_image(&pixels).unwrap();
    }
    let before = fs::read(&source).unwrap();
    let mut expected = image::open(&source).unwrap();
    expected.apply_orientation(image::metadata::Orientation::Rotate90);
    images::prepare(std::slice::from_ref(&source), false).unwrap();
    let png = source.with_extension("png");
    assert_eq!(image::open(&png).unwrap().dimensions(), (4, 8));
    assert_eq!(image::open(&png).unwrap().to_rgb8(), expected.to_rgb8());
    let reader = png::Decoder::new(std::io::Cursor::new(fs::read(png).unwrap()))
        .read_info()
        .unwrap();
    assert_eq!(
        reader.info().icc_profile.as_deref(),
        Some(profile.as_slice())
    );
    let tags = exif::Reader::new()
        .read_raw(reader.info().exif_metadata.as_ref().unwrap().to_vec())
        .unwrap();
    assert!(
        tags.get_field(exif::Tag::Orientation, exif::In::PRIMARY)
            .is_none()
    );
    let description = tags
        .get_field(exif::Tag::ImageDescription, exif::In::PRIMARY)
        .unwrap();
    assert!(matches!(&description.value,exif::Value::Ascii(v) if v[0]==b"reviewed"));
    let dpi = reader.info().pixel_dims.unwrap();
    assert!((dpi.xppu as f64 * 0.0254 - 288.).abs() < 0.02);
    assert!((dpi.yppu as f64 * 0.0254 - 144.).abs() < 0.02);
    assert_eq!(fs::read(source).unwrap(), before);
}
#[test]
fn test_repeated_arguments_existing_backup_and_unavailable_backend() {
    let f = F::new();
    image::RgbaImage::from_pixel(6, 6, image::Rgba([20, 30, 40, 20]))
        .save(&f.image)
        .unwrap();
    let before = snapshot(f._t.path());
    for paths in [
        vec![f.image.clone(), f.image.clone()],
        vec![f._t.path().to_owned(), f.image.clone()],
    ] {
        assert!(images::prepare(&paths, false).is_err());
        assert_eq!(snapshot(f._t.path()), before);
    }
    fs::write(
        f.image.with_file_name("figure.png.orig"),
        b"unrelated original",
    )
    .unwrap();
    let before = snapshot(f._t.path());
    assert!(images::prepare(std::slice::from_ref(&f.image), false).is_err());
    assert_eq!(snapshot(f._t.path()), before);
    // The native decoder is linked, so there is no optional Pillow backend to remove.
    // Preserve the replacement refusal contract with a real undecodable input.
    let invalid = f._t.path().join("invalid.webp");
    fs::write(&invalid, b"not decodable").unwrap();
    let before = snapshot(f._t.path());
    assert!(images::inspect(&invalid).is_err());
    assert_eq!(snapshot(f._t.path()), before);
}
#[test]
fn test_save_and_publication_failure_roll_back_full_batch() {
    let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut paths = Vec::new();
    for name in ["first.png", "second.png"] {
        let p = t.path().join(name);
        image::RgbaImage::from_pixel(6, 6, image::Rgba([20, 30, 40, 20]))
            .save(&p)
            .unwrap();
        paths.push(p);
    }
    let before = snapshot(t.path());
    let mut reached_encode_failure = false;
    assert!(
        images::prepare_observed(&paths, false, |b, p| {
            if b == images::Boundary::BeforeEncode && p.file_name().unwrap() == "second.png" {
                reached_encode_failure = true;
                anyhow::bail!("injected encode failure");
            }
            Ok(())
        })
        .is_err()
    );
    assert!(reached_encode_failure);
    assert_eq!(snapshot(t.path()), before);
    let mut reached_publication_failure = false;
    assert!(
        images::prepare_observed(&paths, false, |b, p| {
            if b == images::Boundary::Publication(
                revayat_scientific::publication::Boundary::BeforeCommit,
            ) && p.file_name().unwrap() == "second.png"
            {
                reached_publication_failure = true;
                anyhow::bail!("injected publish failure");
            }
            Ok(())
        })
        .is_err()
    );
    assert!(reached_publication_failure);
    assert_eq!(snapshot(t.path()), before);
    assert!(
        fs::read_dir(t.path())
            .unwrap()
            .all(|p| p.unwrap().path().is_file())
    );
}

#[test]
fn test_changed_source_before_encode_preserves_batch() {
    for extension in ["png", "jpg"] {
        let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let first = t.path().join("first.png");
        let second = t.path().join(format!("second.{extension}"));
        image::RgbaImage::from_pixel(6, 6, image::Rgba([20, 30, 40, 20]))
            .save(&first)
            .unwrap();
        if extension == "png" {
            image::RgbaImage::from_pixel(6, 6, image::Rgba([60, 70, 80, 120]))
                .save(&second)
                .unwrap();
        } else {
            image::RgbImage::from_pixel(6, 6, image::Rgb([60, 70, 80]))
                .save(&second)
                .unwrap();
        }
        let paths = [first, second.clone()];
        let mut expected = None;
        let result = images::prepare_observed(&paths, false, |boundary, path| {
            if boundary == images::Boundary::BeforeEncode && path == second {
                image::RgbImage::from_pixel(6, 6, image::Rgb([210, 220, 230])).save(&second)?;
                expected = Some(snapshot(t.path()));
            }
            Ok(())
        });
        let expected = expected.expect("the source replacement boundary must be reached");
        assert!(result.is_err(), "changed {extension} source was published");
        assert_eq!(snapshot(t.path()), expected);
        assert!(
            fs::read_dir(t.path())
                .unwrap()
                .all(|entry| entry.unwrap().path().is_file())
        );
    }
}

#[test]
fn test_changed_source_during_publication_preserves_delivery() {
    let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let source = t.path().join("figure.jpg");
    image::RgbImage::from_pixel(6, 6, image::Rgb([20, 30, 40]))
        .save(&source)
        .unwrap();
    let mut expected = None;
    let result = images::prepare_observed(std::slice::from_ref(&source), false, |boundary, _| {
        if boundary
            == images::Boundary::Publication(
                revayat_scientific::publication::Boundary::BeforeCommit,
            )
        {
            image::RgbImage::from_pixel(6, 6, image::Rgb([210, 220, 230])).save(&source)?;
            expected = Some(fs::read(&source)?);
        }
        Ok(())
    });
    let expected = expected.expect("the source replacement boundary must be reached");
    assert!(
        result.is_err(),
        "changed source was published during commit"
    );
    assert_eq!(fs::read(&source).unwrap(), expected);
    assert!(!source.with_extension("png").exists());
    assert_eq!(fs::read_dir(t.path()).unwrap().count(), 1);
}

#[test]
fn mislabeled_image_never_replaced_in_place() {
    for (extension, format) in [
        ("png", image::ImageFormat::Jpeg),
        ("jpg", image::ImageFormat::Png),
        ("PNG", image::ImageFormat::Png),
        ("JPEG", image::ImageFormat::Jpeg),
        ("jpg", image::ImageFormat::Jpeg),
    ] {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join(format!("sample.{extension}"));
        image::RgbImage::new(8, 6)
            .save_with_format(&path, format)
            .unwrap();
        let before = snapshot(t.path());
        let result = images::prepare(std::slice::from_ref(&path), false);
        if image::ImageFormat::from_extension(extension) != Some(format) {
            assert!(result.is_err());
            assert_eq!(before, snapshot(t.path()));
        } else {
            assert_eq!(
                result.unwrap(),
                usize::from(format != image::ImageFormat::Png)
            );
        }
    }
}

#[test]
fn unitless_exif_never_becomes_dpi() {
    for (unit, scale) in [(1u16, 1.), (2, 1. / 0.0254), (3, 100.), (4, 0.)] {
        for rotate in [6u16, 8] {
            let f = F::new();
            let mut data = b"II\x2a\0\x08\0\0\0\x04\0".to_vec();
            for (tag, ty, value) in [
                (274u16, 3u16, rotate as u32),
                (282, 5, 62),
                (283, 5, 70),
                (296, 3, unit as u32),
            ] {
                data.extend(tag.to_le_bytes());
                data.extend(ty.to_le_bytes());
                data.extend(1u32.to_le_bytes());
                data.extend(value.to_le_bytes());
            }
            for v in [0u32, 120, 1, 240, 1] {
                data.extend(v.to_le_bytes());
            }
            let mut info = png::Info::with_size(8, 4);
            info.color_type = png::ColorType::Rgba;
            info.exif_metadata = Some(data.into());
            png::Encoder::with_info(fs::File::create(&f.image).unwrap(), info)
                .unwrap()
                .write_header()
                .unwrap()
                .write_image_data(&[255; 128])
                .unwrap();
            let before = fs::read(&f.image).unwrap();
            let result = images::prepare(std::slice::from_ref(&f.image), false);
            if unit == 4 {
                assert!(result.is_err());
                assert_eq!(fs::read(&f.image).unwrap(), before);
                continue;
            }
            assert_eq!(result.unwrap(), 1);
            let reader = png::Decoder::new(std::io::Cursor::new(fs::read(&f.image).unwrap()))
                .read_info()
                .unwrap();
            let dims = reader.info().pixel_dims.unwrap();
            assert_eq!(dims.unit == png::Unit::Unspecified, unit == 1);
            assert_eq!(
                (dims.xppu, dims.yppu),
                (
                    (240f64 * scale).round() as u32,
                    (120f64 * scale).round() as u32
                )
            );
            let exif = exif::Reader::new()
                .read_raw(reader.info().exif_metadata.as_ref().unwrap().to_vec())
                .unwrap();
            for (tag, expected) in [
                (exif::Tag::XResolution, 240.),
                (exif::Tag::YResolution, 120.),
            ] {
                let exif::Value::Rational(v) =
                    &exif.get_field(tag, exif::In::PRIMARY).unwrap().value
                else {
                    panic!()
                };
                assert_eq!(v[0].to_f64(), expected);
            }
            assert_eq!(
                fs::read(f.image.with_extension("png.orig")).unwrap(),
                before
            );
        }
    }
}

#[test]
fn unitless_fractional_exif_preserves_pixel_aspect_ratio() {
    for (x, y, representable) in [
        ([3u32, 2], [1u32, 1], true),
        ([u32::MAX, 1], [u32::MAX - 2, u32::MAX - 1], false),
    ] {
        let f = F::new();
        let mut data = b"II\x2a\0\x08\0\0\0\x04\0".to_vec();
        for (tag, ty, value) in [
            (274u16, 3u16, 6u32),
            (282, 5, 62),
            (283, 5, 70),
            (296, 3, 1),
        ] {
            data.extend(tag.to_le_bytes());
            data.extend(ty.to_le_bytes());
            data.extend(1u32.to_le_bytes());
            data.extend(value.to_le_bytes());
        }
        for v in [0, x[0], x[1], y[0], y[1]] {
            data.extend(v.to_le_bytes());
        }
        let mut info = png::Info::with_size(8, 4);
        info.color_type = png::ColorType::Rgba;
        info.exif_metadata = Some(data.into());
        png::Encoder::with_info(fs::File::create(&f.image).unwrap(), info)
            .unwrap()
            .write_header()
            .unwrap()
            .write_image_data(&[255; 128])
            .unwrap();
        let source = fs::read(&f.image).unwrap();
        let result = images::prepare(std::slice::from_ref(&f.image), false);
        let backup = f.image.with_extension("png.orig");
        if !representable {
            assert!(result.is_err());
            assert_eq!(fs::read(&f.image).unwrap(), source);
            assert!(!backup.exists());
            continue;
        }
        assert_eq!(result.unwrap(), 1);
        let reader = png::Decoder::new(std::io::Cursor::new(fs::read(&f.image).unwrap()))
            .read_info()
            .unwrap();
        let dims = reader.info().pixel_dims.unwrap();
        assert_eq!(dims.unit, png::Unit::Unspecified);
        assert_eq!(3 * dims.xppu, 2 * dims.yppu);
        assert_eq!((reader.info().width, reader.info().height), (4, 8));
        assert_eq!(fs::read(backup).unwrap(), source);
    }
}

#[test]
fn preparation_bounds_live_rasters() {
    for count in [2, 12] {
        let t = tempfile::tempdir().unwrap();
        let mut paths = Vec::new();
        for i in 0..count {
            let file = t.path().join(format!("{i}.png"));
            image::RgbaImage::from_pixel(5, 6, image::Rgba([i, 55, 99, 30]))
                .save(&file)
                .unwrap();
            paths.push(file);
        }
        let before = snapshot(t.path());
        for fail in [true, false] {
            let (mut live, mut peak, mut released) = (0, 0, 0);
            let result = images::prepare_observed(&paths, false, |phase, path| {
                if phase == images::Boundary::BeforeEncode {
                    live += 1;
                    peak = peak.max(live);
                    if fail && path == paths.last().unwrap() {
                        anyhow::bail!("last image error");
                    }
                } else if phase == images::Boundary::AfterEncode {
                    live -= 1;
                    released += 1;
                }
                Ok(())
            });
            assert_eq!(peak, 1);
            if fail {
                assert!(result.is_err());
                assert_eq!(snapshot(t.path()), before);
            } else {
                assert_eq!(result.unwrap(), paths.len());
                assert_eq!((live, released), (0, paths.len()));
                for p in &paths {
                    assert_eq!(
                        fs::read(p.with_extension("png.orig")).unwrap(),
                        before[p.file_name().unwrap().to_str().unwrap()]
                    );
                }
            }
        }
    }
}
