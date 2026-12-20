//! An optional white-backed preview of an independently extracted PDF image and soft mask.
use crate::{
    pdf_content::decoded, pdf_images_advanced::image_dimensions, pdf_navigation::resolved,
};
use anyhow::{Context, Result, ensure};
use lopdf::{Document, Object, Stream};
use std::io::Cursor;

fn has_default_mask_decode(mask: &Stream) -> bool {
    let Ok(value) = mask.dict.get(b"Decode") else {
        return true;
    };
    let equals = |value: &Object, number: i64| match value {
        Object::Integer(integer) => *integer == number,
        Object::Real(real) => *real == number as f32,
        _ => false,
    };
    matches!(value, Object::Array(items) if matches!(items.as_slice(), [a, b] if equals(a, 0) && equals(b, 1)))
}

fn simple_image(stream: &Stream) -> bool {
    stream.dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Image")
        && stream
            .dict
            .get(b"BitsPerComponent")
            .and_then(Object::as_i64)
            .ok()
            == Some(8)
        && [b"Matte".as_slice(), b"ImageMask", b"Mask", b"SMaskInData"]
            .into_iter()
            .all(|key| !stream.dict.has(key))
        && !stream
            .dict
            .get(b"Interpolate")
            .is_ok_and(|value| !matches!(value, Object::Boolean(false)))
}

fn rgb_color_space(doc: &Document, base: &Stream) -> bool {
    let Ok(color) = base
        .dict
        .get(b"ColorSpace")
        .map_err(anyhow::Error::from)
        .and_then(|value| resolved(doc, value))
    else {
        return false;
    };
    match color {
        Object::Name(name) => name == b"DeviceRGB",
        Object::Array(items) => {
            matches!(items.as_slice(), [Object::Name(name), _] if name == b"CalRGB")
        }
        _ => false,
    }
}

pub(super) fn white_png(
    doc: &Document,
    base: &Stream,
    mask: &Stream,
    png: &[u8],
) -> Result<Option<Vec<u8>>> {
    if !simple_image(base)
        || !simple_image(mask)
        || base.dict.has(b"Decode")
        || !rgb_color_space(doc, base)
        || mask.dict.has(b"SMask")
        || mask.dict.has(b"DecodeParms")
        || mask.dict.get(b"ColorSpace").and_then(Object::as_name).ok() != Some(b"DeviceGray")
        || !has_default_mask_decode(mask)
    {
        return Ok(None);
    }
    let (width, height) = image_dimensions(base)?;
    if image_dimensions(mask)? != (width, height) {
        return Ok(None);
    }
    let pixels = usize::try_from(u64::from(width) * u64::from(height))?;
    let mut decoder = png::Decoder::new(Cursor::new(png));
    decoder.set_limits(png::Limits {
        bytes: 192 * 1024 * 1024,
    });
    let mut reader = decoder.read_info()?;
    let header = reader.info();
    if header.width != width
        || header.height != height
        || header.color_type != png::ColorType::Rgb
        || header.bit_depth != png::BitDepth::Eight
        || header.trns.is_some()
        || header.interlaced
        || header.sbit.is_some()
        || header.animation_control.is_some()
    {
        return Ok(None);
    }
    let size = reader
        .output_buffer_size()
        .context("invalid preview buffer size")?;
    ensure!(size == pixels * 3, "preview PNG sample count differs");
    let mut rgb = vec![0; size];
    let frame = reader.next_frame(&mut rgb)?;
    ensure!(
        frame.buffer_size() == size,
        "preview PNG frame size differs"
    );
    reader.finish()?;
    let alpha = decoded(mask)?;
    ensure!(alpha.len() == pixels, "preview mask sample count differs");
    for (color, opacity) in rgb.as_chunks_mut::<3>().0.iter_mut().zip(alpha) {
        let opacity = u32::from(opacity);
        for channel in color {
            *channel = ((u32::from(*channel) * opacity + 255 * (255 - opacity) + 127) / 255) as u8;
        }
    }
    let mut preview = Vec::new();
    // Retain color and density tags on the extracted RGB representation.
    let mut writer =
        png::Encoder::with_info(&mut preview, reader.info().clone())?.write_header()?;
    writer.write_image_data(&rgb)?;
    writer.finish()?;
    Ok(Some(preview))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::dictionary;

    #[test]
    fn preview_declines_matting_and_reversed_masks_before_decoding() {
        let doc = Document::new();
        let base = Stream::new(
            dictionary! {
                "Width"=>1, "Height"=>1, "Subtype"=>"Image", "BitsPerComponent"=>8, "ColorSpace"=>"DeviceRGB"
            },
            vec![0; 3],
        );
        let mask = Stream::new(
            dictionary! {
                "Width"=>1, "Height"=>1, "Subtype"=>"Image", "BitsPerComponent"=>8, "ColorSpace"=>"DeviceGray"
            },
            vec![128],
        );
        assert!(white_png(&doc, &base, &mask, b"bad PNG").is_err());
        for (key, value) in [
            ("Matte", Object::Array(vec![0.into(), 0.into(), 0.into()])),
            ("Decode", Object::Array(vec![1.into(), 0.into()])),
            ("Width", 2.into()),
            ("BitsPerComponent", 4.into()),
        ] {
            let mut unsupported = mask.clone();
            unsupported.dict.set(key, value);
            assert!(
                white_png(&doc, &base, &unsupported, b"bad PNG")
                    .unwrap()
                    .is_none(),
                "{key}"
            );
        }
    }
}
