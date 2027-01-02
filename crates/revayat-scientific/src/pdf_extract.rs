//! Atomic native grid and embedded-image extraction reports.
use crate::pdf_content::{decoded, parse_at};
use crate::pdf_layout::{Glyph, logical_baseline};
use crate::{
    pdf,
    pdf_images_advanced::{self as advanced, image_key},
    publication,
};
use anyhow::{Result, ensure};
use lopdf::{Object, Stream};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{self, Write},
    path::Path,
};

#[path = "pdf_image_soft_mask.rs"]
mod soft_mask;

// A table cell owns its glyphs independently of the order in which the PDF
// painted them. Only repair a demonstrably out-of-order single baseline here;
// retain the existing concatenation for multiple lines or mixed orientations.
fn cell_text(glyphs: Vec<Glyph>, language: Option<&str>) -> String {
    let Some(first) = glyphs.first() else {
        return String::new();
    };
    let along = |g: &Glyph| g.x * first.axis[0] + g.y * first.axis[1];
    let baseline = |g: &Glyph| -g.axis[1] * g.x + g.axis[0] * g.y;
    let same_baseline = glyphs.iter().all(|g| {
        first.axis[0] * g.axis[0] + first.axis[1] * g.axis[1] > 0.98
            && (baseline(first) - baseline(g)).abs() <= first.size.max(g.size.abs()) * 0.65
    });
    if same_baseline
        && glyphs
            .windows(2)
            .any(|pair| along(&pair[0]) - along(&pair[1]) > 1e-6)
    {
        return logical_baseline(&glyphs, language);
    }
    glyphs.into_iter().map(|g| g.text).collect()
}

pub fn extract_tables(source: &Path, destination: &Path) -> Result<()> {
    extract_tables_observed(source, destination, |_, _| Ok(()))
}
pub fn extract_tables_observed(
    source: &Path,
    destination: &Path,
    mut observer: impl FnMut(pdf::PdfBoundary, &Path) -> Result<()>,
) -> Result<()> {
    let inputs = pdf::SourceSnapshot::capture(&[source.to_owned()])?;
    observer(pdf::PdfBoundary::SourceCaptured, source)?;
    let doc = inputs.open_pdf(source, false, pdf::AdmissionLimits::default())?;
    // /Lang is optional evidence for the shared bidi reconstruction, not a new
    // admission requirement for table extraction.
    let language = doc
        .catalog()?
        .get(b"Lang")
        .ok()
        .and_then(|value| crate::pdf_forms::text(value).ok());
    let mut pages = Vec::new();
    for (index, (id, g)) in pdf::page_ids(&doc)?
        .into_iter()
        .zip(pdf::geometry(&doc)?)
        .enumerate()
    {
        observer(pdf::PdfBoundary::TableDiscovery, source)?;
        let p = parse_at(&doc, id, &g)?;
        // Read the grid in its writing orientation, not in stored PDF axes or
        // page rotation alone. An upright counter-rotated table stays upright.
        let grid = p.lines.iter().flat_map(|(a, b)| [a, b]).fold(
            [
                f64::INFINITY,
                f64::INFINITY,
                f64::NEG_INFINITY,
                f64::NEG_INFINITY,
            ],
            |r, point| {
                [
                    r[0].min(point[0]),
                    r[1].min(point[1]),
                    r[2].max(point[0]),
                    r[3].max(point[1]),
                ]
            },
        );
        let axis = p
            .texts
            .iter()
            .find(|span| {
                span.x >= grid[0] && span.x <= grid[2] && span.y >= grid[1] && span.y <= grid[3]
            })
            .map(|span| span.axis)
            .unwrap_or([1., 0.]);
        let length = axis[0].hypot(axis[1]);
        ensure!(length > 0., "degenerate table writing axis");
        let axis = [axis[0] / length, axis[1] / length];
        let project = |point: [f64; 2]| {
            [
                point[0] * axis[0] + point[1] * axis[1],
                -point[0] * axis[1] + point[1] * axis[0],
            ]
        };
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for (a, b) in &p.lines {
            let (a, b) = (project(*a), project(*b));
            if (a[0] - b[0]).abs() < 0.01 && (a[1] - b[1]).abs() > 2. {
                xs.push(a[0]);
            }
            if (a[1] - b[1]).abs() < 0.01 && (a[0] - b[0]).abs() > 2. {
                ys.push(a[1]);
            }
        }
        xs.sort_by(f64::total_cmp);
        xs.dedup_by(|a, b| (*a - *b).abs() < 0.1);
        ys.sort_by(f64::total_cmp);
        ys.dedup_by(|a, b| (*a - *b).abs() < 0.1);
        ensure!(
            xs.len() <= 1000 && ys.len() <= 1000,
            "table grid exceeds limits"
        );
        let mut tables = Vec::new();
        if xs.len() >= 2 && ys.len() >= 2 {
            observer(pdf::PdfBoundary::TableCells, source)?;
            let mut glyph_cells = vec![vec![Vec::new(); xs.len() - 1]; ys.len() - 1];
            for span in p.glyphs {
                let [x, y] = project([span.x, span.y]);
                if let (Some(row), Some(col)) = (
                    ys.windows(2).position(|v| y >= v[0] && y <= v[1]),
                    xs.windows(2).position(|v| x >= v[0] && x < v[1]),
                ) {
                    if !span.actual && span.text == " " && x + span.advance >= xs[col + 1] {
                        continue;
                    }
                    glyph_cells[row][col].push(span);
                }
            }
            let cells: Vec<Vec<String>> = glyph_cells
                .into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|glyphs| cell_text(glyphs, language.as_deref()))
                        .collect()
                })
                .collect();
            let corners = [
                [xs[0], ys[0]],
                [*xs.last().unwrap(), ys[0]],
                [xs[0], *ys.last().unwrap()],
                [*xs.last().unwrap(), *ys.last().unwrap()],
            ]
            .map(|[x, y]| [x * axis[0] - y * axis[1], x * axis[1] + y * axis[0]]);
            let bbox = [
                corners.iter().map(|p| p[0]).fold(f64::INFINITY, f64::min),
                corners.iter().map(|p| p[1]).fold(f64::INFINITY, f64::min),
                corners
                    .iter()
                    .map(|p| p[0])
                    .fold(f64::NEG_INFINITY, f64::max),
                corners
                    .iter()
                    .map(|p| p[1])
                    .fold(f64::NEG_INFINITY, f64::max),
            ];
            tables.push(json!({"index":0,"bbox":bbox,"row_count":ys.len()-1,"column_count":xs.len()-1,"cells":cells}));
        }
        pages.push(json!({"page":index+1,"tables":tables}));
    }
    pdf::write_report_bound(
        &json!({"format":"pdf-tables","detection":"heuristic-review-required","pages":pages}),
        destination,
        &inputs,
        observer,
    )
}
fn image_bytes(stream: &Stream) -> Result<Option<(&'static str, Vec<u8>)>> {
    let (width, height) = crate::pdf_images_advanced::image_dimensions(stream)?;
    let filters = match stream.dict.get(b"Filter") {
        Ok(Object::Reference(_)) => return Ok(None),
        Ok(Object::Array(filters))
            if filters
                .iter()
                .any(|filter| matches!(filter, Object::Reference(_))) =>
        {
            return Ok(None);
        }
        Ok(_) => stream.filters()?,
        Err(_) => Vec::new(),
    };
    if filters == [b"DCTDecode".as_slice()] {
        let raw = stream.content.clone();
        advanced::checked_dimensions("jpeg", &raw, (width, height))?;
        return Ok(Some(("jpeg", raw)));
    }
    if stream.dict.has(b"Decode")
        || stream
            .dict
            .get(b"BitsPerComponent")
            .and_then(Object::as_i64)
            .ok()
            != Some(8)
        || filters.iter().any(|filter| {
            ![
                b"FlateDecode".as_slice(),
                b"BrotliDecode",
                b"LZWDecode",
                b"ASCII85Decode",
                b"ASCIIHexDecode",
                b"RunLengthDecode",
            ]
            .contains(filter)
        })
    {
        return Ok(None);
    }
    let color = match stream
        .dict
        .get(b"ColorSpace")
        .and_then(Object::as_name)
        .ok()
    {
        Some(b"DeviceRGB") => png::ColorType::Rgb,
        Some(b"DeviceGray") => png::ColorType::Grayscale,
        _ => return Ok(None),
    };
    let raw = decoded(stream)?;
    let expected = usize::try_from(
        u64::from(width) * u64::from(height) * if color == png::ColorType::Rgb { 3 } else { 1 },
    )?;
    ensure!(
        raw.len() == expected,
        "image predictor or sample data not supported losslessly"
    );
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(color);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&raw)?;
    }
    Ok(Some(("png", out)))
}

struct ImageBatch {
    files: BTreeMap<String, Vec<u8>>,
    used: usize,
    limit: usize,
}
impl ImageBatch {
    fn insert(&mut self, name: String, bytes: Vec<u8>) -> Result<()> {
        if let Some(previous) = self.files.get(&name) {
            ensure!(
                previous == &bytes,
                "conflicting extracted image filename {name}"
            );
            return Ok(());
        }
        ensure!(
            bytes.len() <= self.limit - self.used,
            "image batch exceeds output limit"
        );
        self.used += bytes.len();
        self.files.insert(name, bytes);
        Ok(())
    }
    fn manifest(&mut self, manifest: &serde_json::Value) -> Result<()> {
        let mut writer = ManifestBytes {
            bytes: Vec::new(),
            limit: self.limit - self.used,
        };
        serde_json::to_writer_pretty(&mut writer, manifest)?;
        self.insert("images.json".to_owned(), writer.bytes)
    }
}
struct ManifestBytes {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for ManifestBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other(
                "image batch exceeds output limit while writing manifest",
            ));
        }
        self.bytes.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub fn extract_images(source: &Path, directory: &Path) -> Result<()> {
    extract_images_observed(source, directory, |_, _| Ok(()))
}
pub fn extract_images_observed(
    source: &Path,
    directory: &Path,
    observer: impl FnMut(pdf::PdfBoundary, &Path) -> Result<()>,
) -> Result<()> {
    extract_images_with_budget(source, directory, 512 * 1024 * 1024, observer)
}
#[doc(hidden)]
pub fn extract_images_with_budget(
    source: &Path,
    directory: &Path,
    budget: usize,
    mut observer: impl FnMut(pdf::PdfBoundary, &Path) -> Result<()>,
) -> Result<()> {
    ensure!(
        budget <= advanced::MAX_IMAGE_OUTPUT as usize,
        "image batch output limit exceeds supported maximum"
    );
    let inputs = pdf::SourceSnapshot::capture(&[source.to_owned()])?;
    observer(pdf::PdfBoundary::SourceCaptured, source)?;
    let doc = inputs.open_pdf(source, false, pdf::AdmissionLimits::default())?;
    publication::validate_destination(&directory.join("images.json"), &[source.to_owned()])?;
    ensure!(
        !directory.exists() || directory.is_dir(),
        "image destination must be directory"
    );
    let mut placements = Vec::new();
    let mut pending = Vec::new();
    let mut seen = HashSet::new();
    let geometry = pdf::geometry(&doc)?;
    for (id, g) in pdf::page_ids(&doc)?.into_iter().zip(&geometry) {
        let images = parse_at(&doc, id, g)?.images;
        for image in images {
            let id = (image.xref, image.generation);
            if seen.insert(id) {
                pending.push(id);
            }
            placements.push(image);
        }
    }
    let mut outputs = ImageBatch {
        files: BTreeMap::new(),
        used: 0,
        limit: budget,
    };
    let mut records = Vec::new();
    let mut cursor = 0;
    while cursor < pending.len() {
        let id = pending[cursor];
        cursor += 1;
        let stream = doc.get_object(id)?.as_stream()?;
        crate::pdf_images_advanced::image_dimensions(stream)?;
        let extracted = match image_bytes(stream)? {
            Some((extension, bytes)) => {
                crate::pdf_images_advanced::Extracted::native(extension, bytes)
            }
            None => crate::pdf_images_advanced::extract_image(&doc, id)?,
        };
        let ext = extracted.extension;
        let bytes = extracted.bytes;
        let resources = crate::pdf_images_advanced::retained_resources(&doc, id)?;
        for (name, bytes) in extracted.auxiliary.into_iter().chain(resources.files) {
            outputs.insert(name, bytes)?;
        }
        let key = image_key(id);
        let name = format!("image-{key}.{ext}");
        let original = format!("image-{key}.stream");
        let mask = stream
            .dict
            .get(b"SMask")
            .ok()
            .map(Object::as_reference)
            .transpose()?;
        if let Some(mask) = mask
            && seen.insert(mask)
        {
            pending.push(mask);
        }
        let hard_mask = stream
            .dict
            .get(b"Mask")
            .ok()
            .and_then(|v| v.as_reference().ok());
        if let Some(mask) = hard_mask
            && seen.insert(mask)
        {
            pending.push(mask);
        }
        let mut record = json!({"xref":id.0,"width":stream.dict.get(b"Width")?.as_i64()?,"height":stream.dict.get(b"Height")?.as_i64()?,"smask":mask.map(|i|i.0).unwrap_or(0),"mask":hard_mask.map(|i|i.0).unwrap_or(0),"file":name,"original_stream":original,"original_stream_sha256":format!("{:x}",Sha256::digest(&stream.content)),"extracted_sha256":format!("{:x}",Sha256::digest(&bytes)),"pdf_dictionary":format!("{:?}",stream.dict),"extraction":extracted.metadata,"retained_resources":resources.records});
        if id.1 != 0 {
            record["generation"] = json!(id.1);
        }
        if let Some(mask) = mask.filter(|id| id.1 != 0) {
            record["smask_generation"] = json!(mask.1);
        }
        if let Some(mask) = hard_mask.filter(|id| id.1 != 0) {
            record["mask_generation"] = json!(mask.1);
        }
        if let Some(mask) = mask {
            let mask_stream = doc.get_object(mask)?.as_stream()?;
            let preview = if ext == "png" {
                soft_mask::white_png(&doc, stream, mask_stream, &bytes)
            } else {
                Ok(None)
            };
            record["soft_mask_preview"] = match preview {
                Ok(Some(png)) => {
                    let preview_name = format!("image-{key}.white-preview.png");
                    let sha256 = format!("{:x}", Sha256::digest(&png));
                    let mask_sha256 = format!("{:x}", Sha256::digest(&mask_stream.content));
                    let metadata = json!({
                        "status": "available",
                        "file": preview_name,
                        "sha256": sha256,
                        "mask_stream_sha256": mask_sha256,
                        "width": record["width"],
                        "height": record["height"],
                        "background_rgb": [255, 255, 255],
                        "color_conversion": "none beyond the separately extracted RGB representation"
                    });
                    outputs.insert(preview_name, png)?;
                    metadata
                }
                Ok(None) => {
                    json!({"status":"unavailable","reason":"unsupported image or soft-mask representation"})
                }
                Err(error) => json!({"status":"unavailable","reason":error.to_string()}),
            };
        }
        records.push(record);
        outputs.insert(name, bytes)?;
        outputs.insert(original, stream.content.clone())?;
    }
    outputs.manifest(
        &json!({"format":"pdf-images","images":records,"placements":placements,"pages":geometry}),
    )?;
    for name in outputs.files.keys() {
        publication::validate_destination(&directory.join(name), &[source.to_owned()])?;
    }
    fs::create_dir_all(directory)?;
    let stage = tempfile::Builder::new()
        .prefix(".revayat-pdf-images-")
        .tempdir_in(directory)?;
    let mut entries = Vec::new();
    let mut expected = Vec::new();
    for (name, bytes) in outputs.files {
        let p = stage.path().join(&name);
        fs::write(&p, &bytes)?;
        let fingerprint = crate::identity::file_identity(&p, Some(pdf::MAX_PDF_BYTES))?;
        ensure!(
            fingerprint.size == bytes.len() as u64
                && fingerprint.sha256 == format!("{:x}", Sha256::digest(&bytes)),
            "staged image changed bytes"
        );
        expected.push(fingerprint);
        observer(pdf::PdfBoundary::StageWritten, &p)?;
        entries.push((p, directory.join(name)));
    }
    inputs.publish_expected(&entries, &expected, |boundary, path| {
        observer(pdf::PdfBoundary::Publication(boundary), path)
    })
}
