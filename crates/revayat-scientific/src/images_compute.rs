//! CPU path and optional OpenCL acceleration for bounded figure processing.
use clap::ValueEnum;
use image::metadata::Cicp;
use image::{DynamicImage, RgbImage, RgbaImage};
use std::sync::OnceLock;

#[cfg(any(windows, target_os = "linux"))]
#[path = "images_opencl.rs"]
mod opencl;

#[derive(Clone, Copy, Default, ValueEnum, PartialEq, Eq)]
pub enum ComputeMode {
    Cpu,
    #[default]
    Gpu,
}

static MODE: OnceLock<ComputeMode> = OnceLock::new();

/// Configure the owned command worker before document processing.
pub fn set_compute_mode(mode: ComputeMode) -> anyhow::Result<()> {
    MODE.set(mode)
        .map_err(|_| anyhow::anyhow!("compute mode is already set"))
}

pub(crate) fn compute_mode() -> ComputeMode {
    MODE.get().copied().unwrap_or_default()
}

pub(super) const THUMBNAIL_SIZE: u32 = 256;
const MIN_GPU_PIXELS: u64 = 1_048_576;

fn flatten(rgba: &RgbaImage) -> RgbImage {
    let mut rgb = RgbImage::new(rgba.width(), rgba.height());
    for (out, input) in rgb.pixels_mut().zip(rgba.pixels()) {
        let alpha = u32::from(input[3]);
        for c in 0..3 {
            out[c] = ((u32::from(input[c]) * alpha + 255 * (255 - alpha) + 127) / 255) as u8;
        }
    }
    rgb
}

/// Bounds of the integer box path used by image::imageops::thumbnail.
fn boxes(length: u32) -> Option<[u32; 512]> {
    if length < THUMBNAIL_SIZE {
        return None;
    }
    let ratio = length as f32 / THUMBNAIL_SIZE as f32;
    let mut bounds = [0; 512];
    for (index, pair) in bounds.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let start = index as f32 * ratio;
        pair[0] = (start.ceil() as u32).min(length - 1);
        pair[1] = ((start + ratio).ceil() as u32).clamp(pair[0], length);
        if pair[0] == pair[1] {
            return None;
        }
    }
    Some(bounds)
}

pub(super) fn convert(image: DynamicImage, thumbnail_needed: bool) -> (RgbImage, Option<RgbImage>) {
    convert_with(image, compute_mode(), thumbnail_needed)
}

fn convert_with(
    image: DynamicImage,
    mode: ComputeMode,
    thumbnail_needed: bool,
) -> (RgbImage, Option<RgbImage>) {
    let width = image.width();
    let height = image.height();
    // shortcut: avoid transfer and driver setup on small figures, recalibrate with hardware measurements.
    let eligible =
        mode == ComputeMode::Gpu && u64::from(width) * u64::from(height) >= MIN_GPU_PIXELS;
    let thumbnail = (eligible && thumbnail_needed)
        .then(|| boxes(width).zip(boxes(height)))
        .flatten();
    match image {
        DynamicImage::ImageRgb8(rgb) if rgb.color_space() == Cicp::SRGB => {
            let preview = thumbnail
                .and_then(|bounds| accelerate(width, height, rgb.as_raw(), false, Some(bounds)))
                .and_then(|(_, preview)| preview);
            (rgb, preview)
        }
        other => {
            let rgba = other.into_rgba8();
            if eligible
                && let Some((Some(rgb), preview)) =
                    accelerate(width, height, rgba.as_raw(), true, thumbnail)
            {
                return (rgb, preview);
            }
            (flatten(&rgba), None)
        }
    }
}

type ThumbnailBounds = ([u32; 512], [u32; 512]);

#[cfg(any(windows, target_os = "linux"))]
fn accelerate(
    width: u32,
    height: u32,
    input: &[u8],
    rgba: bool,
    thumbnail: Option<ThumbnailBounds>,
) -> Option<(Option<RgbImage>, Option<RgbImage>)> {
    opencl::process(width, height, input, rgba, thumbnail)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn accelerate(
    _: u32,
    _: u32,
    _: &[u8],
    _: bool,
    _: Option<ThumbnailBounds>,
) -> Option<(Option<RgbImage>, Option<RgbImage>)> {
    eprintln!("figures: compute=cpu reason=OpenCL backend only supports Windows and Linux");
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_compositing_preserves_integer_rounding() {
        let image =
            RgbaImage::from_raw(3, 1, vec![9, 1, 2, 0, 0, 1, 255, 128, 9, 6, 4, 255]).unwrap();
        let (rgb, preview) = convert_with(DynamicImage::ImageRgba8(image), ComputeMode::Cpu, true);
        assert_eq!(rgb.as_raw(), &[255, 255, 255, 127, 128, 255, 9, 6, 4]);
        assert!(preview.is_none());
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn cpu_mode_leaves_gpu_unprobed_on_eligible_images() {
        let image = RgbImage::new(1024, 1024);
        let (_, preview) = convert_with(DynamicImage::ImageRgb8(image), ComputeMode::Cpu, true);
        assert!(preview.is_none());
        assert!(opencl::unused());
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn gpu_unavailable_matches_cpu_without_driver() {
        std::thread::spawn(|| {
            opencl::simulate_unavailable();
            let image = DynamicImage::ImageRgba8(RgbaImage::from_fn(1024, 1024, |x, y| {
                image::Rgba([x as u8, y as u8, (x ^ y) as u8, x.wrapping_mul(y) as u8])
            }));
            let expected = convert_with(image.clone(), ComputeMode::Cpu, true);
            assert!(opencl::unused());
            assert_eq!(opencl::simulated_probes(), 0);
            for _ in 0..2 {
                assert_eq!(
                    convert_with(image.clone(), ComputeMode::Gpu, true),
                    expected
                );
            }
            assert_eq!(opencl::simulated_probes(), 1);
        })
        .join()
        .unwrap();
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn plain_srgb_preparation_avoids_gpu_without_thumbnail_work() {
        let image = RgbImage::new(1024, 1024);
        let (_, preview) = convert_with(DynamicImage::ImageRgb8(image), ComputeMode::Gpu, false);
        assert!(preview.is_none());
        assert!(opencl::unused());
    }

    #[test]
    fn thumbnail_boundaries_match_integer_box_averaging() {
        let image = RgbImage::from_fn(519, 773, |x, y| {
            image::Rgb([(x * y) as u8, (x ^ y) as u8, (x + y) as u8])
        });
        let xs = boxes(image.width()).unwrap();
        let ys = boxes(image.height()).unwrap();
        let measured = RgbImage::from_fn(THUMBNAIL_SIZE, THUMBNAIL_SIZE, |x, y| {
            let x = x as usize * 2;
            let y = y as usize * 2;
            let mut sums = [0u32; 3];
            for py in ys[y]..ys[y + 1] {
                for px in xs[x]..xs[x + 1] {
                    for (sum, value) in sums.iter_mut().zip(image.get_pixel(px, py).0) {
                        *sum += u32::from(value);
                    }
                }
            }
            let n = (xs[x + 1] - xs[x]) * (ys[y + 1] - ys[y]);
            image::Rgb(sums.map(|sum| ((sum + n / 2) / n) as u8))
        });
        assert_eq!(
            measured,
            image::imageops::thumbnail(&image, THUMBNAIL_SIZE, THUMBNAIL_SIZE)
        );
        assert!(boxes(255).is_none());
    }
}
