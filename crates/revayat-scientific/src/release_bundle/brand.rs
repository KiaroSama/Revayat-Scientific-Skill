use anyhow::{Context, Result, ensure};
use std::{fs::File, io::Read, path::Path};

const LOGO: &[u8] = include_bytes!("../../../../docs/brand/Logo.png");
const ICON: &[u8] = include_bytes!("../../../../docs/brand/Logo.ico");

fn contains_image(binary: &[u8], image: &[u8]) -> bool {
    !image.is_empty()
        && binary
            .iter()
            .enumerate()
            .filter(|&(_, byte)| *byte == image[0])
            .any(|(offset, _)| binary[offset..].starts_with(image))
}

fn icon_images(icon: &[u8]) -> Option<impl Iterator<Item = &[u8]>> {
    let count = usize::from(u16::from_le_bytes(icon.get(4..6)?.try_into().ok()?));
    let (images, _) = icon.get(6..6 + count * 16)?.as_chunks::<16>();
    let mut chunks = Vec::with_capacity(count);
    for entry in images {
        let length = u32::from_le_bytes(entry.get(8..12)?.try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(entry.get(12..16)?.try_into().ok()?) as usize;
        chunks.push(icon.get(offset..offset.checked_add(length)?)?);
    }
    (!chunks.is_empty()).then(|| chunks.into_iter())
}

pub(super) fn verify(binary: &Path, windows: bool) -> Result<()> {
    let limit = crate::distribution::MAX_PAYLOAD_BYTES;
    ensure!(
        !crate::identity::is_link(binary)?,
        "branded release binary must be a plain file: {}",
        binary.display()
    );
    let handle = File::open(binary)
        .with_context(|| format!("cannot open branded release binary {}", binary.display()))?;
    let metadata = handle.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "branded release binary is not a bounded regular file"
    );
    let mut bytes = Vec::new();
    handle.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit && contains_image(&bytes, LOGO),
        "approved logo is missing from {}",
        binary.display()
    );
    if windows {
        let mut images = icon_images(ICON).context("approved icon directory is invalid")?;
        ensure!(
            images.all(|image| contains_image(&bytes, image)),
            "approved native icon images are missing from {}",
            binary.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_complete_logo_and_checks_all_icon_images() {
        assert!(!contains_image(&LOGO[..LOGO.len() - 1], LOGO));
        assert!(contains_image(&[b"prefix", LOGO, b"suffix"].concat(), LOGO));
        let images = icon_images(ICON).unwrap();
        assert_eq!(images.count(), 7);
        assert!(icon_images(&ICON[..ICON.len() - 1]).is_none());
    }
}
