//! Writes the image files that contain the Autachi VPN icon. Run it after changing
//! `src/icon.rs`.

#[path = "../src/icon.rs"]
mod icon;

use anyhow::Result;
use icon::{Background, Icon};
use std::fs;
use std::path::Path;

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let installer = root.join("installer");
    fs::write(
        installer.join("autachi-vpn.png"),
        png(256, &Background::Circle)?,
    )?;
    fs::write(
        installer.join("autachi-vpn.ico"),
        ico(&[16, 24, 32, 48, 64, 256])?,
    )?;
    fs::write(
        installer.join("macos/icon.png"),
        png(1024, &Background::RoundedSquare)?,
    )?;
    fs::write(
        root.join(
            "autachi-vpn-mobile-apps/app-ios/Sources/Assets.xcassets/AppIcon.appiconset/AppIcon.png",
        ),
        png(1024, &Background::Square)?,
    )?;
    Ok(())
}

fn png(size: u32, background: &Background) -> Result<Vec<u8>> {
    let mut pixels = Icon::app(size, background).rgba;
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, size, size);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_color(png::ColorType::Rgba);
    // The App Store refuses icons with an alpha channel.
    if matches!(background, Background::Square) {
        encoder.set_color(png::ColorType::Rgb);
        pixels = pixels
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|[r, g, b, _]| [*r, *g, *b])
            .collect();
    }
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&pixels)?;
    writer.finish()?;
    Ok(file)
}

/// A Windows icon with one PNG per size.
fn ico(sizes: &[u32]) -> Result<Vec<u8>> {
    let images = sizes
        .iter()
        .map(|&size| png(size, &Background::Circle))
        .collect::<Result<Vec<_>>>()?;
    let mut file = Vec::new();
    // Reserved, type (icon), number of images
    for value in [0, 1, u16::try_from(sizes.len())?] {
        file.extend(value.to_le_bytes());
    }
    let mut offset = file.len() + 16 * sizes.len();
    for (&size, image) in sizes.iter().zip(&images) {
        // 0 means 256.
        let side = u8::try_from(size).unwrap_or(0);
        file.extend([side, side, 0, 0]);
        // Color planes, bits per pixel
        for value in [1_u16, 32] {
            file.extend(value.to_le_bytes());
        }
        for value in [image.len(), offset] {
            file.extend(u32::try_from(value)?.to_le_bytes());
        }
        offset += image.len();
    }
    file.extend(images.concat());
    Ok(file)
}
