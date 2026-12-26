//! The PeerLAN icon, a ring in a filled circle, drawn at any size.

/// Square RGBA pixels, not premultiplied.
pub struct Icon {
    pub size: u32,
    pub rgba: Vec<u8>,
}

type Color = [u8; 3];

const GREEN: Color = [0x1b, 0x7a, 0x3d];
const GRAY: Color = [0x80, 0x80, 0x80];
const WHITE: Color = [0xff; 3];

impl Icon {
    /// The colored icon; gray while the VPN doesn't run.
    pub fn colored(size: u32, active: bool) -> Self {
        let background = if active { GREEN } else { GRAY };
        Self::draw(size, |radius| {
            let ring = coverage(radius, 0.46, size) - coverage(radius, 0.23, size);
            let color = std::array::from_fn(|i| {
                let (from, to) = (f32::from(background[i]), f32::from(WHITE[i]));
                (from + (to - from) * ring) as u8
            });
            (color, coverage(radius, 0.96, size))
        })
    }

    /// Only the shape: macOS draws it in the color of the menu bar.
    #[cfg(target_os = "macos")]
    pub fn template(size: u32, active: bool) -> Self {
        let opacity = if active { 1.0 } else { 0.4 };
        Self::draw(size, |radius| {
            let shape = coverage(radius, 0.9, size) - coverage(radius, 0.6, size)
                + coverage(radius, 0.3, size);
            ([0; 3], shape * opacity)
        })
    }

    /// `pixel` gets the distance from the center, where 1 is the edge, and
    /// returns the color and opacity.
    fn draw(size: u32, pixel: impl Fn(f32) -> (Color, f32)) -> Self {
        let center = size as f32 / 2.0;
        let distance = |position: u32| (position as f32 + 0.5 - center) / center;
        let mut rgba = Vec::with_capacity((size * size * 4) as usize);
        for y in 0..size {
            for x in 0..size {
                let (color, opacity) = pixel(distance(x).hypot(distance(y)));
                rgba.extend(color);
                rgba.push((opacity * 255.0) as u8);
            }
        }
        Self { size, rgba }
    }
}

/// How much of a pixel at `radius` a circle covers, for smooth edges.
fn coverage(radius: f32, circle: f32, size: u32) -> f32 {
    ((circle - radius) * size as f32 / 2.0 + 0.5).clamp(0.0, 1.0)
}
