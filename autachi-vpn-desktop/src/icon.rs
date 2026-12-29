//! The Autachi VPN icon, two connected devices in a shield, drawn at any size.
//!
//! `cargo run -p autachi-vpn-desktop --example icons` writes the image files of
//! the installers and the iPhone app with it. Android has its own copy of the
//! shape in `ic_shield.xml`.

// Each platform and the example need only some of it.
#![allow(dead_code)]

/// Square RGBA pixels, not premultiplied.
pub struct Icon {
    pub size: u32,
    pub rgba: Vec<u8>,
}

/// What the shield of an app icon is drawn on.
pub enum Background {
    Circle,
    /// The shape and margin of macOS apps.
    RoundedSquare,
    /// Fills the whole image, because iOS cuts out the shape itself.
    Square,
}

type Color = [u8; 3];
/// All shapes are in a box of 100 x 100.
type Point = [f32; 2];

const GREEN: Color = [0x1b, 0x7a, 0x3d];
const GRAY: Color = [0x80, 0x80, 0x80];
const WHITE: Color = [0xff; 3];

const CENTER: Point = [50.0, 50.0];

/// The right half of the shield from top to bottom. The lower side is two
/// Bézier curves.
const TOP: Point = [50.0, 11.27];
const SHOULDER: Point = [81.75, 22.7];
const SIDE: Point = [81.75, 48.1];
const CURVE: [Point; 3] = [[81.75, 68.42], [67.78, 81.12], [50.0, 88.74]];
/// The outline runs this far outside of these points, which rounds the corners.
const ROUNDING: f32 = 5.08;

const DEVICES: [Point; 2] = [[36.0, 62.0], [64.0, 35.0]];
const DEVICE_RADIUS: f32 = 11.8;
const LINK_RADIUS: f32 = 4.6;

/// Most of the shield's area is in its wide upper part, so it looks too high
/// when its top and tip are equally far from the edges. With the center of its
/// area in the middle (2.6) it looks too low. On a background it is lowered by
/// half of that.
const LOWERED: f32 = 1.3;

impl Icon {
    /// The shield in a circle; gray while the VPN doesn't run.
    pub fn colored(size: u32, active: bool) -> Self {
        let color = if active { GREEN } else { GRAY };
        Self::on(size, color, &Background::Circle)
    }

    pub fn app(size: u32, background: &Background) -> Self {
        Self::on(size, GREEN, background)
    }

    fn on(size: u32, color: Color, background: &Background) -> Self {
        let scale = match background {
            Background::Circle => 0.7,
            Background::RoundedSquare => 0.52,
            Background::Square => 0.64,
        };
        let outline = outline();
        Self::draw(size, |point, coverage| {
            let on_shield = [point[0], point[1] - LOWERED * scale];
            let mark = mark(&outline, on_shield, scale, &coverage);
            let color = std::array::from_fn(|i| {
                let (from, to) = (f32::from(color[i]), f32::from(WHITE[i]));
                (from + (to - from) * mark).round() as u8
            });
            let opacity = match background {
                Background::Circle => coverage(distance(point, CENTER) - 48.0),
                // Apple's grid: a square of 824 in 1024.
                Background::RoundedSquare => coverage(rounded_square(point, 40.23, 18.07)),
                Background::Square => 1.0,
            };
            (color, opacity)
        })
    }

    /// Only the shield: macOS draws it in the color of the menu bar.
    pub fn template(size: u32, active: bool) -> Self {
        let opacity = if active { 1.0 } else { 0.4 };
        let outline = outline();
        Self::draw(size, |point, coverage| {
            ([0; 3], mark(&outline, point, 1.0, &coverage) * opacity)
        })
    }

    /// `pixel` gets a point and returns its color and opacity. It also gets a
    /// function that turns the distance to an edge (negative inside) into how
    /// much of the pixel is covered, for smooth edges.
    fn draw(size: u32, pixel: impl Fn(Point, &dyn Fn(f32) -> f32) -> (Color, f32)) -> Self {
        let per_unit = size as f32 / 100.0;
        let coverage = |distance: f32| (0.5 - distance * per_unit).clamp(0.0, 1.0);
        let position = |pixel: u32| (pixel as f32 + 0.5) / per_unit;
        let mut rgba = Vec::with_capacity((size * size * 4) as usize);
        for y in 0..size {
            for x in 0..size {
                let (color, opacity) = pixel([position(x), position(y)], &coverage);
                rgba.extend(color);
                rgba.push((opacity * 255.0).round() as u8);
            }
        }
        Self { size, rgba }
    }
}

/// How much of the pixel belongs to the shield without the devices. `scale` is
/// the size of the shield in the image.
fn mark(outline: &[Point], point: Point, scale: f32, coverage: &dyn Fn(f32) -> f32) -> f32 {
    let point = std::array::from_fn(|i| (point[i] - CENTER[i]) / scale + CENTER[i]);
    let shield = distance_to_polygon(point, outline) - ROUNDING;
    let [first, second] = DEVICES;
    let devices = distance(point, first).min(distance(point, second)) - DEVICE_RADIUS;
    let link = distance_to_line(point, first, second) - LINK_RADIUS;
    coverage(shield * scale) * (1.0 - coverage(devices.min(link) * scale))
}

/// The points of the whole shield with the curves cut into short lines.
fn outline() -> Vec<Point> {
    const STEPS: usize = 24;
    let curve = (1..=STEPS).map(|step| {
        let t = step as f32 / STEPS as f32;
        let u = 1.0 - t;
        let [a, b, end] = CURVE;
        std::array::from_fn(|i| {
            u * u * u * SIDE[i]
                + 3.0 * u * u * t * a[i]
                + 3.0 * u * t * t * b[i]
                + t * t * t * end[i]
        })
    });
    let right: Vec<Point> = [TOP, SHOULDER, SIDE].into_iter().chain(curve).collect();
    // The top and the tip are on the axis and have no mirrored point.
    let left = right[1..right.len() - 1]
        .iter()
        .rev()
        .map(|[x, y]| [100.0 - x, *y]);
    right.iter().copied().chain(left).collect()
}

fn distance([ax, ay]: Point, [bx, by]: Point) -> f32 {
    (ax - bx).hypot(ay - by)
}

fn distance_to_line(point: Point, from: Point, to: Point) -> f32 {
    let line = [to[0] - from[0], to[1] - from[1]];
    let offset = [point[0] - from[0], point[1] - from[1]];
    let along =
        (offset[0] * line[0] + offset[1] * line[1]) / (line[0] * line[0] + line[1] * line[1]);
    let along = along.clamp(0.0, 1.0);
    distance(
        point,
        [from[0] + along * line[0], from[1] + along * line[1]],
    )
}

/// Negative inside.
fn distance_to_polygon(point: Point, corners: &[Point]) -> f32 {
    let mut nearest = f32::INFINITY;
    let mut inside = false;
    let mut from = corners[corners.len() - 1];
    for &to in corners {
        nearest = nearest.min(distance_to_line(point, from, to));
        // A line from the point to the right crosses the edge.
        if (from[1] > point[1]) != (to[1] > point[1]) {
            let crossing = from[0] + (point[1] - from[1]) / (to[1] - from[1]) * (to[0] - from[0]);
            inside ^= point[0] < crossing;
        }
        from = to;
    }
    if inside { -nearest } else { nearest }
}

/// Negative inside. `half` is half the length of a side.
fn rounded_square(point: Point, half: f32, radius: f32) -> f32 {
    let [x, y]: Point = std::array::from_fn(|i| (point[i] - CENTER[i]).abs() - (half - radius));
    x.max(0.0).hypot(y.max(0.0)) + x.max(y).min(0.0) - radius
}
