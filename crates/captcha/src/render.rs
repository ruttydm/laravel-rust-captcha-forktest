//! Drawing a challenge, following PHP's pipeline and formulas.
//!
//! PHP (mews/captcha on Intervention Image's GD driver) draws in this order: fill `bgColor`, or resize a
//! random background and continue on it; `contrast`; each character with a random font, size
//! (`height − 10` to `height`), colour and angle (±`angle`); `lines + 1` lines; `sharpen`; `invert`;
//! `blur`. The filters follow GD's behaviour. The goal is images that look and behave like PHP's, not
//! identical pixels.

use std::io::Cursor;

use ab_glyph::{Font, FontArc, PxScale, ScaleFont};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use image::{ImageEncoder, Rgba, RgbaImage};
use imageproc::drawing::{draw_polygon_mut, draw_text_mut};
use imageproc::geometric_transformations::{Border, Interpolation, rotate};
use imageproc::point::Point;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

use crate::assets::AssetSet;
use crate::color;
use crate::config::{ImageFormat, Profile};

/// What to draw.
#[derive(Debug)]
#[non_exhaustive]
pub struct RenderInput<'a> {
    /// The profile's drawing settings.
    pub profile: &'a Profile,
    /// The units to draw, left to right.
    pub drawn: &'a [String],
    /// Fonts and backgrounds for this profile.
    pub assets: &'a AssetSet,
    /// Seeds the noise (fonts, sizes, angles, colours, lines, background). The answer is not derived
    /// from it.
    pub seed: u64,
}

/// An encoded image.
#[derive(Debug, Clone)]
pub struct Image {
    /// The encoded bytes.
    pub bytes: Vec<u8>,
    /// `image/jpeg` or `image/png`.
    pub content_type: &'static str,
}

/// Draws challenges. The default is [`DefaultRenderer`]; an app can register its own, as a prebound
/// `ImageManager` does in PHP.
pub trait Renderer: Send + Sync + 'static {
    /// Draws and encodes one image. Runs on a blocking thread.
    ///
    /// # Errors
    ///
    /// A description of what failed.
    fn render(&self, input: &RenderInput<'_>) -> Result<Image, String>;
}

/// The built-in renderer.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultRenderer;

impl Renderer for DefaultRenderer {
    fn render(&self, input: &RenderInput<'_>) -> Result<Image, String> {
        let image = draw(input)?;
        encode(&image, input.profile)
    }
}

/// Draws the image without encoding it.
///
/// # Errors
///
/// A colour in the profile doesn't parse (the boot check prevents this).
pub fn draw(input: &RenderInput<'_>) -> Result<RgbaImage, String> {
    let profile = input.profile;
    let mut rng = ChaCha8Rng::seed_from_u64(input.seed);
    let (width, height) = (profile.width, profile.height);
    let colour = |s: &str| color::parse(s).map(Rgba).ok_or_else(|| format!("`{s}` isn't a colour"));

    // Background: PHP fills bgColor, then with bgImage continues on the resized background.
    let mut image = if profile.bg_image && !input.assets.backgrounds.is_empty() {
        let background = &input.assets.backgrounds[rng.random_range(0..input.assets.backgrounds.len())];
        image::imageops::resize(background, width, height, FilterType::Triangle)
    } else {
        RgbaImage::from_pixel(width, height, colour(&profile.bg_color)?)
    };

    if profile.contrast != 0 {
        contrast(&mut image, profile.contrast);
    }

    // Characters: x = textLeftPadding + i × (width − textLeftPadding) / n, y = marginTop or height / length.
    // PHP divides by `length` even when the drawn text is longer (math); we divide by the drawn length.
    let units = input.drawn.len().max(1) as f64;
    let top = if profile.margin_top == 0 {
        f64::from(height) / f64::from(profile.length.max(1))
    } else {
        f64::from(profile.margin_top)
    };
    for (i, unit) in input.drawn.iter().enumerate() {
        let left = f64::from(profile.text_left_padding)
            + (i as f64 * f64::from(width.saturating_sub(profile.text_left_padding)) / units);
        let font = &input.assets.fonts[rng.random_range(0..input.assets.fonts.len())];
        let size = rng.random_range(height.saturating_sub(10)..=height);
        let fill = if profile.font_colors.is_empty() {
            let c: u32 = rng.random_range(0..=0xFF_FFFF);
            Rgba([(c >> 16) as u8, (c >> 8) as u8, c as u8, 255])
        } else {
            colour(&profile.font_colors[rng.random_range(0..profile.font_colors.len())])?
        };
        let angle = rng.random_range(-i64::from(profile.angle)..=i64::from(profile.angle));
        #[allow(clippy::cast_possible_truncation)]
        draw_unit(
            &mut image,
            unit,
            font,
            size,
            fill,
            angle as f32,
            left as i32,
            top as i32,
        );
    }

    // lines + 1 lines, from (rand(0,w) + i × rand(0,h), rand(0,h)) to (rand(0,w), rand(0,h)).
    let line = colour(&profile.line_color)?;
    for i in 0..=profile.lines {
        let x1 = rng.random_range(0..=width) + i * rng.random_range(0..=height);
        let y1 = rng.random_range(0..=height);
        let x2 = rng.random_range(0..=width);
        let y2 = rng.random_range(0..=height);
        thick_line(
            &mut image,
            (x1 as f32, y1 as f32),
            (x2 as f32, y2 as f32),
            profile.line_width as f32,
            line,
        );
    }

    if profile.sharpen > 0 {
        sharpen(&mut image, profile.sharpen);
    }
    if profile.invert {
        for pixel in image.pixels_mut() {
            for c in &mut pixel.0[..3] {
                *c = 255 - *c;
            }
        }
    }
    for _ in 0..profile.blur {
        convolve(&mut image, [[1.0, 2.0, 1.0], [2.0, 4.0, 2.0], [1.0, 2.0, 1.0]], 16.0);
    }
    Ok(image)
}

/// Encodes in the profile's format; JPEG at the profile's quality (PHP always uses 75).
///
/// # Errors
///
/// The encoder failed.
pub fn encode(image: &RgbaImage, profile: &Profile) -> Result<Image, String> {
    let mut bytes = Vec::new();
    match profile.format {
        ImageFormat::Jpeg => {
            let rgb = image::DynamicImage::ImageRgba8(image.clone()).to_rgb8();
            JpegEncoder::new_with_quality(Cursor::new(&mut bytes), profile.quality)
                .write_image(rgb.as_raw(), rgb.width(), rgb.height(), image::ExtendedColorType::Rgb8)
                .map_err(|e| e.to_string())?;
            Ok(Image {
                bytes,
                content_type: "image/jpeg",
            })
        }
        ImageFormat::Png => {
            PngEncoder::new(Cursor::new(&mut bytes))
                .write_image(
                    image.as_raw(),
                    image.width(),
                    image.height(),
                    image::ExtendedColorType::Rgba8,
                )
                .map_err(|e| e.to_string())?;
            Ok(Image {
                bytes,
                content_type: "image/png",
            })
        }
    }
}

/// The pixel scale for PHP's font size: Intervention passes `size × 0.76` points to GD, which renders at
/// 96 dpi, so the em is `size × 0.76 × 96 / 72` pixels.
fn scale(font: &FontArc, size: u32) -> PxScale {
    let em = size as f32 * 0.76 * 96.0 / 72.0;
    let units_per_em = font.units_per_em().unwrap_or(1000.0);
    PxScale::from(em * font.height_unscaled() / units_per_em)
}

/// Draws one unit with its top-left at (`x`, `y`), rotated by `angle` degrees about that point (PHP's
/// left/top alignment).
#[allow(clippy::too_many_arguments)]
fn draw_unit(image: &mut RgbaImage, text: &str, font: &FontArc, size: u32, fill: Rgba<u8>, angle: f32, x: i32, y: i32) {
    let scale = scale(font, size);
    let scaled = font.as_scaled(scale);
    let width: f32 = text.chars().map(|c| scaled.h_advance(scaled.glyph_id(c))).sum();
    let height = scaled.height();
    // A square layer around the pivot, large enough for any rotation.
    let radius = (width.hypot(height).ceil() as i32 + 2).max(1);
    let side = (radius * 2) as u32;
    let mut layer = RgbaImage::new(side, side);
    draw_text_mut(&mut layer, fill, radius, radius, scale, font, text);
    if angle != 0.0 {
        layer = rotate(
            &layer,
            (radius as f32, radius as f32),
            angle.to_radians(),
            Interpolation::Bilinear,
            Border::Constant(Rgba([0, 0, 0, 0])),
        );
    }
    overlay(image, &layer, x - radius, y - radius);
}

fn overlay(image: &mut RgbaImage, layer: &RgbaImage, left: i32, top: i32) {
    for (lx, ly, pixel) in layer.enumerate_pixels() {
        let alpha = pixel.0[3];
        if alpha == 0 {
            continue;
        }
        let (x, y) = (left + lx as i32, top + ly as i32);
        if x < 0 || y < 0 || x >= image.width() as i32 || y >= image.height() as i32 {
            continue;
        }
        let target = image.get_pixel_mut(x as u32, y as u32);
        let a = f32::from(alpha) / 255.0;
        for c in 0..3 {
            target.0[c] = (f32::from(pixel.0[c]) * a + f32::from(target.0[c]) * (1.0 - a)).round() as u8;
        }
    }
}

fn thick_line(image: &mut RgbaImage, from: (f32, f32), to: (f32, f32), width: f32, colour: Rgba<u8>) {
    let (dx, dy) = (to.0 - from.0, to.1 - from.1);
    let length = dx.hypot(dy);
    let (nx, ny) = if length == 0.0 {
        (0.5, 0.0)
    } else {
        (-dy / length * width / 2.0, dx / length * width / 2.0)
    };
    let corners = [
        Point::new((from.0 + nx).round() as i32, (from.1 + ny).round() as i32),
        Point::new((to.0 + nx).round() as i32, (to.1 + ny).round() as i32),
        Point::new((to.0 - nx).round() as i32, (to.1 - ny).round() as i32),
        Point::new((from.0 - nx).round() as i32, (from.1 - ny).round() as i32),
    ];
    if corners[0] == corners[3] || corners[0] == corners[1] {
        imageproc::drawing::draw_line_segment_mut(image, from, to, colour);
    } else {
        draw_polygon_mut(image, &corners, colour);
    }
}

/// GD's contrast filter with PHP's level: Intervention passes `−level`, and GD scales each channel's
/// distance from mid-grey by `((100 + level) / 100)²`.
fn contrast(image: &mut RgbaImage, level: i32) {
    let factor = ((100.0 + f64::from(level)) / 100.0).powi(2);
    for pixel in image.pixels_mut() {
        for c in &mut pixel.0[..3] {
            let v = ((f64::from(*c) / 255.0 - 0.5) * factor + 0.5) * 255.0;
            *c = v.clamp(0.0, 255.0) as u8;
        }
    }
}

/// Intervention's sharpen kernel: corners `−level/100` (from level 10), edges `−level × 0.025`.
fn sharpen(image: &mut RgbaImage, level: u32) {
    let level = f64::from(level);
    let min = if level >= 10.0 { level * -0.01 } else { 0.0 };
    let max = level * -0.025;
    let center = -(4.0 * min + 4.0 * max) + 1.0;
    convolve(image, [[min, max, min], [max, center, max], [min, max, min]], 1.0);
}

/// A 3×3 convolution on the colour channels, edges clamped, as GD's `imageconvolution`.
fn convolve(image: &mut RgbaImage, kernel: [[f64; 3]; 3], divisor: f64) {
    let source = image.clone();
    let (w, h) = (image.width() as i64, image.height() as i64);
    for y in 0..h {
        for x in 0..w {
            let mut sum = [0.0f64; 3];
            for (ky, row) in kernel.iter().enumerate() {
                for (kx, weight) in row.iter().enumerate() {
                    let sx = (x + kx as i64 - 1).clamp(0, w - 1) as u32;
                    let sy = (y + ky as i64 - 1).clamp(0, h - 1) as u32;
                    let p = source.get_pixel(sx, sy);
                    for c in 0..3 {
                        sum[c] += f64::from(p.0[c]) * weight;
                    }
                }
            }
            let target = image.get_pixel_mut(x as u32, y as u32);
            for c in 0..3 {
                target.0[c] = (sum[c] / divisor).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
}
