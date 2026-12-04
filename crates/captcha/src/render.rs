//! Drawing a challenge, following PHP's pipeline and formulas.
//!
//! PHP (mews/captcha on Intervention Image's GD driver) draws in this order: fill `bgColor`, or resize a
//! random background and continue on it; `contrast`; each character with a random font, size
//! (`height − 10` to `height`), colour and angle (±`angle`); `lines + 1` lines; `sharpen`; `invert`;
//! `blur`. Filter output is checked against the pinned PHP fixtures.

use std::io::Cursor;

use ab_glyph::{Font, FontArc, PxScale, ScaleFont, point};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{GrayImage, ImageEncoder, Luma, Pixel, Rgba, RgbaImage};
use imageproc::geometric_transformations::{Border, Interpolation, Projection, warp_into};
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
    if input.assets.fonts.is_empty() {
        return Err("the captcha has no usable fonts".into());
    }
    let colour = |s: &str| color::parse(s).map(Rgba).ok_or_else(|| format!("`{s}` isn't a colour"));

    // Background: PHP fills bgColor, then with bgImage continues on the resized background.
    let mut image = if profile.bg_image && !input.assets.backgrounds.is_empty() {
        let background = &input.assets.backgrounds[rng.random_range(0..input.assets.backgrounds.len())];
        resize_background(background, width, height)
    } else {
        RgbaImage::from_pixel(width, height, colour(&profile.bg_color)?)
    };

    if profile.contrast != 0 {
        contrast(&mut image, profile.contrast);
    }

    for (i, unit) in input.drawn.iter().enumerate() {
        let (left, top) = text_position(profile, i, input.drawn.len());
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
        draw_unit(&mut image, unit, font, size, fill, angle as f32, left, top);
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
            (x1 as i32, y1 as i32),
            (x2 as i32, y2 as i32),
            profile.line_width,
            line,
        );
    }

    if profile.sharpen > 0 {
        sharpen(&mut image, profile.sharpen);
    }
    if profile.invert {
        invert(&mut image);
    }
    blur(&mut image, profile.blur);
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

fn text_position(profile: &Profile, index: usize, units: usize) -> (i32, i32) {
    // Match PHP's truncation after division. A math expression can draw more units than length.
    let padding = i64::from(profile.text_left_padding);
    let remaining = i64::from(profile.width) - padding;
    let units = units.max(1) as i64;
    let left = (padding * units + index as i64 * remaining) / units;
    let top = if profile.margin_top == 0 {
        profile.height / profile.length.max(1)
    } else {
        profile.margin_top
    };
    (
        i32::try_from(left).unwrap_or(i32::MAX),
        i32::try_from(top).unwrap_or(i32::MAX),
    )
}

/// Intervention passes `size × 0.76` points to GD, which renders at 96 dpi.
fn scale(font: &FontArc, size: u32) -> PxScale {
    let em = size as f32 * 0.76 * 96.0 / 72.0;
    let units_per_em = font.units_per_em().unwrap_or(1000.0);
    PxScale::from(em * font.height_unscaled() / units_per_em)
}

#[allow(clippy::too_many_arguments)]
fn draw_unit(image: &mut RgbaImage, text: &str, font: &FontArc, size: u32, fill: Rgba<u8>, angle: f32, x: i32, y: i32) {
    let scale = scale(font, size);
    let scaled = font.as_scaled(scale);

    // Left/top aligns the block at (x, y). The baseline sits one 'T' cap-height below that
    // pivot, then turns clockwise about it before Intervention passes the baseline to GD.
    let cap_height = scaled
        .outline_glyph(scaled.glyph_id('T').with_scale(scale))
        .map_or(0.0, |glyph| -glyph.px_bounds().min.y);
    let theta = angle.to_radians();
    let (sin, cos) = theta.sin_cos();
    let baseline_x = (x as f32 - sin * cap_height).trunc();
    let baseline_y = (y as f32 + cos * cap_height).trunc();

    let mut pen = 0.0;
    let mut previous = None;
    for character in text.chars() {
        let id = scaled.glyph_id(character);
        if let Some(previous) = previous {
            pen += scaled.kern(previous, id);
        }
        let glyph = id.with_scale_and_position(scale, point(pen, 0.0));
        pen += scaled.h_advance(id);
        previous = Some(id);
        let Some(glyph) = scaled.outline_glyph(glyph) else {
            continue;
        };
        let bounds = glyph.px_bounds();
        let mut mask = GrayImage::new(bounds.width() as u32, bounds.height() as u32);
        glyph.draw(|gx, gy, coverage| {
            mask.put_pixel(gx, gy, Luma([(coverage.clamp(0.0, 1.0) * 255.0).round() as u8]));
        });
        let projection = Projection::translate(baseline_x, baseline_y)
            * Projection::rotate(theta)
            * Projection::translate(bounds.min.x, bounds.min.y);
        paint_glyph(image, &mask, projection, fill);
    }
}

fn paint_glyph(image: &mut RgbaImage, mask: &GrayImage, projection: Projection, fill: Rgba<u8>) {
    // Crop the rotated mask to the canvas. Expand one pixel for the bilinear interpolation.
    let corners = [
        (-1.0, -1.0),
        (mask.width() as f32, -1.0),
        (-1.0, mask.height() as f32),
        (mask.width() as f32, mask.height() as f32),
    ]
    .map(|corner| projection * corner);
    let [x1, y1, x2, y2] = corners.iter().fold(
        [f32::INFINITY, f32::INFINITY, f32::NEG_INFINITY, f32::NEG_INFINITY],
        |[x1, y1, x2, y2], &(x, y)| [x1.min(x), y1.min(y), x2.max(x), y2.max(y)],
    );
    let (left, top) = (x1.floor().max(0.0) as u32, y1.floor().max(0.0) as u32);
    let right = (x2.ceil() as u32).min(image.width());
    let bottom = (y2.ceil() as u32).min(image.height());
    if left >= right || top >= bottom {
        return;
    }
    let mut rotated = GrayImage::new(right - left, bottom - top);
    warp_into(
        mask,
        Projection::translate(-(left as f32), -(top as f32)) * projection,
        Interpolation::Bilinear,
        Border::Constant(Luma([0])),
        &mut rotated,
    );
    for (x, y, coverage) in rotated.enumerate_pixels() {
        if coverage[0] != 0 {
            blend_coverage(
                image.get_pixel_mut(left + x, top + y),
                fill,
                f32::from(coverage[0]) / 255.0,
            );
        }
    }
}

fn blend_coverage(target: &mut Rgba<u8>, mut fill: Rgba<u8>, coverage: f32) {
    fill[3] = (f32::from(fill[3]) * coverage).round() as u8;
    target.blend(&fill);
}

fn thick_line(image: &mut RgbaImage, from: (i32, i32), to: (i32, i32), width: u32, colour: Rgba<u8>) {
    if from == to {
        if let Some(pixel) = image.get_pixel_mut_checked(from.0 as u32, from.1 as u32) {
            pixel.blend(&colour);
        }
        return;
    }
    // GD antialiases along the minor axis. Scan only in-canvas positions, since the captcha
    // deliberately allows starts far to the right of the canvas.
    let swap_axes = (to.0 - from.0).abs() <= (to.1 - from.1).abs();
    let (start, end, major_size, minor_size) = if swap_axes {
        ((from.1, from.0), (to.1, to.0), image.height(), image.width())
    } else {
        (from, to, image.width(), image.height())
    };
    let (start, end) = if start.0 <= end.0 { (start, end) } else { (end, start) };
    let span = end.0 - start.0;
    let slope = (end.1 - start.1) as f32 / span as f32;
    let thickness = (width as f32 * slope.hypot(1.0)).floor() as i32;
    for major in start.0.max(0)..=end.0.min(major_size as i32 - 1) {
        let edge = (major - start.0) as f32 * slope + (start.1 - thickness / 2) as f32;
        let first = edge.floor() as i32;
        let fraction = edge - first as f32;
        for minor in first.max(0)..=(first + thickness).min(minor_size as i32 - 1) {
            let coverage = if minor == first {
                1.0 - fraction
            } else if minor == first + thickness {
                fraction
            } else {
                // Adjacent antialiased strokes overlap here. Their coverages compose.
                1.0 - fraction * (1.0 - fraction)
            };
            let (x, y) = if swap_axes { (minor, major) } else { (major, minor) };
            blend_coverage(image.get_pixel_mut(x as u32, y as u32), colour, coverage);
        }
    }
}

/// GD's resampling averages source pixels by area, including fractional edge pixels.
fn resize_background(source: &RgbaImage, width: u32, height: u32) -> RgbaImage {
    let (sw, sh) = source.dimensions();
    if (sw, sh) == (width, height) {
        return source.clone();
    }
    RgbaImage::from_fn(width, height, |x, y| {
        // Coordinates in units of 1/width and 1/height source pixels, so overlaps are integers.
        let (left, right) = (x * sw, (x + 1) * sw);
        let (top, bottom) = (y * sh, (y + 1) * sh);
        let mut rgb = [0u64; 3];
        let mut opacity = 0u64;
        for sy in top / height..bottom.div_ceil(height) {
            let dy = bottom.min((sy + 1) * height) - top.max(sy * height);
            for sx in left / width..right.div_ceil(width) {
                let dx = right.min((sx + 1) * width) - left.max(sx * width);
                let pixel = source.get_pixel(sx, sy);
                let weight = u64::from(dx) * u64::from(dy) * u64::from(pixel[3]);
                opacity += weight;
                for (sum, &channel) in rgb.iter_mut().zip(pixel.0.iter()) {
                    *sum += weight * u64::from(channel);
                }
            }
        }
        if opacity == 0 {
            return Rgba([255, 255, 255, 0]);
        }
        let [r, g, b] = rgb.map(|sum| ((sum + opacity / 2) / opacity) as u8);
        let area = u64::from(sw) * u64::from(sh);
        Rgba([r, g, b, ((opacity + area / 2) / area) as u8])
    })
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
    let (min, max, center) = (min as f32, max as f32, center as f32);
    convolve(image, [[min, max, min], [max, center, max], [min, max, min]], 1.0);
}

fn invert(image: &mut RgbaImage) {
    for pixel in image.pixels_mut() {
        for channel in &mut pixel.0[..3] {
            *channel = 255 - *channel;
        }
    }
}

fn blur(image: &mut RgbaImage, level: u32) {
    for _ in 0..level {
        convolve(image, [[1.0, 2.0, 1.0], [2.0, 4.0, 2.0], [1.0, 2.0, 1.0]], 16.0);
    }
}

/// A 3×3 convolution on the colour channels, edges clamped, as GD's `imageconvolution`.
fn convolve(image: &mut RgbaImage, kernel: [[f32; 3]; 3], divisor: f32) {
    let source = image.clone();
    let (w, h) = (image.width() as i64, image.height() as i64);
    for y in 0..h {
        for x in 0..w {
            let mut sum = [0.0f32; 3];
            for (ky, row) in kernel.iter().enumerate() {
                for (kx, weight) in row.iter().enumerate() {
                    let sx = (x + kx as i64 - 1).clamp(0, w - 1) as u32;
                    let sy = (y + ky as i64 - 1).clamp(0, h - 1) as u32;
                    let p = source.get_pixel(sx, sy);
                    for c in 0..3 {
                        sum[c] += f32::from(p.0[c]) * weight;
                    }
                }
            }
            let target = image.get_pixel_mut(x as u32, y as u32);
            for c in 0..3 {
                target.0[c] = (sum[c] / divisor).clamp(0.0, 255.0) as u8;
            }
        }
    }
}

#[cfg(test)]
#[path = "render_tests.rs"]
mod tests;
