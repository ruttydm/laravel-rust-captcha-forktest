use serde::Deserialize;

use super::*;

#[derive(Deserialize)]
struct FilterFixture {
    input: Pixels,
    cases: Vec<FilterCase>,
}

#[derive(Deserialize)]
struct Pixels {
    width: u32,
    height: u32,
    pixels: Vec<[u8; 3]>,
}

#[derive(Deserialize)]
struct FilterCase {
    #[serde(flatten)]
    filter: Filter,
    pixels: Vec<[u8; 3]>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "lowercase")]
enum Filter {
    Contrast { level: i32 },
    Sharpen { level: u32 },
    Blur { level: u32 },
    Invert,
    Resize { width: u32, height: u32 },
}

#[test]
fn filters_match_gd() {
    let fixture: FilterFixture =
        serde_json::from_str(include_str!("../../../conformance/fixtures/gd_filters.json")).unwrap();
    let mut input = RgbaImage::new(fixture.input.width, fixture.input.height);
    for (pixel, [r, g, b]) in input.pixels_mut().zip(fixture.input.pixels) {
        *pixel = Rgba([r, g, b, 255]);
    }
    let mut worst = 0;
    for case in fixture.cases {
        let mut output = input.clone();
        match case.filter {
            Filter::Contrast { level } => contrast(&mut output, level),
            Filter::Sharpen { level } => sharpen(&mut output, level),
            Filter::Blur { level } => blur(&mut output, level),
            Filter::Invert => invert(&mut output),
            Filter::Resize { width, height } => {
                output = resize_background(&input, width, height);
                assert_eq!(output.dimensions(), (width, height));
            }
        }
        assert_eq!(output.pixels().len(), case.pixels.len());
        let delta = output
            .pixels()
            .zip(case.pixels)
            .flat_map(|(actual, expected)| std::array::from_fn::<_, 3, _>(|i| actual[i].abs_diff(expected[i])))
            .max()
            .unwrap();
        println!("{:?}: max channel delta {delta}", case.filter);
        worst = worst.max(delta);
    }
    assert!(worst <= 1, "largest GD channel delta was {worst}");
}

#[cfg(feature = "bundled-assets")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GlyphFixture {
    font_file: String,
    width: u32,
    height: u32,
    left: i32,
    top: i32,
    size: u32,
    cases: Vec<GlyphCase>,
}

#[cfg(feature = "bundled-assets")]
#[derive(Deserialize)]
struct GlyphCase {
    text: String,
    angle: f32,
    bounds: [i32; 4],
}

#[cfg(feature = "bundled-assets")]
#[test]
fn glyphs_match_gd_bounds() {
    let fixture: GlyphFixture =
        serde_json::from_str(include_str!("../../../conformance/fixtures/gd_glyphs.json")).unwrap();
    let font_data = crate::assets::BUNDLED_FONTS
        .iter()
        .find(|(name, _)| *name == fixture.font_file)
        .unwrap()
        .1;
    let font = FontArc::try_from_slice(font_data).unwrap();
    let white = Rgba([255; 4]);
    let black = Rgba([0, 0, 0, 255]);
    let mut worst = 0;
    for case in fixture.cases {
        let mut image = RgbaImage::from_pixel(fixture.width, fixture.height, white);
        draw_unit(
            &mut image,
            &case.text,
            &font,
            fixture.size,
            black,
            case.angle,
            fixture.left,
            fixture.top,
        );
        let bounds = image.enumerate_pixels().filter(|(_, _, pixel)| pixel[0] < 128).fold(
            [i32::MAX, i32::MAX, -1, -1],
            |[left, top, right, bottom], (x, y, _)| {
                let (x, y) = (x as i32, y as i32);
                [left.min(x), top.min(y), right.max(x), bottom.max(y)]
            },
        );
        assert!(
            bounds[0] <= bounds[2] && bounds[1] <= bounds[3],
            "no ink for {}",
            case.text
        );
        let deltas = std::array::from_fn::<_, 4, _>(|i| bounds[i] - case.bounds[i]);
        println!(
            "{} at {}°: PHP {:?}, Rust {bounds:?}, deltas {deltas:?}",
            case.text, case.angle, case.bounds
        );
        worst = worst.max(deltas.into_iter().map(i32::abs).max().unwrap());
    }
    assert!(worst <= 3, "largest GD glyph-bound delta was {worst} px");
}

#[test]
fn layout_uses_drawn_length_for_spacing_and_profile_length_for_top() {
    let profile = Profile::default().length(5u32).size(120, 36);
    assert_eq!(text_position(&profile, 1, 5), (27, 7));
    assert_eq!(text_position(&profile, 7, 9), (94, 7));
    let profile = profile.text_left_padding(8u32).margin_top(11u32);
    assert_eq!(text_position(&profile, 0, 9), (8, 11));
    assert_eq!(text_position(&profile, 8, 9), (107, 11));
    let profile = profile.size(4, 36);
    assert_eq!(text_position(&profile, 8, 9), (4, 11));
}

#[test]
fn jpeg_quality_changes_quantization_and_png_round_trips() {
    let source = RgbaImage::from_pixel(8, 5, Rgba([41, 90, 177, 255]));
    let low = encode(&source, &Profile::default().quality(25)).unwrap();
    let high = encode(&source, &Profile::default().quality(100)).unwrap();
    assert_eq!(low.content_type, "image/jpeg");
    assert_eq!(high.content_type, "image/jpeg");
    assert!(luminance_quantization(&low.bytes).iter().all(|&entry| entry > 1));
    assert_eq!(luminance_quantization(&high.bytes), [1; 64]);

    let png = encode(&source, &Profile::default().format(ImageFormat::Png)).unwrap();
    assert_eq!(png.content_type, "image/png");
    assert_eq!(image::guess_format(&png.bytes).unwrap(), image::ImageFormat::Png);
    assert_eq!(image::load_from_memory(&png.bytes).unwrap().to_rgba8(), source);
}

fn luminance_quantization(jpeg: &[u8]) -> &[u8] {
    assert_eq!(&jpeg[..2], &[0xff, 0xd8]);
    let mut segment = &jpeg[2..];
    while segment.len() >= 4 {
        let size = usize::from(u16::from_be_bytes([segment[2], segment[3]]));
        assert_eq!(segment[0], 0xff);
        if segment[1] == 0xdb && segment[4] == 0 {
            return &segment[5..69];
        }
        assert_ne!(segment[1], 0xda, "luminance DQT must precede image data");
        segment = &segment[2 + size..];
    }
    panic!("no luminance DQT in encoded JPEG");
}

#[cfg(feature = "bundled-assets")]
#[test]
fn seeded_profile_images() {
    use std::path::Path;
    use std::sync::Arc;

    use crate::assets::{load_backgrounds, load_fonts};
    use crate::challenge::Answer;
    use crate::config::CaptchaConfig;

    let defaults = CaptchaConfig::php_defaults();
    let example = CaptchaConfig::from_php_json(include_str!(
        "../../../conformance/fixtures/php_configs/example-app.json"
    ))
    .unwrap();
    let assets = AssetSet {
        fonts: Arc::new(load_fonts(&defaults.fonts).unwrap()),
        backgrounds: Arc::new(load_backgrounds(&defaults.backgrounds).unwrap()),
    };
    let corpus = [
        ("default", "ab7fk3", 17),
        ("flat", "d2ej9p", 32),
        ("mini", "5ks", 45),
        ("inverse", "Yb6Md", 68),
        ("math", "t3jhs28b5", 72),
        ("contact", "m3fz9", 91),
    ];
    for (name, fixed, seed) in corpus {
        let config = if name == "contact" { &example } else { &defaults };
        let profile = config.profiles.get(name).unwrap();
        let answer = Answer::fixed(fixed);
        assert_eq!(answer.drawn.len(), profile.length as usize);
        let input = RenderInput {
            profile,
            drawn: &answer.drawn,
            assets: &assets,
            seed,
        };
        let actual = draw(&input).unwrap();
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(format!("{name}.png"));
        if std::env::var("CAPTCHA_UPDATE_GOLDEN").as_deref() == Ok("1") {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            actual.save(&path).unwrap();
        }
        let expected = image::open(&path)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
            .to_rgba8();
        assert_eq!(actual.dimensions(), (profile.width, profile.height));
        assert!(actual == expected, "pixels differ for {name}");
    }
}

#[test]
fn lines_use_width_and_antialias_along_the_minor_axis() {
    let black = Rgba([0, 0, 0, 255]);
    let white = Rgba([255; 4]);
    let mut image = RgbaImage::from_pixel(19, 9, black);
    thick_line(&mut image, (2, 0), (18, 8), 3, white);
    // Cross-section observed in GD at x=7 for a 1:2 slope and width 3.
    for (y, expected) in [(0, 0), (1, 127), (2, 191), (3, 191), (4, 128), (5, 0)] {
        assert!(image.get_pixel(7, y)[0].abs_diff(expected) <= 1);
    }
    let mut image = RgbaImage::from_pixel(19, 9, black);
    thick_line(&mut image, (80, 5), (1, 5), 2, white);
    for (y, expected) in [(3, black), (4, white), (5, white), (6, black)] {
        assert_eq!(*image.get_pixel(18, y), expected);
    }
}

#[cfg(feature = "bundled-assets")]
#[test]
fn background_replaces_fill_and_pipeline_applies_filters_in_order() {
    let font = FontArc::try_from_slice(crate::assets::BUNDLED_FONTS[0].1).unwrap();
    let background = RgbaImage::from_fn(3, 5, |x, y| Rgba([30 * x as u8, 41 * y as u8, 128, 255]));
    let assets = AssetSet {
        fonts: std::sync::Arc::new(vec![font]),
        backgrounds: std::sync::Arc::new(vec![background]),
    };
    let profile = Profile::default()
        .size(20, 16)
        .bg_color("#f07")
        .line_color("#4080c0")
        .contrast(100)
        .sharpen(6u32)
        .invert(true)
        .blur(2u32);
    let unfiltered = profile.clone().contrast(0).sharpen(0u32).invert(false).blur(0u32);
    let base = draw(&RenderInput {
        profile: &unfiltered,
        drawn: &[],
        assets: &assets,
        seed: 53,
    })
    .unwrap();
    let other_fill = unfiltered.bg_color("#000");
    assert_eq!(
        draw(&RenderInput {
            profile: &other_fill,
            drawn: &[],
            assets: &assets,
            seed: 53
        })
        .unwrap(),
        base,
    );

    let contrast_only = other_fill.contrast(profile.contrast);
    let mut expected = draw(&RenderInput {
        profile: &contrast_only,
        drawn: &[],
        assets: &assets,
        seed: 53,
    })
    .unwrap();
    // A solid line sample retains its mid-tone colour after background contrast.
    assert!(expected.pixels().any(|pixel| *pixel == Rgba([64, 128, 192, 255])));
    sharpen(&mut expected, profile.sharpen);
    invert(&mut expected);
    blur(&mut expected, profile.blur);
    assert_eq!(
        draw(&RenderInput {
            profile: &profile,
            drawn: &[],
            assets: &assets,
            seed: 53
        })
        .unwrap(),
        expected
    );
}
