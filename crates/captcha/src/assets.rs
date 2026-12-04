//! Fonts and backgrounds, loaded once at boot.

use std::path::Path;
use std::sync::Arc;

use ab_glyph::FontArc;
use image::RgbaImage;

use crate::config::{Assets, ConfigError};

/// Larger asset files are refused, so a misconfigured folder can't exhaust memory at boot.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Decoded fonts and backgrounds.
#[derive(Clone)]
pub struct AssetSet {
    /// The fonts; one is picked per character.
    pub fonts: Arc<Vec<FontArc>>,
    /// The backgrounds; one is picked per image.
    pub backgrounds: Arc<Vec<RgbaImage>>,
}

impl std::fmt::Debug for AssetSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssetSet")
            .field("fonts", &self.fonts.len())
            .field("backgrounds", &self.backgrounds.len())
            .finish()
    }
}

#[cfg(feature = "bundled-assets")]
macro_rules! bundled {
    ($dir:literal: $($file:literal),* $(,)?) => {
        &[$(($file, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/", $dir, "/", $file)).as_slice())),*]
    };
}

/// The PHP package's fonts, embedded.
#[cfg(feature = "bundled-assets")]
pub const BUNDLED_FONTS: &[(&str, &[u8])] = bundled!("fonts":
    "ABeeZee_regular.ttf", "Asap_700.ttf", "Khand_500.ttf", "Open_Sans_regular.ttf", "Roboto_regular.ttf", "Ubuntu_regular.ttf",
);

/// The PHP package's backgrounds, embedded.
#[cfg(feature = "bundled-assets")]
pub const BUNDLED_BACKGROUNDS: &[(&str, &[u8])] = bundled!("backgrounds":
    "01.png", "02.png", "03.png", "04.png", "05.png", "06.png", "07.png", "08.png", "09.png", "10.png", "11.png", "12.png",
);

fn files(
    source: &Assets,
    what: &str,
    bundled: fn() -> Result<Vec<(String, Vec<u8>)>, ConfigError>,
) -> Result<Vec<(String, Vec<u8>)>, ConfigError> {
    let read = |path: &Path| -> Result<(String, Vec<u8>), ConfigError> {
        let size = std::fs::metadata(path)
            .map_err(|e| ConfigError(format!("captcha {what} `{}`: {e}", path.display())))?
            .len();
        if size > MAX_FILE_BYTES {
            return Err(ConfigError(format!("captcha {what} `{}` is over 8 MB", path.display())));
        }
        let bytes =
            std::fs::read(path).map_err(|e| ConfigError(format!("captcha {what} `{}`: {e}", path.display())))?;
        Ok((path.display().to_string(), bytes))
    };
    match source {
        Assets::Bundled => bundled(),
        Assets::Files(paths) => paths.iter().map(|path| read(path)).collect(),
        Assets::Directory(dir) => {
            let mut paths: Vec<_> = std::fs::read_dir(dir)
                .map_err(|e| ConfigError(format!("captcha {what} folder `{}`: {e}", dir.display())))?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect();
            paths.sort();
            paths.iter().map(|path| read(path)).collect()
        }
    }
}

#[cfg(feature = "bundled-assets")]
fn bundled_fonts() -> Result<Vec<(String, Vec<u8>)>, ConfigError> {
    Ok(BUNDLED_FONTS
        .iter()
        .map(|(name, bytes)| ((*name).to_owned(), bytes.to_vec()))
        .collect())
}

#[cfg(feature = "bundled-assets")]
fn bundled_backgrounds() -> Result<Vec<(String, Vec<u8>)>, ConfigError> {
    Ok(BUNDLED_BACKGROUNDS
        .iter()
        .map(|(name, bytes)| ((*name).to_owned(), bytes.to_vec()))
        .collect())
}

#[cfg(not(feature = "bundled-assets"))]
fn bundled_fonts() -> Result<Vec<(String, Vec<u8>)>, ConfigError> {
    Err(ConfigError(
        "the captcha has no fonts: enable the `bundled-assets` feature or set `fonts`".into(),
    ))
}

#[cfg(not(feature = "bundled-assets"))]
fn bundled_backgrounds() -> Result<Vec<(String, Vec<u8>)>, ConfigError> {
    Ok(Vec::new())
}

/// Loads and decodes fonts. Files that aren't fonts (such as licence texts) are skipped in a folder.
///
/// # Errors
///
/// A file can't be read, or no font was found.
pub fn load_fonts(source: &Assets) -> Result<Vec<FontArc>, ConfigError> {
    let fonts: Vec<FontArc> = files(source, "font", bundled_fonts)?
        .into_iter()
        .filter_map(|(name, bytes)| match FontArc::try_from_vec(bytes) {
            Ok(font) => Some(font),
            Err(_) => {
                if matches!(source, Assets::Files(_)) {
                    tracing::warn!(file = %name, "not a font; skipped");
                }
                None
            }
        })
        .collect();
    if fonts.is_empty() {
        return Err(ConfigError("the captcha has no usable fonts".into()));
    }
    Ok(fonts)
}

/// Loads and decodes backgrounds. Files that aren't images are skipped in a folder.
///
/// # Errors
///
/// A file can't be read.
pub fn load_backgrounds(source: &Assets) -> Result<Vec<RgbaImage>, ConfigError> {
    Ok(files(source, "background", bundled_backgrounds)?
        .into_iter()
        .filter_map(|(name, bytes)| match image::load_from_memory(&bytes) {
            Ok(image) if image.width() <= 4096 && image.height() <= 4096 => Some(image.to_rgba8()),
            Ok(_) => {
                tracing::warn!(file = %name, "background over 4096 pixels; skipped");
                None
            }
            Err(_) => None,
        })
        .collect())
}
