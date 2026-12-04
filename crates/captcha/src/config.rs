//! Configuration: the `captcha` section, its profiles and their limits.
//!
//! The keys follow PHP's `config/captcha.php`. A profile starts from PHP's class defaults
//! ([`Profile::default`]) and overrides what it sets, as PHP's `configure()` does. The five shipped
//! profiles (`default`, `flat`, `mini`, `inverse`, `math`) have PHP's values.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use laravel::config::Section;
use serde_json::Value;

/// The characters answers are drawn from. Each entry is one drawn unit (usually one character).
///
/// PHP: `captcha.characters`, an array or a string. A string is split by Unicode characters here (PHP
/// splits it by bytes, which breaks multibyte alphabets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Characters(Vec<String>);

impl Characters {
    /// Characters from a list of units.
    pub fn new<I, S>(units: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(units.into_iter().map(Into::into).collect())
    }

    /// Characters from a string, one unit per Unicode character.
    #[must_use]
    pub fn from_chars(chars: &str) -> Self {
        Self(chars.chars().map(String::from).collect())
    }

    /// The units.
    #[must_use]
    pub fn units(&self) -> &[String] {
        &self.0
    }

    /// The upstream package's global alphabet: `A`–`Z`, `a`–`z` and `0`–`9`.
    #[must_use]
    pub fn upstream() -> Self {
        Self(
            ('A'..='Z')
                .chain('a'..='z')
                .chain('0'..='9')
                .map(String::from)
                .collect(),
        )
    }
}

impl Default for Characters {
    fn default() -> Self {
        Self::upstream()
    }
}

impl<S: Into<String>, const N: usize> From<[S; N]> for Characters {
    fn from(units: [S; N]) -> Self {
        Self::new(units)
    }
}

impl From<&str> for Characters {
    fn from(chars: &str) -> Self {
        Self::from_chars(chars)
    }
}

/// How many answers a challenge accepts before it is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempts {
    /// At most this many checks; the default is 1, as upstream PHP.
    Limited(u32),
    /// Until a correct answer, as a common fork of the PHP package does. The failure limit per client
    /// still applies.
    Unlimited,
}

impl Default for Attempts {
    fn default() -> Self {
        Self::Limited(1)
    }
}

/// The image format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageFormat {
    /// JPEG at the profile's `quality`, as PHP (which ignores `quality` and always uses 75).
    #[default]
    Jpeg,
    /// Lossless PNG.
    Png,
}

/// Where fonts or backgrounds come from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Assets {
    /// The PHP package's files, embedded with the `bundled-assets` feature.
    #[default]
    Bundled,
    /// Every file in a folder, read once at boot.
    Directory(PathBuf),
    /// These files, read once at boot.
    Files(Vec<PathBuf>),
}

/// One profile: how a challenge looks and how it may be answered. PHP: one named array in
/// `config/captcha.php`.
///
/// [`Profile::default`] is PHP's class defaults, which a profile starts from.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Profile {
    /// Characters in the answer (`length`). 1 to 32.
    pub length: u32,
    /// Image width in pixels (`width`). 1 to 1000.
    pub width: u32,
    /// Image height in pixels (`height`). 16 to 400.
    pub height: u32,
    /// JPEG quality (`quality`), 1 to 100. Honoured, unlike PHP.
    pub quality: u8,
    /// A sum such as `12 + 7 = ` instead of characters (`math`).
    pub math: bool,
    /// How long the challenge can be answered (`expire`, seconds). `None` means no deadline; the
    /// challenge is still kept at most [`retention`](Self::retention).
    pub expire: Option<Duration>,
    /// Noise lines: `lines + 1` are drawn, as in PHP (`lines`). 0 to 100.
    pub lines: u32,
    /// Line width in pixels (`lineWidth`). 1 to 20.
    pub line_width: u32,
    /// Line colour (`lineColor`): hex, with or without `#`.
    pub line_color: String,
    /// Each character is rotated within ±`angle` degrees (`angle`). 0 to 180.
    pub angle: u32,
    /// Draw on a random background image (`bgImage`).
    pub bg_image: bool,
    /// Background colour when `bg_image` is off (`bgColor`).
    pub bg_color: String,
    /// Contrast, −100 to 100 (`contrast`).
    pub contrast: i32,
    /// Sharpen, 0 to 100 (`sharpen`).
    pub sharpen: u32,
    /// Blur passes, 0 to 10 (`blur`; PHP allows up to 100).
    pub blur: u32,
    /// Invert the colours (`invert`).
    pub invert: bool,
    /// Compare case-sensitively (`sensitive`).
    pub sensitive: bool,
    /// Character colours to pick from; empty means any colour (`fontColors`).
    pub font_colors: Vec<String>,
    /// Left padding in pixels (`textLeftPadding`).
    pub text_left_padding: u32,
    /// Top margin in pixels; 0 means `height / length` (`marginTop`).
    pub margin_top: u32,
    /// This profile's characters, instead of the global ones (PHP: a profile key `characters`).
    pub characters: Option<Characters>,
    /// This profile's fonts, instead of the global ones (PHP: a profile key `fonts`).
    pub fonts: Option<Assets>,
    /// This profile's backgrounds, instead of the global ones (PHP: a profile key `backgrounds`).
    pub backgrounds: Option<Assets>,
    /// How many answers a challenge accepts. New; PHP accepts one.
    pub attempts: Attempts,
    /// How long a challenge without a deadline is kept. New.
    pub retention: Duration,
    /// The image format. New.
    pub format: ImageFormat,
}

impl Default for Profile {
    /// PHP's class defaults (`Mews\Captcha\Captcha`'s properties).
    fn default() -> Self {
        Self {
            length: 5,
            width: 120,
            height: 36,
            quality: 90,
            math: false,
            expire: Some(Duration::from_secs(60)),
            lines: 3,
            line_width: 2,
            line_color: "ff00ff".into(),
            angle: 15,
            bg_image: true,
            bg_color: "#ffffff".into(),
            contrast: 0,
            sharpen: 0,
            blur: 0,
            invert: false,
            sensitive: false,
            font_colors: Vec::new(),
            text_left_padding: 4,
            margin_top: 0,
            characters: None,
            fonts: None,
            backgrounds: None,
            attempts: Attempts::default(),
            retention: Duration::from_secs(24 * 60 * 60),
            format: ImageFormat::default(),
        }
    }
}

macro_rules! setters {
    ($($(#[$doc:meta])* $name:ident: $ty:ty),* $(,)?) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub fn $name(mut self, $name: impl Into<$ty>) -> Self {
                self.$name = $name.into();
                self
            }
        )*
    };
}

impl Profile {
    setters! {
        /// Sets `length`.
        length: u32,
        /// Sets `width`.
        width: u32,
        /// Sets `height`.
        height: u32,
        /// Sets `quality`.
        quality: u8,
        /// Sets `math`.
        math: bool,
        /// Sets `expire`; `None` for no deadline.
        expire: Option<Duration>,
        /// Sets `lines`.
        lines: u32,
        /// Sets `lineWidth`.
        line_width: u32,
        /// Sets `lineColor`.
        line_color: String,
        /// Sets `angle`.
        angle: u32,
        /// Sets `bgImage`.
        bg_image: bool,
        /// Sets `bgColor`.
        bg_color: String,
        /// Sets `contrast`.
        contrast: i32,
        /// Sets `sharpen`.
        sharpen: u32,
        /// Sets `blur`.
        blur: u32,
        /// Sets `invert`.
        invert: bool,
        /// Sets `sensitive`.
        sensitive: bool,
        /// Sets `textLeftPadding`.
        text_left_padding: u32,
        /// Sets `marginTop`.
        margin_top: u32,
        /// Sets the attempt policy.
        attempts: Attempts,
        /// Sets how long a challenge without a deadline is kept.
        retention: Duration,
        /// Sets the image format.
        format: ImageFormat,
    }

    /// Sets `width` and `height`.
    #[must_use]
    pub fn size(self, width: u32, height: u32) -> Self {
        self.width(width).height(height)
    }

    /// Sets `fontColors`.
    #[must_use]
    pub fn font_colors<I, S>(mut self, colors: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.font_colors = colors.into_iter().map(Into::into).collect();
        self
    }

    /// Sets this profile's characters.
    #[must_use]
    pub fn characters(mut self, characters: impl Into<Characters>) -> Self {
        self.characters = Some(characters.into());
        self
    }

    /// Sets this profile's fonts.
    #[must_use]
    pub fn fonts(mut self, fonts: Assets) -> Self {
        self.fonts = Some(fonts);
        self
    }

    /// Sets this profile's backgrounds.
    #[must_use]
    pub fn backgrounds(mut self, backgrounds: Assets) -> Self {
        self.backgrounds = Some(backgrounds);
        self
    }

    /// How long a new challenge of this profile lives: `expire`, or `retention` without a deadline.
    #[must_use]
    pub fn lifetime(&self) -> Duration {
        self.expire.unwrap_or(self.retention)
    }

    /// Checks the limits shared with the Go port.
    ///
    /// # Errors
    ///
    /// Names the first key out of range.
    pub fn validate(&self, name: &str) -> Result<(), ConfigError> {
        let err = |key: &str, range: &str| {
            Err(ConfigError(format!(
                "captcha profile `{name}`: `{key}` must be {range}"
            )))
        };
        if !(1..=32).contains(&self.length) {
            return err("length", "1 to 32");
        }
        if !(1..=1000).contains(&self.width) {
            return err("width", "1 to 1000");
        }
        if !(16..=400).contains(&self.height) {
            return err("height", "16 to 400");
        }
        if !(1..=100).contains(&self.quality) {
            return err("quality", "1 to 100");
        }
        if self.lines > 100 {
            return err("lines", "0 to 100");
        }
        if !(1..=20).contains(&self.line_width) {
            return err("lineWidth", "1 to 20");
        }
        if self.angle > 180 {
            return err("angle", "0 to 180");
        }
        if !(-100..=100).contains(&self.contrast) {
            return err("contrast", "-100 to 100");
        }
        if self.sharpen > 100 {
            return err("sharpen", "0 to 100");
        }
        if self.blur > 10 {
            return err("blur", "0 to 10");
        }
        if self.expire.is_some_and(|expire| expire < Duration::from_secs(1)) {
            return err("expire", "at least 1 second, or none");
        }
        if self.retention < Duration::from_secs(1) {
            return err("retention", "at least 1 second");
        }
        if self.attempts == Attempts::Limited(0) {
            return err("attempts", "at least 1");
        }
        if let Some(characters) = &self.characters {
            validate_characters(characters, &format!("captcha profile `{name}`: `characters`"))?;
        }
        for color in std::iter::once(&self.line_color)
            .chain([&self.bg_color])
            .chain(&self.font_colors)
        {
            if crate::color::parse(color).is_none() {
                return Err(ConfigError(format!(
                    "captcha profile `{name}`: `{color}` isn't a colour"
                )));
            }
        }
        Ok(())
    }
}

fn validate_characters(characters: &Characters, what: &str) -> Result<(), ConfigError> {
    let units = characters.units();
    if units.is_empty() || units.len() > 256 {
        return Err(ConfigError(format!("{what} must have 1 to 256 entries")));
    }
    if units.iter().any(|unit| unit.contains('\u{fffd}')) {
        return Err(ConfigError(format!(
            "{what} must not contain the UTF-8 replacement character U+FFFD"
        )));
    }
    if units.iter().any(|unit| unit.is_empty() || unit.len() > 16) {
        return Err(ConfigError(format!(
            "{what} must not have empty entries or entries over 16 bytes"
        )));
    }
    Ok(())
}

/// The captcha configuration is invalid.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub(crate) String);

/// The named profiles.
#[derive(Debug, Clone, PartialEq)]
pub struct Profiles(BTreeMap<String, Profile>);

impl Profiles {
    /// No profiles.
    #[must_use]
    pub fn empty() -> Self {
        Self(BTreeMap::new())
    }

    /// The profile with this name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Profile> {
        self.0.get(name)
    }

    /// Adds or replaces a profile.
    pub fn insert(&mut self, name: impl Into<String>, profile: Profile) {
        self.0.insert(name.into(), profile);
    }

    /// The profiles by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Profile)> {
        self.0.iter().map(|(name, profile)| (name.as_str(), profile))
    }
}

impl Default for Profiles {
    /// The five profiles PHP ships, with PHP's values.
    fn default() -> Self {
        let base = Profile::default();
        let mut profiles = Self::empty();
        profiles.insert(
            "default",
            base.clone()
                .length(6u32)
                .size(345, 65)
                .quality(90)
                .expire(Some(Duration::from_secs(60))),
        );
        profiles.insert(
            "flat",
            base.clone()
                .length(6u32)
                .font_colors([
                    "#2c3e50", "#c0392b", "#16a085", "#c0392b", "#8e44ad", "#303f9f", "#f57c00", "#795548",
                ])
                .size(345, 65)
                .quality(100)
                .lines(6u32)
                .bg_image(true)
                .bg_color("#28faef")
                .contrast(0),
        );
        profiles.insert("mini", base.clone().length(3u32).size(60, 32));
        profiles.insert(
            "inverse",
            base.clone()
                .length(5u32)
                .size(120, 36)
                .quality(90)
                .sensitive(true)
                .angle(12u32)
                .sharpen(10u32)
                .blur(2u32)
                .invert(false)
                .contrast(-5),
        );
        profiles.insert("math", base.length(9u32).size(120, 36).quality(90));
        profiles
    }
}

/// The `captcha` configuration section.
///
/// PHP: `config/captcha.php`. The environment sets `CAPTCHA_DISABLE`, `CAPTCHA_STORE` and the limits;
/// everything else is set in code through `with_config`:
///
/// ```
/// use laravel_rust_captcha::{CaptchaConfig, Profile};
///
/// let mut config = CaptchaConfig::default();
/// config.profile("contact", Profile::default().length(5u32).size(180, 54));
/// ```
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct CaptchaConfig {
    /// Turns the captcha off: no routes, and the rules pass (`CAPTCHA_DISABLE`). PHP: `disable`.
    #[env("CAPTCHA_DISABLE", default = false)]
    pub disable: bool,
    /// The cache store that holds challenges (`CAPTCHA_STORE`); the default store when unset. It must be
    /// shared between processes in production. For database stores, use a writer-only connection.
    /// Enable the crate's `database` feature to validate this at boot. SQLite needs its own file
    /// separate from the application's database.
    #[env("CAPTCHA_STORE")]
    pub store: Option<String>,
    /// The URL prefix of both routes (`CAPTCHA_PATH`, default `captcha`).
    #[env("CAPTCHA_PATH", default = "captcha")]
    pub path: String,
    /// Image requests per minute per client, for both routes (`CAPTCHA_THROTTLE`, default 30).
    #[env("CAPTCHA_THROTTLE", default = 30)]
    pub throttle_per_minute: u32,
    /// Wrong answers per minute per client and profile (`CAPTCHA_FAILURE_LIMIT`, default 10).
    #[env("CAPTCHA_FAILURE_LIMIT", default = 10)]
    pub failure_limit_per_minute: u32,
    /// Images drawn at once; 0 means the number of CPUs (`CAPTCHA_MAX_RENDERS`).
    #[env("CAPTCHA_MAX_RENDERS", default = 0)]
    pub max_renders: usize,
    /// The app runs as one process, so a process-local store is acceptable in production
    /// (`CAPTCHA_SINGLE_PROCESS`).
    #[env("CAPTCHA_SINGLE_PROCESS", default = false)]
    pub single_process: bool,
    /// The form field that carries a keyed challenge's id (`CAPTCHA_KEY_FIELD`, default `captcha_key`).
    #[env("CAPTCHA_KEY_FIELD", default = "captcha_key")]
    pub key_field: String,
    /// The global characters. PHP: `characters`.
    pub characters: Characters,
    /// The global fonts. PHP: `fontsDirectory`.
    pub fonts: Assets,
    /// The global backgrounds. PHP: `bgsDirectory`.
    pub backgrounds: Assets,
    /// The named profiles; PHP's five by default.
    pub profiles: Profiles,
}

impl CaptchaConfig {
    /// PHP's shipped config: the upstream alphabet and the five profiles.
    #[must_use]
    pub fn php_defaults() -> Self {
        Self::default()
    }

    /// Adds or replaces a profile.
    pub fn profile(&mut self, name: impl Into<String>, profile: Profile) -> &mut Self {
        self.profiles.insert(name, profile);
        self
    }

    /// The characters a profile draws from: its own, or the global ones.
    #[must_use]
    pub fn characters_for<'a>(&'a self, profile: &'a Profile) -> &'a Characters {
        profile.characters.as_ref().unwrap_or(&self.characters)
    }

    /// Checks every profile and the global settings.
    ///
    /// # Errors
    ///
    /// Names the first invalid setting.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_characters(&self.characters, "`captcha.characters`")?;
        if self.path.trim_matches('/').is_empty() || self.path.contains(['{', '}', '?', '#']) {
            return Err(ConfigError("`captcha.path` must be a plain, non-empty path".into()));
        }
        if self.throttle_per_minute == 0 || self.failure_limit_per_minute == 0 {
            return Err(ConfigError("the captcha's limits per minute must be positive".into()));
        }
        if self.key_field.is_empty() {
            return Err(ConfigError("`captcha.key_field` must not be empty".into()));
        }
        if self.profiles.get("default").is_none() {
            return Err(ConfigError("the captcha needs a `default` profile".into()));
        }
        for (name, profile) in self.profiles.iter() {
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                return Err(ConfigError(format!(
                    "captcha profile `{name}`: names use letters, digits, `-` and `_`"
                )));
            }
            if u32::try_from(name.len()).is_err() {
                return Err(ConfigError(
                    "a captcha profile name is too long for the verifier".into(),
                ));
            }
            profile.validate(name)?;
        }
        Ok(())
    }

    /// Reads a JSON export of PHP's `config/captcha.php` (for example `json_encode(config('captcha'))`),
    /// with PHP's key names.
    ///
    /// Integers in `characters` become their decimal strings, keeping order and duplicates. Paths into
    /// `vendor/mews/captcha/assets` become the bundled assets. `driver` and `encrypt` are accepted and
    /// ignored. Any other unknown key is an error.
    ///
    /// # Errors
    ///
    /// The JSON doesn't parse, a key is unknown, or a value has the wrong type.
    pub fn from_php_json(json: &str) -> Result<Self, ConfigError> {
        let value: Value =
            serde_json::from_str(json).map_err(|error| ConfigError(format!("captcha config JSON: {error}")))?;
        let Value::Object(map) = value else {
            return Err(ConfigError("captcha config JSON must be an object".into()));
        };
        let mut config = Self {
            profiles: Profiles::empty(),
            ..Self::default()
        };
        for (key, value) in map {
            match key.as_str() {
                "disable" => config.disable = php_bool(&value, "disable")?,
                "characters" => config.characters = php_characters(&value, "characters")?,
                "fontsDirectory" => config.fonts = php_assets(&value, "fontsDirectory")?,
                "bgsDirectory" => config.backgrounds = php_assets(&value, "bgsDirectory")?,
                "driver" => {}
                _ => {
                    let Value::Object(profile) = value else {
                        return Err(ConfigError(format!("captcha config: unknown key `{key}`")));
                    };
                    config.profiles.insert(key.clone(), php_profile(&key, &profile)?);
                }
            }
        }
        Ok(config)
    }
}

fn php_bool(value: &Value, key: &str) -> Result<bool, ConfigError> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Number(n) => Ok(n.as_f64() != Some(0.0)),
        Value::String(s) => Ok(!matches!(s.as_str(), "" | "0" | "false")),
        Value::Null => Ok(false),
        _ => Err(ConfigError(format!("captcha config: `{key}` must be a boolean"))),
    }
}

fn php_u32(value: &Value, key: &str) -> Result<u32, ConfigError> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| ConfigError(format!("captcha config: `{key}` must be a non-negative integer")))
}

fn php_i32(value: &Value, key: &str) -> Result<i32, ConfigError> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| ConfigError(format!("captcha config: `{key}` must be an integer")))
}

fn php_string(value: &Value, key: &str) -> Result<String, ConfigError> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        _ => Err(ConfigError(format!("captcha config: `{key}` must be a string"))),
    }
}

fn php_characters(value: &Value, key: &str) -> Result<Characters, ConfigError> {
    match value {
        Value::String(s) => Ok(Characters::from_chars(s)),
        Value::Array(items) => items
            .iter()
            .map(|item| php_string(item, key))
            .collect::<Result<Vec<_>, _>>()
            .map(Characters),
        _ => Err(ConfigError(format!(
            "captcha config: `{key}` must be a string or a list"
        ))),
    }
}

fn php_assets(value: &Value, key: &str) -> Result<Assets, ConfigError> {
    let path = php_string(value, key)?;
    let normalized = path.replace('\\', "/");
    if normalized.contains("vendor/mews/captcha/assets/") || normalized.ends_with("vendor/mews/captcha/assets") {
        return Ok(Assets::Bundled);
    }
    Ok(Assets::Directory(path.into()))
}

fn php_asset_list(value: &Value, key: &str) -> Result<Assets, ConfigError> {
    let Value::Array(items) = value else {
        return Err(ConfigError(format!("captcha config: `{key}` must be a list of paths")));
    };
    Ok(Assets::Files(
        items
            .iter()
            .map(|item| php_string(item, key).map(PathBuf::from))
            .collect::<Result<_, _>>()?,
    ))
}

fn php_profile(name: &str, map: &serde_json::Map<String, Value>) -> Result<Profile, ConfigError> {
    let mut profile = Profile::default();
    for (key, value) in map {
        let k = format!("{name}.{key}");
        match key.as_str() {
            "length" => profile.length = php_u32(value, &k)?,
            "width" => profile.width = php_u32(value, &k)?,
            "height" => profile.height = php_u32(value, &k)?,
            "quality" => profile.quality = u8::try_from(php_u32(value, &k)?).unwrap_or(u8::MAX),
            "math" => profile.math = php_bool(value, &k)?,
            "expire" => profile.expire = Some(Duration::from_secs(u64::from(php_u32(value, &k)?))),
            "encrypt" => {}
            "lines" => profile.lines = php_u32(value, &k)?,
            "lineWidth" => profile.line_width = php_u32(value, &k)?,
            "lineColor" => profile.line_color = php_string(value, &k)?,
            "angle" => profile.angle = php_u32(value, &k)?,
            "bgImage" => profile.bg_image = php_bool(value, &k)?,
            "bgColor" => profile.bg_color = php_string(value, &k)?,
            "contrast" => profile.contrast = php_i32(value, &k)?,
            "sharpen" => profile.sharpen = php_u32(value, &k)?,
            "blur" => profile.blur = php_u32(value, &k)?,
            "invert" => profile.invert = php_bool(value, &k)?,
            "sensitive" => profile.sensitive = php_bool(value, &k)?,
            "fontColors" => {
                let Value::Array(items) = value else {
                    return Err(ConfigError(format!("captcha config: `{k}` must be a list")));
                };
                profile.font_colors = items
                    .iter()
                    .map(|item| php_string(item, &k))
                    .collect::<Result<_, _>>()?;
            }
            "textLeftPadding" => profile.text_left_padding = php_u32(value, &k)?,
            "marginTop" => profile.margin_top = php_u32(value, &k)?,
            "characters" => profile.characters = Some(php_characters(value, &k)?),
            "fonts" => profile.fonts = Some(php_asset_list(value, &k)?),
            "backgrounds" => profile.backgrounds = Some(php_asset_list(value, &k)?),
            // PHP lists the files before configure() runs, so in a profile these do nothing. Same here;
            // a profile sets its own files with `fonts` and `backgrounds`.
            "fontsDirectory" | "bgsDirectory" => {
                tracing::warn!(key = %k, "ignored, as in PHP: set the profile's `fonts` or `backgrounds` instead");
            }
            _ => return Err(ConfigError(format!("captcha config: unknown key `{k}`"))),
        }
    }
    Ok(profile)
}
