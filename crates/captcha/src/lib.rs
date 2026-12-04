//! Self-hosted image captcha for [Laravel for Rust](https://github.com/laravel/rust-framework), based on
//! the PHP package [mews/captcha](https://github.com/mewebstudio/captcha) (MIT). Community package, not
//! affiliated with Laravel.
//!
//! It covers what mews/captcha does (profiles, the image and JSON routes, session and keyed checks, math
//! captchas, every drawing option, the helpers and the rules) and fixes its weak points: an opaque id per
//! challenge, at most one pass per challenge even under concurrency, nothing secret on the client, an
//! HMAC instead of bcrypt per image, escaped HTML, and limits on image generation.
//!
//! ```
//! use laravel::Application;
//! use laravel_rust_captcha::{CaptchaConfig, CaptchaServiceProvider, Profile};
//!
//! let _builder = Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(CaptchaServiceProvider::new());
//!     })
//!     .with_config(|config, _| {
//!         config.section_mut::<CaptchaConfig>().profile("contact", Profile::default().length(5u32).size(180, 54));
//!     });
//! ```
//!
//! # Database cache stores
//!
//! Enable `database` when the application already enables a database driver through `laravel-rust`.
//! In production, the feature requires a writer-only cache connection and rejects the application's
//! default SQLite connection. See [Laravel's database cache replica reads](https://github.com/laravel/rust-framework/issues/847).
//! Enable `database-sqlite` to turn on these checks and Laravel's SQLite driver together. Laravel 0.2
//! requires at least one driver when its database feature is enabled. See [Laravel's driverless database build](https://github.com/laravel/rust-framework/issues/846).

mod assets;
mod challenge;
mod color;
mod config;
mod html;
mod http;
mod manager;
mod provider;
mod render;
mod rule;
mod store;
pub mod testing;
mod verifier;
#[cfg(feature = "minijinja")]
mod views;

use std::net::IpAddr;

pub use crate::assets::AssetSet;
pub use crate::challenge::{Error, Verdict};
pub use crate::config::{Assets, Attempts, CaptchaConfig, Characters, ConfigError, ImageFormat, Profile, Profiles};
pub use crate::http::{api, image};
pub use crate::manager::{CaptchaManager, Challenge, IssuedImage};
pub use crate::provider::CaptchaServiceProvider;
pub use crate::render::{DefaultRenderer, Image, RenderInput, Renderer, draw, encode};
pub use crate::rule::Captcha;
pub use crate::verifier::{LABEL as VERIFIER_LABEL, MAX_INPUT_BYTES, normalize};

use laravel::http::Request;
use laravel::session::Session;

/// The image URL for a profile. PHP: `captcha_src($config)`.
#[must_use]
pub fn src(profile: &str) -> String {
    let config = laravel::config().section::<CaptchaConfig>().clone();
    let path = config.path.trim_matches('/').to_owned();
    format!(
        "{}?{}",
        laravel::url::to(&format!("/{path}/{profile}")),
        laravel::str::random(8)
    )
}

/// An escaped `<img>` tag for a profile's image. PHP: `captcha_img($config, $attrs)`.
#[must_use]
pub fn img<'a, I>(profile: &str, attrs: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    html::img_tag(&src(profile), attrs)
}

/// Issues a keyed challenge for a handler to pass to a view or an Inertia page. PHP:
/// `Captcha::create($config, true)`.
///
/// # Errors
///
/// Unknown profile, too many images from this client, a busy renderer, or a store failure.
pub async fn issue(request: &Request, profile: &str) -> laravel::Result<Challenge> {
    laravel::resolve::<CaptchaManager>()
        .await?
        .issue(request.ip(), profile)
        .await
        .map_err(Error::into_http)
}

/// Checks an answer against the session's current challenge for `profile`. PHP: `captcha_check($value)`.
///
/// # Errors
///
/// The request has no session, or the store failed (the check fails closed).
pub async fn check(request: &Request, profile: &str, value: &str) -> laravel::Result<Verdict> {
    let session: &Session = request.session().map_err(|_| Error::NoSession.into_http())?;
    laravel::resolve::<CaptchaManager>()
        .await?
        .check(session, request.ip(), profile, value)
        .await
        .map_err(Error::into_http)
}

/// Checks an answer against a keyed challenge. PHP: `captcha_api_check($value, $key, $config)`.
///
/// # Errors
///
/// The store failed (the check fails closed).
pub async fn check_keyed(client: IpAddr, key: &str, profile: &str, value: &str) -> laravel::Result<Verdict> {
    laravel::resolve::<CaptchaManager>()
        .await?
        .check_keyed(client, key, profile, value)
        .await
        .map_err(Error::into_http)
}
