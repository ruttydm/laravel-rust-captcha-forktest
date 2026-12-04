//! The `CaptchaManager` service: issues challenges, checks answers and builds URLs and tags.
//!
//! PHP: the `Mews\Captcha\Captcha` class behind the `Captcha` facade and the `captcha_*` helpers.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::assets::{self, AssetSet};
use crate::challenge::{self, Answer, Error, Mode, Record, Verdict};
use crate::config::{Attempts, CaptchaConfig, Profile};
use crate::render::{Image, RenderInput, Renderer};
use crate::store::{ChallengeStore, encode_hex, now_ms};
use crate::verifier::{self, Keys};

/// How long a request waits for a free renderer before it gets a 503.
const RENDER_WAIT: Duration = Duration::from_secs(1);

/// The session key that marks a session's current challenge for a profile.
fn marker(profile: &str) -> String {
    format!("_captcha.{profile}")
}

/// A keyed challenge, ready to send to a client: the JSON route's body, an Inertia prop, or the input of
/// MiniJinja's `captcha_field`.
///
/// PHP: the array `Captcha::create($config, true)` returns, where `key` was the bcrypt hash of the answer.
/// Here `key` is an opaque random id.
#[derive(Debug, Clone, Serialize)]
pub struct Challenge {
    /// Whether the answer is case-sensitive.
    pub sensitive: bool,
    /// The challenge id, posted back in the key field.
    pub key: String,
    /// The image as a data URI.
    pub img: String,
}

/// An issued image for the session route.
#[derive(Debug, Clone)]
pub struct IssuedImage {
    /// The encoded image.
    pub image: Image,
}

/// The captcha service. Resolve it with `Inject<CaptchaManager>` or `laravel::resolve`.
pub struct CaptchaManager {
    config: CaptchaConfig,
    keys: Keys,
    store: ChallengeStore,
    renderer: Arc<dyn Renderer>,
    assets: HashMap<String, AssetSet>,
    renders: Arc<Semaphore>,
    fixed_answer: Mutex<Option<String>>,
}

impl std::fmt::Debug for CaptchaManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptchaManager")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl CaptchaManager {
    /// Builds the service: checks the config, derives the verifier keys and loads every profile's fonts and
    /// backgrounds.
    ///
    /// # Errors
    ///
    /// The config is invalid, the app key is missing, or the assets can't be loaded.
    pub fn new(
        config: CaptchaConfig,
        app_key: Option<&str>,
        previous_keys: &[String],
        renderer: Arc<dyn Renderer>,
    ) -> Result<Self, Error> {
        config.validate()?;
        let keys = Keys::from_app_keys(app_key, previous_keys)
            .map_err(|error| crate::config::ConfigError(error.to_string()))?;
        let fonts = Arc::new(assets::load_fonts(&config.fonts)?);
        let backgrounds = Arc::new(assets::load_backgrounds(&config.backgrounds)?);
        let mut sets = HashMap::new();
        for (name, profile) in config.profiles.iter() {
            let set = AssetSet {
                fonts: match &profile.fonts {
                    Some(source) => Arc::new(assets::load_fonts(source)?),
                    None => Arc::clone(&fonts),
                },
                backgrounds: match &profile.backgrounds {
                    Some(source) => Arc::new(assets::load_backgrounds(source)?),
                    None => Arc::clone(&backgrounds),
                },
            };
            sets.insert(name.to_owned(), set);
        }
        let renders = match config.max_renders {
            0 => std::thread::available_parallelism().map_or(4, std::num::NonZero::get),
            n => n,
        };
        Ok(Self {
            store: ChallengeStore::new(config.store.clone()),
            config,
            keys,
            renderer,
            assets: sets,
            renders: Arc::new(Semaphore::new(renders)),
            fixed_answer: Mutex::new(None),
        })
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &CaptchaConfig {
        &self.config
    }

    fn profile(&self, name: &str) -> Result<&Profile, Error> {
        self.config
            .profiles
            .get(name)
            .ok_or_else(|| Error::UnknownProfile(name.to_owned()))
    }

    fn limit(per_minute: u32) -> Limit {
        Limit::per(per_minute, Duration::from_secs(60))
    }

    /// Counts one image for this client; `TooManyImages` over the limit. PHP has no limit.
    async fn admit(&self, client: IpAddr) -> Result<(), Error> {
        let key = format!("captcha:issue:{client}");
        let limit = Self::limit(self.config.throttle_per_minute);
        let allowed = self
            .store
            .with(move || async move { Ok(rate_limit::attempt(&key, limit).await?.is_ok()) })
            .await?;
        if allowed { Ok(()) } else { Err(Error::TooManyImages) }
    }

    fn answer(&self, profile: &Profile) -> Answer {
        let fixed = self.fixed_answer.lock().unwrap_or_else(PoisonError::into_inner).clone();
        match fixed {
            Some(answer) => Answer::fixed(&answer),
            None => Answer::generate(profile, self.config.characters_for(profile)),
        }
    }

    /// Draws `answer` on a blocking thread, waiting at most [`RENDER_WAIT`] for a free renderer. The permit
    /// lives inside the blocking closure, so a cancelled request can't free it while drawing goes on.
    async fn render(&self, name: &str, profile: &Profile, answer: &Answer) -> Result<Image, Error> {
        let permit = tokio::time::timeout(RENDER_WAIT, Arc::clone(&self.renders).acquire_owned())
            .await
            .map_err(|_| Error::Busy)?
            .map_err(|_| Error::Busy)?;
        let renderer = Arc::clone(&self.renderer);
        let assets = self
            .assets
            .get(name)
            .cloned()
            .ok_or_else(|| Error::UnknownProfile(name.to_owned()))?;
        let profile = profile.clone();
        let drawn = answer.drawn.clone();
        let seed = OsRng.try_next_u64().map_err(|e| Error::Render(e.to_string()))?;
        laravel::task::spawn_blocking(move || {
            let _permit = permit;
            renderer.render(&RenderInput {
                profile: &profile,
                drawn: &drawn,
                assets: &assets,
                seed,
            })
        })
        .await
        .map_err(|error| Error::Render(error.to_string()))?
        .map_err(Error::Render)
    }

    /// Stores a challenge for `answer` and returns its id.
    async fn store(&self, name: &str, profile: &Profile, mode: Mode, answer: &Answer) -> Result<String, Error> {
        let id = challenge::new_id();
        let normalized = verifier::normalize(&answer.expected, profile.sensitive).unwrap_or_default();
        let lifetime = profile.lifetime();
        let record = Record {
            v: 1,
            id: id.clone(),
            mode,
            profile: name.to_owned(),
            verifier: encode_hex(&self.keys.make(&id, name, &normalized)),
            sensitive: profile.sensitive,
            max_attempts: match profile.attempts {
                Attempts::Limited(n) => Some(n),
                Attempts::Unlimited => None,
            },
            deadline_ms: now_ms() + i64::try_from(lifetime.as_millis()).unwrap_or(i64::MAX / 2),
        };
        self.store.put(record, lifetime).await?;
        Ok(id)
    }

    async fn make_current(&self, session: &Session, name: &str, profile: &Profile, id: &str) -> Result<(), Error> {
        self.store
            .set_current(&session.id(), name, id, profile.lifetime())
            .await?;
        session.put(&marker(name), id);
        Ok(())
    }

    /// Issues a session challenge and draws it: the image route. PHP: `captcha($config)`,
    /// `Captcha::create($config)`.
    ///
    /// # Errors
    ///
    /// Unknown profile (404), too many images (429), busy renderer (503), or a store failure.
    pub async fn image(&self, session: &Session, client: IpAddr, name: &str) -> Result<IssuedImage, Error> {
        let profile = self.profile(name)?;
        self.admit(client).await?;
        let answer = self.answer(profile);
        let image = self.render(name, profile, &answer).await?;
        let id = self.store(name, profile, Mode::Session, &answer).await?;
        self.make_current(session, name, profile, &id).await?;
        Ok(IssuedImage { image })
    }

    /// Issues a keyed challenge: the JSON route, or a handler that passes it to a view or an Inertia page.
    /// Doesn't touch the session. PHP: `Captcha::create($config, true)`.
    ///
    /// # Errors
    ///
    /// Unknown profile (404), too many images (429), busy renderer (503), or a store failure.
    pub async fn issue(&self, client: IpAddr, name: &str) -> Result<Challenge, Error> {
        let profile = self.profile(name)?;
        self.admit(client).await?;
        let answer = self.answer(profile);
        let image = self.render(name, profile, &answer).await?;
        let key = self.store(name, profile, Mode::Keyed, &answer).await?;
        Ok(Challenge {
            sensitive: profile.sensitive,
            key,
            img: format!("data:{};base64,{}", image.content_type, STANDARD.encode(&image.bytes)),
        })
    }

    async fn throttled(&self, client: IpAddr, name: &str) -> Result<bool, Error> {
        let key = format!("captcha:fail:{name}:{client}");
        let limit = Self::limit(self.config.failure_limit_per_minute);
        self.store
            .with(move || async move { Ok(rate_limit::check(&key, limit).await?.is_err()) })
            .await
    }

    async fn count_failure(&self, client: IpAddr, name: &str) -> Result<(), Error> {
        let key = format!("captcha:fail:{name}:{client}");
        let limit = Self::limit(self.config.failure_limit_per_minute);
        self.store
            .with(move || async move { rate_limit::hit(&key, limit).await })
            .await
    }

    /// Checks an answer against the session's current challenge for `profile`. PHP: `captcha_check($value)`
    /// and `Captcha::check($value)`, which had no profile.
    ///
    /// A correct answer consumes the challenge. So does a wrong one when the profile allows one attempt, as
    /// in PHP. Works when the captcha is disabled too, as PHP's helper does; only the rules pass then.
    ///
    /// # Errors
    ///
    /// The store failed or timed out: the check fails closed.
    pub async fn check(&self, session: &Session, client: IpAddr, name: &str, value: &str) -> Result<Verdict, Error> {
        self.profile(name)?;
        let Some(id) = session.get::<String>(&marker(name)) else {
            self.hint_other_profiles(session, name);
            return Ok(Verdict::Missing);
        };
        let session_id = session.id();
        if self.store.current(&session_id, name).await?.as_deref() != Some(id.as_str()) {
            session.forget(&marker(name));
            return Ok(Verdict::Missing);
        }
        let verdict = self.consume(client, &id, Mode::Session, name, value).await?;
        match verdict {
            Verdict::Wrong {
                remaining: Some(_) | None,
            }
            | Verdict::Throttled => {}
            _ => {
                session.forget(&marker(name));
                self.store.clear_current(&session_id, name, &id).await?;
            }
        }
        Ok(verdict)
    }

    /// Checks an answer against a keyed challenge. PHP: `captcha_api_check($value, $key, $config)`.
    ///
    /// # Errors
    ///
    /// The store failed or timed out: the check fails closed.
    pub async fn check_keyed(&self, client: IpAddr, key: &str, name: &str, value: &str) -> Result<Verdict, Error> {
        self.profile(name)?;
        if !challenge::is_id(key) {
            return Ok(Verdict::Missing);
        }
        self.consume(client, key, Mode::Keyed, name, value).await
    }

    async fn consume(&self, client: IpAddr, id: &str, mode: Mode, name: &str, value: &str) -> Result<Verdict, Error> {
        if self.throttled(client, name).await? {
            return Ok(Verdict::Throttled);
        }
        let verdict = self
            .store
            .consume(id, mode, name, self.keys.clone(), value.to_owned())
            .await?;
        if matches!(verdict, Verdict::Wrong { .. }) {
            self.count_failure(client, name).await?;
        }
        Ok(verdict)
    }

    /// In debug mode, a check that finds no challenge for its profile but one for another logs a warning, so a
    /// rule naming the wrong profile shows at once.
    fn hint_other_profiles(&self, session: &Session, name: &str) {
        if !laravel::config().app.debug {
            return;
        }
        for (other, _) in self.config.profiles.iter() {
            if other != name && session.has(&marker(other)) {
                tracing::warn!(
                    expected = name,
                    found = other,
                    "captcha check found no challenge for its profile, but one for another: name the profile in the rule"
                );
            }
        }
    }

    /// The image URL for a profile, with a random query so browsers don't reuse a cached image. PHP:
    /// `captcha_src($config)`: `url('captcha/'.$config).'?'.Str::random(8)`.
    #[must_use]
    pub fn src(&self, name: &str) -> String {
        let path = self.config.path.trim_matches('/');
        format!(
            "{}?{}",
            laravel::url::to(&format!("/{path}/{name}")),
            laravel::str::random(8)
        )
    }

    /// An `<img>` tag for a profile's image. PHP: `captcha_img($config, $attrs)`, which didn't escape.
    ///
    /// Attribute values are escaped, `src` is reserved, and only safe attribute names are kept (no `on*`
    /// handlers, no `style`, no `srcset`). Without an `alt`, the tag gets `alt="captcha"`.
    #[must_use]
    pub fn img<'a, I>(&self, name: &str, attrs: I) -> String
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        crate::html::img_tag(&self.src(name), attrs)
    }

    // ------------------------------------------------------------ testing

    pub(crate) fn fix_answers(&self, answer: Option<String>) {
        *self.fixed_answer.lock().unwrap_or_else(PoisonError::into_inner) = answer;
    }

    pub(crate) async fn seed(&self, session: Option<&Session>, name: &str, answer: &str) -> Result<String, Error> {
        let profile = self.profile(name)?;
        let answer = Answer::fixed(answer);
        match session {
            Some(session) => {
                let id = self.store(name, profile, Mode::Session, &answer).await?;
                self.make_current(session, name, profile, &id).await?;
                Ok(id)
            }
            None => self.store(name, profile, Mode::Keyed, &answer).await,
        }
    }
}
