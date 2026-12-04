//! Challenges, answers and verdicts.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::config::{Characters, Profile};

/// A fresh challenge id: 128 random bits from the OS, as 22 URL-safe base64 characters.
pub(crate) fn new_id() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| Error::Random(error.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn random_below(upper: u32) -> Result<u32, Error> {
    // Drop the incomplete final range so every result is equally likely.
    let cutoff = u32::MAX - u32::MAX % upper;
    loop {
        let value = OsRng.try_next_u32().map_err(|error| Error::Random(error.to_string()))?;
        if value < cutoff {
            return Ok(value % upper);
        }
    }
}

/// Whether a string has the shape of a challenge id, so malformed keys never reach the store.
#[must_use]
pub fn is_id(key: &str) -> bool {
    key.len() == 22 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// How a challenge is tied to its submitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The session holds it: the image route and the `captcha` rule, as in PHP.
    Session,
    /// The client carries its id in a form field: the JSON route and the keyed rule.
    Keyed,
}

/// What a person is asked and what they must type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The units drawn on the image, such as `["a", "b", "c"]` or the characters of `"12 + 7 = "`.
    pub drawn: Vec<String>,
    /// The expected answer before normalization: the units joined, or the sum.
    pub expected: String,
}

impl Answer {
    /// A fixed answer, drawn as its characters (tests and `fix_answers`).
    #[must_use]
    pub fn fixed(answer: &str) -> Self {
        Self {
            drawn: answer.chars().map(String::from).collect(),
            expected: answer.to_owned(),
        }
    }

    /// A random answer for a profile, from the OS generator, without bias.
    ///
    /// PHP picks characters with `rand()` and lowercases them unless `sensitive`; math mode draws
    /// `x + y = ` with x from 10 to 30 and y from 1 to 9.
    pub(crate) fn generate(profile: &Profile, characters: &Characters) -> Result<Self, Error> {
        if profile.math {
            let x = 10 + random_below(21)?;
            let y = 1 + random_below(9)?;
            let text = format!("{x} + {y} = ");
            return Ok(Self {
                drawn: text.chars().map(String::from).collect(),
                expected: (x + y).to_string(),
            });
        }
        let units = characters.units();
        let alphabet_size = u32::try_from(units.len())
            .map_err(|_| crate::config::ConfigError("the captcha alphabet is too large".into()))?;
        let drawn: Vec<String> = (0..profile.length)
            .map(|_| {
                let unit = &units[random_below(alphabet_size)? as usize];
                Ok(if profile.sensitive {
                    unit.clone()
                } else {
                    unit.chars().flat_map(char::to_lowercase).collect()
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self {
            expected: drawn.concat(),
            drawn,
        })
    }
}

/// The stored part of a challenge. Never holds the answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    /// Format version.
    pub v: u8,
    pub id: String,
    pub mode: Mode,
    pub profile: String,
    /// The verifier, hex.
    pub verifier: String,
    pub sensitive: bool,
    /// The attempt limit, or `None` for unlimited.
    pub max_attempts: Option<u32>,
    /// Absolute deadline, milliseconds since the Unix epoch on the framework clock.
    pub deadline_ms: i64,
}

/// The result of checking an answer.
///
/// Infrastructure failures are never verdicts: they are a [`crate::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// Correct, and this check consumed the challenge. At most one check passes per challenge.
    Passed,
    /// Wrong. `remaining` is how many attempts are left (`None` without a limit).
    Wrong {
        /// Attempts left; `Some(0)` means the challenge is spent.
        remaining: Option<u32>,
    },
    /// The challenge's deadline has passed.
    Expired,
    /// No open challenge: never issued, already used, replaced by a newer image, or gone from the
    /// store after its deadline.
    Missing,
    /// A keyed challenge was found, but for another profile. It is not consumed.
    ProfileMismatch,
    /// The attempt limit was reached before this check.
    Exhausted,
    /// Too many wrong answers from this client for this profile in the last minute.
    Throttled,
}

impl Verdict {
    /// Whether the answer passed.
    #[must_use]
    pub fn passed(self) -> bool {
        self == Self::Passed
    }
}

/// A captcha operation failed for a reason other than the answer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The challenge store failed, so the check fails closed.
    #[error("the captcha store failed: {0}")]
    Store(laravel::Error),
    /// The challenge store didn't answer within its time limit.
    #[error("the captcha store didn't answer within {0:?}")]
    Timeout(std::time::Duration),
    /// The captcha's background work was refused or dropped.
    #[error("the captcha store operation couldn't run: {0}")]
    Background(String),
    /// The route has no session: add the `web` middleware.
    #[error("the captcha needs a session: put the route in the `web` group")]
    NoSession,
    /// There is no profile with this name.
    #[error("there is no captcha profile `{0}`")]
    UnknownProfile(String),
    /// Too many images for this client.
    #[error("too many captcha images, try again later")]
    TooManyImages,
    /// All renderers are busy.
    #[error("the captcha renderer is busy, try again")]
    Busy,
    /// The operating system could not supply randomness for a new challenge.
    #[error("the captcha couldn't get randomness from the operating system: {0}")]
    Random(String),
    /// Drawing failed.
    #[error("the captcha image couldn't be drawn: {0}")]
    Render(String),
    /// The configuration is invalid.
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
}

impl Error {
    /// The HTTP error for this failure: 404 for an unknown profile, 429 for too many images, 503 when busy
    /// or timed out, 500 otherwise.
    pub fn into_http(self) -> laravel::Error {
        let status = match &self {
            Error::UnknownProfile(_) => 404,
            Error::TooManyImages => 429,
            Error::Busy | Error::Timeout(_) => 503,
            _ => 500,
        };
        laravel::abort_with(status, self.to_string())
    }
}
