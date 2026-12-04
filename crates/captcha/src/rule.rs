//! The validation rule. PHP: the `captcha` and `captcha_api:{key},{config}` rules.

use laravel::validation::{Field, InputValue, Rule, RuleError, ValidationRule};

use crate::challenge::{Error, Verdict};
use crate::manager::CaptchaManager;

/// The captcha validation rule.
///
/// ```
/// use laravel_rust_captcha::Captcha;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// struct ContactRequest {
///     #[validate(required, Captcha::session().profile("contact"))]
///     captcha: String,
/// }
/// ```
///
/// - [`Captcha::session`] checks the session's current challenge, as PHP's `captcha` rule. Its route
///   needs the `web` middleware.
/// - [`Captcha::keyed`] checks the challenge whose id is posted in the key field (`captcha_key`), as
///   PHP's `captcha_api:{key},{config}`.
/// - Without [`profile`](Self::profile), the profile is `default`, in both modes.
///
/// Unlike PHP, the rule is implicit: a missing or blank answer fails even without `required`. Put
/// `required` first to give a missing answer its own message. The default message is "The :attribute is
/// incorrect."; `.message(..)` replaces it. With `CAPTCHA_DISABLE`, the rule passes, as in PHP.
#[derive(Debug, Clone)]
pub struct Captcha {
    keyed: bool,
    profile: String,
    key_field: Option<String>,
}

impl Default for Captcha {
    fn default() -> Self {
        Self::session()
    }
}

impl Captcha {
    /// Session mode, profile `default`. PHP: `'captcha'`.
    #[must_use]
    pub fn session() -> Self {
        Self {
            keyed: false,
            profile: "default".into(),
            key_field: None,
        }
    }

    /// Keyed mode, profile `default`. PHP: `'captcha_api:'.$key`.
    #[must_use]
    pub fn keyed() -> Self {
        Self {
            keyed: true,
            ..Self::session()
        }
    }

    /// The profile the challenge must belong to.
    #[must_use]
    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = profile.into();
        self
    }

    /// The form field that carries a keyed challenge's id; the config's `key_field` (`captcha_key`) by
    /// default.
    #[must_use]
    pub fn key_field(mut self, field: impl Into<String>) -> Self {
        self.key_field = Some(field.into());
        self
    }

    /// Overrides the validation message for this rule.
    #[must_use]
    pub fn message(self, message: impl Into<String>) -> Rule {
        Rule::custom(self).message(message)
    }
}

impl From<Captcha> for Rule {
    fn from(captcha: Captcha) -> Self {
        Self::custom(captcha)
    }
}

fn text(value: Option<&InputValue>) -> Option<String> {
    match value? {
        InputValue::String(s) => Some(s.clone()),
        InputValue::Number(n) => Some(n.as_str().to_owned()),
        _ => None,
    }
}

impl ValidationRule for Captcha {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let manager = laravel::resolve::<CaptchaManager>().await?;
        if manager.config().disable {
            return Ok(());
        }
        let wrong = || field.reject("The :attribute is incorrect.");
        let Some(answer) = text(field.value).filter(|answer| crate::normalize(answer, true).as_deref() != Some(""))
        else {
            return Err(wrong());
        };
        let request = field.request("captcha")?;
        let client = request.ip();
        let verdict = if self.keyed {
            let key_field = self.key_field.as_deref().unwrap_or(&manager.config().key_field);
            let Some(key) = text(field.get(key_field)) else {
                return Err(wrong());
            };
            manager.check_keyed(client, &key, &self.profile, &answer).await
        } else {
            let session = request.session().map_err(|_| Error::NoSession.into_http())?;
            manager.check(session, client, &self.profile, &answer).await
        }
        .map_err(Error::into_http)?;
        if verdict == Verdict::Passed {
            Ok(())
        } else {
            tracing::debug!(?verdict, profile = %self.profile, "captcha answer rejected");
            Err(wrong())
        }
    }

    fn implicit(&self) -> bool {
        true
    }
}
