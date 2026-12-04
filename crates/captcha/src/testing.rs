//! Helpers for testing forms that use the captcha.
//!
//! Each test app has its own `CaptchaManager` and store, so these never leak between parallel tests.

use laravel::session::Session;

use crate::manager::CaptchaManager;

/// Makes every image this app issues use `answer`, until [`clear_fixed_answer`]. Lets a test go through
/// the real image route and post a known answer.
///
/// # Errors
///
/// The captcha service can't be resolved.
pub async fn fix_answers(answer: impl Into<String>) -> laravel::Result<()> {
    laravel::resolve::<CaptchaManager>()
        .await?
        .fix_answers(Some(answer.into()));
    Ok(())
}

/// Undoes [`fix_answers`].
///
/// # Errors
///
/// The captcha service can't be resolved.
pub async fn clear_fixed_answer() -> laravel::Result<()> {
    laravel::resolve::<CaptchaManager>().await?.fix_answers(None);
    Ok(())
}

/// Creates a session challenge for `profile` whose answer is `answer`, without drawing it, and makes it
/// the session's current one. PHP tests did this by writing the session and cache entries by hand.
///
/// # Errors
///
/// Unknown profile, or a store failure.
pub async fn seed(session: &Session, profile: &str, answer: &str) -> laravel::Result<String> {
    laravel::resolve::<CaptchaManager>()
        .await?
        .seed(Some(session), profile, answer)
        .await
        .map_err(crate::Error::into_http)
}

/// Creates a keyed challenge for `profile` whose answer is `answer`, without drawing it, and returns its key.
///
/// # Errors
///
/// Unknown profile, or a store failure.
pub async fn seed_keyed(profile: &str, answer: &str) -> laravel::Result<String> {
    laravel::resolve::<CaptchaManager>()
        .await?
        .seed(None, profile, answer)
        .await
        .map_err(crate::Error::into_http)
}
