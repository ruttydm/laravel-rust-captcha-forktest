//! The two routes. PHP: `GET captcha/{config?}` and `GET captcha/api/{config?}`.

use laravel::container::Inject;
use laravel::http::{HeaderValue, IntoResponse, Json, Method, Middleware, Next, Request, Response};
use laravel::routing::Params;

use crate::challenge::Error;
use crate::manager::CaptchaManager;

/// Keep an image load from becoming the redirect target of a failed form.
#[derive(Clone, Copy)]
pub(crate) struct ImageSession;

impl Middleware for ImageSession {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        // StartSession excludes non-navigation requests marked as prefetches.
        request
            .headers_mut()
            .insert("purpose", HeaderValue::from_static("prefetch"));
        laravel::session::StartSession.handle(request, next).await
    }
}

fn image_disposition(content_type: &str) -> &'static str {
    if content_type == "image/png" {
        "inline; filename=\"image.png\""
    } else {
        "inline; filename=\"image.jpg\""
    }
}

/// `GET /captcha/{profile?}`: issues a session challenge and returns its image, `inline; filename=
/// "image.jpg"` as in PHP, with `Cache-Control: no-store` (PHP: `no-cache, private`). An unknown profile
/// is a 404 (PHP served its class defaults). A `HEAD` request issues nothing (PHP issued a challenge).
pub async fn image(
    Params(profile): Params<Option<String>>,
    manager: Inject<CaptchaManager>,
    request: Request,
) -> laravel::Result<Response> {
    let name = profile.unwrap_or_else(|| "default".into());
    if request.method() == Method::HEAD {
        let profile = manager
            .config()
            .profiles
            .get(&name)
            .ok_or_else(|| Error::UnknownProfile(name.clone()).into_http())?;
        let content_type = match profile.format {
            crate::config::ImageFormat::Jpeg => "image/jpeg",
            crate::config::ImageFormat::Png => "image/png",
        };
        return Ok(().with_headers([
            ("content-type", content_type),
            ("content-disposition", image_disposition(content_type)),
            ("cache-control", "no-store"),
        ]));
    }
    let session = request.session().map_err(|_| Error::NoSession.into_http())?;
    let issued = manager
        .image(session, request.ip(), &name)
        .await
        .map_err(Error::into_http)?;
    Ok(issued.image.bytes.with_headers([
        ("content-type", issued.image.content_type),
        ("content-disposition", image_disposition(issued.image.content_type)),
        ("cache-control", "no-store"),
    ]))
}

/// `GET /captcha/api/{profile?}`: issues a keyed challenge, `{sensitive, key, img}` as in PHP, where `key`
/// is an opaque id instead of the bcrypt hash. Runs without the session.
pub async fn api(
    Params(profile): Params<Option<String>>,
    manager: Inject<CaptchaManager>,
    request: Request,
) -> laravel::Result<Response> {
    let name = profile.unwrap_or_else(|| "default".into());
    if request.method() == Method::HEAD {
        manager
            .config()
            .profiles
            .get(&name)
            .ok_or_else(|| Error::UnknownProfile(name.clone()).into_http())?;
        return Ok(().with_headers([("content-type", "application/json"), ("cache-control", "no-store")]));
    }
    let challenge = manager.issue(request.ip(), &name).await.map_err(Error::into_http)?;
    Ok(Json(challenge).with_header("cache-control", "no-store"))
}
