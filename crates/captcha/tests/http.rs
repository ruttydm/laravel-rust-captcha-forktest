//! Session, keyed, rule and middleware behavior in a consuming Laravel application.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test helpers fail on invalid setup"
)]

use laravel::http::{Json, Method, Request, StatusCode};
use laravel::testing::{TestResponse, prelude::*};
use laravel::validation::{Rule, Rules, ValidatesRequest};
use laravel_rust_captcha::{
    Attempts, Captcha, CaptchaConfig, CaptchaManager, CaptchaServiceProvider, Verdict, testing,
};
use serde_json::json;

mod support;

#[derive(serde::Deserialize, laravel::validation::Validate)]
struct Form {
    captcha: Option<String>,
}

impl ValidatesRequest for Form {
    async fn authorize(_: &Request) -> laravel::Result<bool> {
        Ok(true)
    }

    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let captcha = match request.header("x-captcha-rule") {
            Some("required") => {
                return Ok(rules.field(
                    "captcha",
                    (Rule::required().message("Enter the code."), Captcha::session()),
                ));
            }
            Some("custom") => return Ok(rules.field("captcha", [Captcha::session().message("Try a new code.")])),
            Some("keyed") => Captcha::keyed(),
            Some("custom-key") => Captcha::keyed().key_field("custom_key"),
            None | Some("") => Captcha::session(),
            rule => panic!("unexpected rule {rule:?}"),
        };
        Ok(rules.field("captcha", [captcha]))
    }
}

async fn validate(request: Request) -> laravel::Result<Json<bool>> {
    let form = request.validate::<Form>().await?;
    Ok(Json(form.captcha.is_some()))
}

fn app(configure: impl FnOnce(&mut CaptchaConfig) + 'static) -> Application {
    support::app_builder(CaptchaServiceProvider::new())
        .with_config(move |config, _| configure(config.section_mut::<CaptchaConfig>()))
        .with_routing(|routes, _| {
            routes.web(|route| {
                route.get("/form", || async {});
                route.post("/form", validate);
            });
            routes.routes(|route| {
                route.post("/no-session", validate);
            });
        })
        .create()
}

async fn image(app: &Application, answer: &str, previous: Option<&TestResponse>) -> TestResponse {
    app.scope(async || testing::fix_answers(answer).await.unwrap()).await;
    let request = app.get("/captcha");
    let response = match previous {
        Some(previous) => request.with_cookies_from(previous).await,
        None => request.await,
    };
    response.assert_ok();
    response
}

async fn submit(app: &Application, response: &TestResponse, answer: &str) -> TestResponse {
    app.post("/form")
        .with_cookies_from(response)
        .header("accept", "application/json")
        .form(json!({"captcha": answer}))
        .await
}

#[tokio::test]
async fn session_passes_once_and_a_wrong_answer_spends_the_default_attempt() {
    let app = app(|_| {});
    let issued = image(&app, "right", None).await;
    let passed = submit(&app, &issued, "right").await;
    passed.assert_ok();
    submit(&app, &issued, "right").await.assert_status(422);
    let issued = image(&app, "right", Some(&passed)).await;
    let wrong = submit(&app, &issued, "wrong").await;
    wrong.assert_status(422);
    submit(&app, &wrong, "right").await.assert_status(422);
}

#[tokio::test]
async fn retries_follow_the_profile_policy() {
    for attempts in [Attempts::Limited(3), Attempts::Unlimited] {
        let app = app(move |config| {
            let mut profile = config.profiles.get("default").unwrap().clone();
            profile.attempts = attempts;
            config.profile("default", profile);
        });
        let mut response = image(&app, "right", None).await;
        for _ in 0..2 {
            response = submit(&app, &response, "wrong").await;
            response.assert_status(422);
        }
        submit(&app, &response, "right").await.assert_ok();

        let mut response = image(&app, "right", None).await;
        for _ in 0..4 {
            response = submit(&app, &response, "wrong").await;
            response.assert_status(422);
        }
        let status = if attempts == Attempts::Unlimited { 200 } else { 422 };
        submit(&app, &response, "right").await.assert_status(status);
    }
}

#[tokio::test]
async fn expires_at_the_exact_deadline() {
    for (seconds, status) in [(59, 200), (60, 422), (61, 422)] {
        let app = app(|_| {});
        app.freeze_time();
        let issued = image(&app, "right", None).await;
        app.travel(seconds.seconds());
        submit(&app, &issued, "right").await.assert_status(status);
    }
}

#[tokio::test]
async fn a_request_without_session_middleware_reports_an_error() {
    let app = app(|_| {});
    app.post("/no-session")
        .json(json!({"captcha": "right"}))
        .await
        .assert_status(500)
        .assert_see("the captcha needs a session");
}

#[tokio::test]
async fn an_old_cookie_cannot_revive_a_replaced_challenge() {
    let app = app(|_| {});
    let old = image(&app, "old", None).await;
    let latest = image(&app, "latest", Some(&old)).await;
    submit(&app, &old, "old").await.assert_status(422);
    submit(&app, &latest, "latest").await.assert_ok();
}

#[tokio::test]
async fn keyed_rules_bind_mode_and_profile_without_a_session_cookie() {
    let app = app(|_| {});
    app.scope(async || testing::fix_answers("right").await.unwrap()).await;
    let issued = app.get("/captcha/api/default").await;
    issued.assert_ok().assert_header("cache-control", "no-store");
    assert!(issued.header("set-cookie").is_none());
    let json = issued.json();
    assert_eq!(json["sensitive"], false);
    assert!(json["img"].as_str().unwrap().starts_with("data:image/jpeg;base64,"));
    let key = json["key"].as_str().unwrap();
    let manager = app.resolve::<CaptchaManager>().await;
    let verdict = app
        .scope(async || {
            manager
                .check_keyed("127.0.0.1".parse().unwrap(), key, "mini", "right")
                .await
                .unwrap()
        })
        .await;
    assert_eq!(verdict, Verdict::ProfileMismatch);
    app.post("/form")
        .json(json!({"captcha": "right", "captcha_key": key}))
        .await
        .assert_status(422);
    app.post("/no-session")
        .header("x-captcha-rule", "keyed")
        .json(json!({"captcha": "right", "captcha_key": key}))
        .await
        .assert_ok();
    app.post("/no-session")
        .header("x-captcha-rule", "keyed")
        .json(json!({"captcha": "right", "captcha_key": key}))
        .await
        .assert_status(422);

    let issued = image(&app, "session", None).await;
    let mut session_key = String::new();
    issued.assert_session_where("_captcha.default", |key: String| {
        session_key = key;
        true
    });
    app.post("/form")
        .with_cookies_from(&issued)
        .header("x-captcha-rule", "keyed")
        .json(json!({"captcha":"session","captcha_key":session_key}))
        .await
        .assert_status(422);
    submit(&app, &issued, "session").await.assert_ok();

    let custom = app.get("/captcha/api").await.json();
    app.post("/no-session")
        .header("x-captcha-rule", "custom-key")
        .json(json!({"captcha":"session","custom_key":custom["key"]}))
        .await
        .assert_ok();
}

#[tokio::test]
async fn implicit_required_custom_and_disabled_rules() {
    let enabled = app(|_| {});
    for (rule, input, message) in [
        ("", json!({}), "The captcha is incorrect."),
        ("", json!({"captcha": ""}), "The captcha is incorrect."),
        ("required", json!({}), "Enter the code."),
        ("custom", json!({"captcha":"wrong"}), "Try a new code."),
    ] {
        let response = enabled.post("/form").header("x-captcha-rule", rule).json(input).await;
        response.assert_status(422);
        assert_eq!(response.json()["errors"]["captcha"], json!([message]));
    }
    let issued = image(&enabled, "0", None).await;
    submit(&enabled, &issued, "0").await.assert_ok();

    let disabled = app(|config| config.disable = true);
    for route in ["/captcha", "/captcha/api"] {
        disabled.get(route).await.assert_not_found();
    }
    disabled.post("/form").json(json!({})).await.assert_ok();
    disabled
        .post("/no-session")
        .header("x-captcha-rule", "keyed")
        .json(json!({}))
        .await
        .assert_ok();
}

#[tokio::test]
async fn head_headers_limits_and_old_input() {
    let app = app(|config| {
        config.throttle_per_minute = 1;
        config.failure_limit_per_minute = 1;
    });
    let form = app.get("/form").await;
    let head = app.request(Method::HEAD, "/captcha").with_cookies_from(&form).await;
    head.assert_ok()
        .assert_header("content-type", "image/jpeg")
        .assert_header("content-disposition", "inline; filename=\"image.jpg\"")
        .assert_header("cache-control", "no-store")
        .assert_session_missing("_captcha.default");
    app.request(Method::HEAD, "/captcha/api").await.assert_ok();
    app.get("/captcha/missing").await.assert_not_found();
    app.request(Method::HEAD, "/captcha/api/missing")
        .await
        .assert_not_found();

    let issued = image(&app, "right", Some(&head)).await;
    issued
        .assert_header("content-type", "image/jpeg")
        .assert_header("content-disposition", "inline; filename=\"image.jpg\"")
        .assert_header("cache-control", "no-store");
    app.get("/captcha/api").await.assert_status(429);
    app.get("/captcha/api").with_ip([192, 0, 2, 1]).await.assert_ok();

    let failed = app
        .post("/form")
        .with_cookies_from(&issued)
        .form(json!({"captcha":"wrong","captcha_key":"old-key","title":"keep me"}))
        .await;
    assert_eq!(failed.status(), StatusCode::FOUND);
    failed
        .assert_redirect_to("/form")
        .assert_session_missing_input("captcha")
        .assert_session_missing_input("captcha_key")
        .assert_session_has_input("title", "keep me");
    app.scope(async || {
        let key = testing::seed_keyed("default", "right").await.unwrap();
        let manager = laravel::resolve::<CaptchaManager>().await.unwrap();
        assert_eq!(
            manager
                .check_keyed("127.0.0.1".parse().unwrap(), &key, "default", "right")
                .await
                .unwrap(),
            Verdict::Throttled
        );
    })
    .await;
}

#[tokio::test]
async fn keyed_failure_quota_uses_the_request_ip() {
    let app = app(|config| config.failure_limit_per_minute = 1);
    let key = app
        .scope(async || testing::seed_keyed("default", "right").await.unwrap())
        .await;
    let other_key = app
        .scope(async || testing::seed_keyed("default", "right").await.unwrap())
        .await;

    app.post("/no-session")
        .with_ip([192, 0, 2, 1])
        .header("x-captcha-rule", "keyed")
        .json(json!({"captcha": "wrong", "captcha_key": key}))
        .await
        .assert_status(422);
    app.post("/no-session")
        .with_ip([192, 0, 2, 1])
        .header("x-captcha-rule", "keyed")
        .json(json!({"captcha": "right", "captcha_key": other_key}))
        .await
        .assert_status(422);
    app.post("/no-session")
        .with_ip([192, 0, 2, 2])
        .header("x-captcha-rule", "keyed")
        .json(json!({"captcha": "right", "captcha_key": other_key}))
        .await
        .assert_ok();
}

#[tokio::test]
async fn malformed_utf8_in_a_form_cannot_match_an_ascii_answer() {
    let app = app(|_| {});
    let issued = image(&app, "right", None).await;
    app.post("/form")
        .with_cookies_from(&issued)
        .header("accept", "application/json")
        .header("content-type", "application/x-www-form-urlencoded")
        .body("captcha=right%FF")
        .await
        .assert_status(422);
    submit(&app, &issued, "right").await.assert_status(422);
}

#[tokio::test]
async fn the_utf8_replacement_character_is_invalid_in_every_alphabet() {
    for profile_override in [false, true] {
        let app = app(move |config| {
            let characters = laravel_rust_captcha::Characters::from_chars("ab\u{fffd}");
            if profile_override {
                let mut profile = config.profiles.get("default").unwrap().clone();
                profile.characters = Some(characters);
                config.profile("default", profile);
            } else {
                config.characters = characters;
            }
        });
        let error = app.boot().await.unwrap_err();
        assert!(error.to_string().contains("U+FFFD"), "{error}");
    }
    let app = app(|_| {});
    app.scope(async || {
        assert!(testing::seed_keyed("default", "right\u{fffd}").await.is_err());
    })
    .await;
}
