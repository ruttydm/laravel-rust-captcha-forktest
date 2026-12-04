//! Common configuration for package integration tests.

use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use laravel_rust_captcha::{Assets, CaptchaServiceProvider};

pub fn app_builder(provider: CaptchaServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("SESSION_DRIVER", "cookie")])
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_config(|config, _| {
            let captcha = config.section_mut::<laravel_rust_captcha::CaptchaConfig>();
            let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
            captcha.fonts = Assets::Files(vec![assets.join("fonts/Roboto_regular.ttf")]);
            captcha.backgrounds = Assets::Files(vec![]);
        })
}
