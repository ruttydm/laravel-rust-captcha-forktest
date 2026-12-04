use std::sync::Arc;

use super::*;
use crate::{CaptchaManager, DefaultRenderer};

const UPSTREAM: &str = include_str!("../../../conformance/fixtures/php_configs/upstream.json");
const EXAMPLE: &str = include_str!("../../../conformance/fixtures/php_configs/example-app.json");

#[test]
fn shipped_profiles_match_php_effective_values() {
    let fixture: Value = serde_json::from_str(include_str!("../../../conformance/fixtures/profiles.json")).unwrap();
    let defaults = CaptchaConfig::php_defaults();
    let rows = fixture["profiles"].as_object().unwrap();
    assert_eq!(defaults.profiles.iter().count(), rows.len());
    for (name, row) in rows {
        let mut row = row.as_object().unwrap().clone();
        let alphabet = php_characters(&row.remove("characters").unwrap(), "characters").unwrap();
        let actual = defaults.profiles.get(name).unwrap();
        assert_eq!(defaults.characters_for(actual), &alphabet, "{name}");
        assert_eq!(*actual, php_profile(name, &row).unwrap(), "{name}");
    }
    let mut row = fixture["class_defaults"].as_object().unwrap().clone();
    row.remove("characters");
    assert_eq!(Profile::default(), php_profile("class defaults", &row).unwrap());
}

#[test]
fn imports_both_php_config_exports() {
    let upstream = CaptchaConfig::from_php_json(UPSTREAM).unwrap();
    let example = CaptchaConfig::from_php_json(EXAMPLE).unwrap();
    for config in [&upstream, &example] {
        assert!(matches!(config.fonts, Assets::Bundled));
        assert!(matches!(config.backgrounds, Assets::Bundled));
        config.validate().unwrap();
    }
    assert_eq!(upstream.profiles, Profiles::default());
    assert_eq!(upstream.characters, Characters::upstream());
    assert_eq!(
        example.characters,
        Characters::from_chars("ABCDEFGHJKMNPQRSTUWXYZ23456789")
    );
    let contact = example.profiles.get("contact").unwrap();
    assert_eq!((contact.width, contact.height, contact.length), (180, 54, 5));
    assert_eq!(
        (contact.contrast, contact.sharpen, contact.blur, contact.quality),
        (-8, 6, 1, 95)
    );
    assert_eq!(contact.expire, Some(Duration::from_secs(120)));

    let config = CaptchaConfig::from_php_json(r#"{"characters":"äöü","default":{},"driver":"gd"}"#).unwrap();
    assert_eq!(config.characters.units(), ["ä", "ö", "ü"]);
}

fn boot(config: CaptchaConfig) -> Result<CaptchaManager, crate::Error> {
    CaptchaManager::new(config, Some("synthetic-test-key"), &[], Arc::new(DefaultRenderer))
}

#[test]
fn profile_limits_are_enforced_at_boot_with_the_profile_name() {
    let p = Profile::default();
    let too_many = Characters::new(std::iter::repeat_n("x", 257));
    let invalid = [
        (p.clone().length(0u32), "length", "1 to 32"),
        (p.clone().length(33u32), "length", "1 to 32"),
        (p.clone().width(0u32), "width", "1 to 1000"),
        (p.clone().width(1001u32), "width", "1 to 1000"),
        (p.clone().height(15u32), "height", "16 to 400"),
        (p.clone().height(401u32), "height", "16 to 400"),
        (p.clone().quality(0), "quality", "1 to 100"),
        (p.clone().quality(101), "quality", "1 to 100"),
        (p.clone().lines(101u32), "lines", "0 to 100"),
        (p.clone().line_width(0u32), "lineWidth", "1 to 20"),
        (p.clone().line_width(21u32), "lineWidth", "1 to 20"),
        (p.clone().angle(181u32), "angle", "0 to 180"),
        (p.clone().contrast(-101), "contrast", "-100 to 100"),
        (p.clone().contrast(101), "contrast", "-100 to 100"),
        (p.clone().sharpen(101u32), "sharpen", "0 to 100"),
        (p.clone().blur(11u32), "blur", "0 to 10"),
        (p.clone().expire(Some(Duration::ZERO)), "expire", "at least 1 second"),
        (p.clone().retention(Duration::ZERO), "retention", "at least 1 second"),
        (p.clone().attempts(Attempts::Limited(0)), "attempts", "at least 1"),
        (p.clone().characters(""), "characters", "1 to 256 entries"),
        (p.clone().characters(too_many), "characters", "1 to 256 entries"),
        (p.characters(["a", "abcdefghijklmnopq"]), "characters", "over 16 bytes"),
    ];
    for (profile, key, range) in invalid {
        let mut config = CaptchaConfig::php_defaults();
        config.profile("invalid", profile);
        let message = boot(config).unwrap_err().to_string();
        assert!(
            message.contains("profile `invalid`") && message.contains(key) && message.contains(range),
            "{message}"
        );
    }
}

#[test]
fn global_limits_are_enforced_at_boot() {
    let mut config = CaptchaConfig::php_defaults();
    config.max_renders = tokio::sync::Semaphore::MAX_PERMITS + 1;
    assert!(boot(config).unwrap_err().to_string().contains("captcha.max_renders"));

    let mut config = CaptchaConfig::php_defaults();
    config.characters = Characters::from_chars("");
    assert!(boot(config).unwrap_err().to_string().contains("captcha.characters"));

    for (throttle, failures) in [(0, 10), (30, 0)] {
        let mut config = CaptchaConfig::php_defaults();
        config.throttle_per_minute = throttle;
        config.failure_limit_per_minute = failures;
        assert!(
            boot(config)
                .unwrap_err()
                .to_string()
                .contains("limits per minute must be positive")
        );
    }
}

#[test]
fn boot_checks_fonts() {
    let mut config = CaptchaConfig::php_defaults();
    #[cfg(feature = "bundled-assets")]
    {
        assert!(boot(config.clone()).is_ok());
        config.profile("without_fonts", Profile::default().fonts(Assets::Files(Vec::new())));
        assert!(
            boot(config.clone())
                .unwrap_err()
                .to_string()
                .contains("no usable fonts")
        );
    }
    #[cfg(not(feature = "bundled-assets"))]
    {
        assert!(
            boot(config.clone())
                .unwrap_err()
                .to_string()
                .contains("enable the `bundled-assets` feature or set `fonts`")
        );
    }
    config.fonts = Assets::Directory(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("missing-font-directory"));
    assert!(boot(config).unwrap_err().to_string().contains("missing-font-directory"));
}
