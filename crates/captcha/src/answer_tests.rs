use std::collections::BTreeSet;

use serde_json::Value;

use super::*;
use crate::config::CaptchaConfig;

#[test]
fn sampled_answers_use_php_profile_alphabets_and_lengths() {
    let fixture: Value = serde_json::from_str(include_str!("../../../conformance/fixtures/answers.json")).unwrap();
    let config = CaptchaConfig::php_defaults();
    for (name, profile) in config.profiles.iter() {
        let row = &fixture[name];
        assert_eq!(row["math"].as_bool(), Some(profile.math), "{name}");
        assert_eq!(row["sensitive"].as_bool(), Some(profile.sensitive), "{name}");
        assert_eq!(row["length"].as_u64(), Some(u64::from(profile.length)), "{name}");
        let expected = row["alphabet"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        for _ in 0..1024 {
            let answer = Answer::generate(profile, config.characters_for(profile));
            assert_eq!(answer.drawn.len(), profile.length as usize, "{name}");
            assert_eq!(answer.expected, answer.drawn.concat(), "{name}");
            for unit in answer.drawn {
                assert!(expected.contains(unit.as_str()), "{name}: {unit}");
                seen.insert(unit);
            }
        }
        // Even mini draws 3072 units. Missing any normalized alphabet unit is negligible.
        assert_eq!(
            seen.iter().map(String::as_str).collect::<BTreeSet<_>>(),
            expected,
            "{name}"
        );
    }
}

#[test]
fn math_answers_match_php_expression_and_ranges() {
    let fixture: Value = serde_json::from_str(include_str!("../../../conformance/fixtures/answers.json")).unwrap();
    let row = &fixture["mathy"];
    let profile = Profile::default().math(true);
    let bounds = |operand: &str| row[operand][0].as_u64().unwrap()..=row[operand][1].as_u64().unwrap();
    for _ in 0..256 {
        let answer = Answer::generate(&profile, &Characters::upstream());
        let drawn = answer.drawn.concat();
        let (x, y) = drawn.strip_suffix(" = ").unwrap().split_once(" + ").unwrap();
        let x: u64 = x.parse().unwrap();
        let y: u64 = y.parse().unwrap();
        assert_eq!(answer.drawn, drawn.chars().map(String::from).collect::<Vec<_>>());
        assert_eq!(
            drawn,
            row["expression"]
                .as_str()
                .unwrap()
                .replace("{x}", &x.to_string())
                .replace("{y}", &y.to_string())
        );
        assert!(bounds("x").contains(&x) && bounds("y").contains(&y), "{drawn}");
        assert_eq!(answer.expected, (x + y).to_string());
    }
}
