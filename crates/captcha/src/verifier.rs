//! The verifier: a keyed hash of a challenge's answer, so the answer itself is never stored.
//!
//! This is the shared design of the Rust and Go ports ("Captcha: plan", Verifier). Both pass the
//! known-answer vectors in `conformance/fixtures/verifier.json`.
//!
//! PHP's mews/captcha bcrypt-hashes the answer instead, and with `encrypt` off hands that hash to API
//! clients, who can then check guesses offline.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// The domain-separation label for the subkey.
pub const LABEL: &str = "laravel-captcha/v1/verifier";

/// Submitted answers longer than this many bytes are always wrong, before any other work.
pub const MAX_INPUT_BYTES: usize = 256;

/// The keys a verifier is made and checked with: the subkey of the current app key, then the subkeys of
/// the previous keys, so rotating `APP_KEY` doesn't invalidate open challenges.
#[derive(Clone)]
pub struct Keys {
    current: [u8; 32],
    previous: Vec<[u8; 32]>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys")
            .field("previous", &self.previous.len())
            .finish_non_exhaustive()
    }
}

/// The app key is missing, empty or not valid base64 after its `base64:` prefix.
#[derive(Debug, thiserror::Error)]
#[error("the captcha needs APP_KEY: {0}")]
pub struct KeyError(&'static str);

impl Keys {
    /// Derives the subkeys from the app key (`APP_KEY`) and the previous keys (`APP_PREVIOUS_KEYS`).
    ///
    /// A key with a `base64:` prefix is decoded; any other key is used as its UTF-8 bytes, as Laravel does.
    pub fn from_app_keys(current: Option<&str>, previous: &[String]) -> Result<Self, KeyError> {
        let current = current.filter(|key| !key.is_empty()).ok_or(KeyError("it isn't set"))?;
        Ok(Self {
            current: subkey(&key_bytes(current)?),
            previous: previous
                .iter()
                .filter(|key| !key.is_empty())
                .map(|key| key_bytes(key).map(|bytes| subkey(&bytes)))
                .collect::<Result<_, _>>()?,
        })
    }

    /// The verifier for a normalized answer, with the current key, as 32 bytes.
    #[must_use]
    pub fn make(&self, id: &str, profile: &str, normalized_answer: &str) -> [u8; 32] {
        mac(&self.current, id, profile, normalized_answer)
            .finalize()
            .into_bytes()
            .into()
    }

    /// Whether `normalized_input` matches `verifier` under the current or a previous key. Constant-time
    /// for each key.
    #[must_use]
    pub fn verify(&self, id: &str, profile: &str, normalized_input: &str, verifier: &[u8]) -> bool {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .any(|key| mac(key, id, profile, normalized_input).verify_slice(verifier).is_ok())
    }
}

fn key_bytes(key: &str) -> Result<Vec<u8>, KeyError> {
    let bytes = match key.strip_prefix("base64:") {
        Some(encoded) => STANDARD
            .decode(encoded)
            .map_err(|_| KeyError("its base64 doesn't decode"))?,
        None => key.as_bytes().to_vec(),
    };
    if bytes.is_empty() {
        return Err(KeyError("it is empty"));
    }
    Ok(bytes)
}

#[allow(clippy::expect_used, reason = "HMAC accepts keys of every length")]
fn hmac(key: &[u8]) -> HmacSha256 {
    <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length")
}

/// `HMAC-SHA256(app_key, LABEL)`.
fn subkey(app_key: &[u8]) -> [u8; 32] {
    let mut mac = hmac(app_key);
    mac.update(LABEL.as_bytes());
    mac.finalize().into_bytes().into()
}

/// `HMAC-SHA256(subkey, u32be(len id) ‖ id ‖ u32be(len profile) ‖ profile ‖ u32be(len answer) ‖ answer)`.
fn mac(subkey: &[u8; 32], id: &str, profile: &str, answer: &str) -> HmacSha256 {
    let mut mac = hmac(subkey);
    for part in [id, profile, answer] {
        #[allow(
            clippy::expect_used,
            reason = "ids, validated profile names and normalized answers fit in u32"
        )]
        let len = u32::try_from(part.len()).expect("the verifier parts have bounded lengths");
        mac.update(&len.to_be_bytes());
        mac.update(part.as_bytes());
    }
    mac
}

/// Normalizes an answer or a submitted input: `None` when the raw input is over [`MAX_INPUT_BYTES`]
/// or when it contains U+FFFD (the framework's replacement for malformed UTF-8).
/// Otherwise it is trimmed of ASCII whitespace (space, tab, LF, FF, CR) and, unless `sensitive`,
/// lowercased one character at a time with Unicode's full lowercase mapping and no context.
///
/// PHP lowercases with `Str::lower` (`mb_strtolower`) and doesn't trim; Laravel's `TrimStrings`
/// middleware usually trims the input first.
#[must_use]
pub fn normalize(input: &str, sensitive: bool) -> Option<String> {
    if input.len() > MAX_INPUT_BYTES || input.contains('\u{fffd}') {
        return None;
    }
    let trimmed = input.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\x0C' | '\r'));
    Some(if sensitive {
        trimmed.to_owned()
    } else {
        trimmed.chars().flat_map(char::to_lowercase).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_known_answer_vectors() {
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../../../conformance/fixtures/verifier.json")).unwrap();
        assert_eq!(fixtures["label"], LABEL);
        assert_eq!(fixtures["max_input_bytes"], MAX_INPUT_BYTES);
        for whitespace in fixtures["trim"].as_array().unwrap() {
            let space = whitespace.as_str().unwrap();
            assert_eq!(normalize(&format!("{space}a{space}"), true).as_deref(), Some("a"));
        }
        let hex = crate::store::encode_hex;
        let keys = |vector: &serde_json::Value| Keys::from_app_keys(vector["app_key"].as_str(), &[]).unwrap();
        for vector in fixtures["subkeys"].as_array().unwrap() {
            assert_eq!(hex(&keys(vector).current), vector["subkey_hex"]);
        }
        for vector in fixtures["vectors"].as_array().unwrap() {
            let sensitive = vector["sensitive"].as_bool().unwrap();
            let answer = normalize(vector["answer"].as_str().unwrap(), sensitive).unwrap();
            let raw = vector["input"].as_str();
            if let Some(hex) = vector["input_hex"].as_str() {
                let bytes = crate::store::decode_hex(hex).unwrap();
                assert_eq!(
                    std::str::from_utf8(&bytes).ok(),
                    raw,
                    "fixture input bytes disagree with the text"
                );
            } else {
                assert!(raw.is_some(), "fixture must supply input text or input_hex");
            }
            let input = raw.and_then(|input| normalize(input, sensitive));
            assert_eq!(answer, vector["normalized_answer"]);
            assert_eq!(input.as_deref(), vector["normalized_input"].as_str());
            let (id, profile) = (vector["id"].as_str().unwrap(), vector["profile"].as_str().unwrap());
            let keys = keys(vector);
            let verifier = keys.make(id, profile, &answer);
            assert_eq!(hex(&verifier), vector["verifier_hex"]);
            assert_eq!(
                input.is_some_and(|input| keys.verify(id, profile, &input, &verifier)),
                vector["passes"].as_bool().unwrap()
            );
        }

        let binding = &fixtures["profile_binding"];
        let id = binding["id"].as_str().unwrap();
        let answer = binding["answer"].as_str().unwrap();
        let keys_for_binding = keys(binding);
        let verifier = keys_for_binding.make(id, "default", answer);
        assert_eq!(hex(&verifier), binding["verifier_default_hex"]);
        assert_eq!(
            hex(&keys_for_binding.make(id, "contact", answer)),
            binding["verifier_contact_hex"]
        );
        assert!(!keys_for_binding.verify(id, "contact", answer, &verifier));

        let rotated = &fixtures["previous_key"];
        let previous_keys: Vec<String> = serde_json::from_value(rotated["previous_keys"].clone()).unwrap();
        let (id, profile, answer) = (
            rotated["id"].as_str().unwrap(),
            rotated["profile"].as_str().unwrap(),
            rotated["answer"].as_str().unwrap(),
        );
        let verifier = Keys::from_app_keys(rotated["issued_with"].as_str(), &[])
            .unwrap()
            .make(id, profile, answer);
        assert_eq!(hex(&verifier), rotated["verifier_hex"]);
        assert!(!keys(rotated).verify(id, profile, answer, &verifier));
        assert_eq!(
            Keys::from_app_keys(rotated["app_key"].as_str(), &previous_keys)
                .unwrap()
                .verify(id, profile, answer, &verifier),
            rotated["passes"].as_bool().unwrap()
        );
    }

    #[test]
    fn refuses_empty_app_keys() {
        for key in [None, Some(""), Some("base64:")] {
            assert!(Keys::from_app_keys(key, &[]).is_err());
        }
    }

    #[test]
    fn rejects_the_replacement_character() {
        assert_eq!(normalize("good\u{fffd}", false), None);
        assert_eq!(normalize("good\u{fffd}", true), None);
    }

    #[test]
    fn lowercases_without_context() {
        assert_eq!(normalize("ΣΣ", false).as_deref(), Some("σσ"));
        assert_eq!(normalize("İ", false).as_deref(), Some("i\u{307}"));
        assert_eq!(normalize("\u{a0}a", false).as_deref(), Some("\u{a0}a"));
        assert_eq!(normalize(" aB\r\n", true).as_deref(), Some("aB"));
    }

    #[test]
    fn the_limit_applies_to_the_raw_input() {
        assert_eq!(
            normalize(&format!("{}abc", " ".repeat(253)), false).as_deref(),
            Some("abc")
        );
        assert_eq!(normalize(&format!("{}abc", " ".repeat(254)), false), None);
    }
}
