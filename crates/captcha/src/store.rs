//! The challenge store: records, attempt counters and the current session challenge, in a cache store
//! shared between processes.
//!
//! Every operation runs in a background context, so it never joins a database transaction the caller has
//! open, and is bounded by a timeout. Failures are errors, never passes.

use std::future::Future;
use std::time::Duration;

use laravel::cache::Repository;
use sha2::{Digest, Sha256};

use crate::challenge::{Error, Mode, Record, Verdict};
use crate::verifier::Keys;

/// How long a store operation may take before the check fails closed.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub(crate) struct ChallengeStore {
    name: Option<String>,
    timeout: Duration,
}

/// Milliseconds since the Unix epoch on the framework clock (which tests can move).
pub(crate) fn now_ms() -> i64 {
    laravel::now().timestamp().as_millisecond()
}

fn record_key(id: &str) -> String {
    format!("captcha:c:{id}")
}

fn counter_key(id: &str) -> String {
    format!("captcha:n:{id}")
}

/// The key of a session's current challenge for a profile. The session id is hashed, so it never
/// appears in the store.
fn current_key(session_id: &str, profile: &str) -> String {
    let hash = Sha256::digest(session_id.as_bytes());
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("captcha:s:{hex}:{profile}")
}

impl ChallengeStore {
    pub(crate) fn new(name: Option<String>) -> Self {
        Self { name, timeout: TIMEOUT }
    }

    fn repository(name: Option<&str>) -> laravel::Result<Repository> {
        match name {
            Some(name) => laravel::cache::store(name),
            None => laravel::cache::manager().default_store(),
        }
    }

    /// Runs `operation` on the store in a background context, outside any transaction the caller has
    /// open, and waits at most the timeout for its result.
    async fn isolated<T, F, Fut>(&self, operation: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: FnOnce(Repository) -> Fut + Send + 'static,
        Fut: Future<Output = laravel::Result<T>> + Send + 'static,
    {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let name = self.name.clone();
        laravel::task::background(async move {
            let result = match Self::repository(name.as_deref()) {
                Ok(repository) => operation(repository).await,
                Err(error) => Err(error),
            };
            let _ = sender.send(result);
            Ok(())
        })
        .map_err(|error| Error::Background(error.to_string()))?;
        match tokio::time::timeout(self.timeout, receiver).await {
            Ok(Ok(result)) => result.map_err(Error::Store),
            Ok(Err(_)) => Err(Error::Background("the store operation was dropped".into())),
            Err(_) => Err(Error::Timeout(self.timeout)),
        }
    }

    /// Stores a new challenge: its attempt counter first (for a limited policy), then its record. Both
    /// live until the deadline.
    pub(crate) async fn put(&self, record: Record, ttl: Duration) -> Result<(), Error> {
        self.isolated(move |cache| async move {
            if record.max_attempts.is_some() {
                cache.put(&counter_key(&record.id), 0_i64, ttl).await?;
            }
            cache.put(&record_key(&record.id), &record, ttl).await
        })
        .await
    }

    /// Makes `id` the session's current challenge for `profile`. The last write wins.
    pub(crate) async fn set_current(
        &self,
        session_id: &str,
        profile: &str,
        id: &str,
        ttl: Duration,
    ) -> Result<(), Error> {
        let key = current_key(session_id, profile);
        let id = id.to_owned();
        self.isolated(move |cache| async move { cache.put(&key, id, ttl).await })
            .await
    }

    /// The session's current challenge for `profile`.
    pub(crate) async fn current(&self, session_id: &str, profile: &str) -> Result<Option<String>, Error> {
        let key = current_key(session_id, profile);
        self.isolated(move |cache| async move { cache.get::<String>(&key).await })
            .await
    }

    /// Removes the session's current challenge for `profile` if it is still `id`.
    pub(crate) async fn clear_current(&self, session_id: &str, profile: &str, id: &str) -> Result<(), Error> {
        let key = current_key(session_id, profile);
        let id = id.to_owned();
        self.isolated(move |cache| async move {
            if cache.get::<String>(&key).await?.as_deref() == Some(id.as_str()) {
                cache.forget(&key).await?;
            }
            Ok(())
        })
        .await
    }

    /// Checks the submitted `input` against challenge `id`, following the shared consumption contract: at
    /// most one pass, every comparison counted.
    pub(crate) async fn consume(
        &self,
        id: &str,
        mode: Mode,
        profile: &str,
        keys: Keys,
        input: String,
    ) -> Result<Verdict, Error> {
        let id = id.to_owned();
        let profile = profile.to_owned();
        self.isolated(move |cache| async move {
            let Some(record) = cache.get::<Record>(&record_key(&id)).await? else {
                return Ok(Verdict::Missing);
            };
            if record.id != id || record.mode != mode {
                return Ok(Verdict::Missing);
            }
            if record.profile != profile {
                return Ok(Verdict::ProfileMismatch);
            }
            if now_ms() >= record.deadline_ms {
                return Ok(Verdict::Expired);
            }
            let used = match record.max_attempts {
                Some(max) => match cache.increment(&counter_key(&id), 1).await? {
                    None => return Ok(Verdict::Missing),
                    Some(used) if used > i64::from(max) => return Ok(Verdict::Exhausted),
                    Some(used) => Some((max, used)),
                },
                None => None,
            };
            let normalized = crate::verifier::normalize(&input, record.sensitive);
            let correct = normalized.as_deref().is_some_and(|input| {
                decode_hex(&record.verifier).is_some_and(|verifier| keys.verify(&id, &profile, input, &verifier))
            });
            if !correct {
                let remaining = used.map(|(max, used)| u32::try_from(i64::from(max) - used).unwrap_or(0));
                return Ok(Verdict::Wrong { remaining });
            }
            if !cache.forget(&record_key(&id)).await? {
                return Ok(Verdict::Missing);
            }
            if record.max_attempts.is_some() {
                cache.forget(&counter_key(&id)).await?;
            }
            Ok(if now_ms() >= record.deadline_ms {
                Verdict::Expired
            } else {
                Verdict::Passed
            })
        })
        .await
    }

    /// Runs a closure on the store, isolated like every other operation (for the rate limits).
    pub(crate) async fn with<T, F, Fut>(&self, operation: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = laravel::Result<T>> + Send + 'static,
    {
        self.isolated(move |_| operation()).await
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}
