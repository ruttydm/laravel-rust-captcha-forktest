//! Challenge contention, expiry and transaction isolation on the supported stores.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test helpers fail on invalid setup"
)]

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use laravel::Application;
use laravel::cache::{MemoryStore, Store};
use laravel::config::cache::{DatabaseStore, RedisStore, StoreConfig};
use laravel::config::{database, redis};
use laravel::db::{self, sqlx::AssertSqlSafe};
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Json, Request};
use laravel::testing::{TestResponse, prelude::*};
use laravel_rust_captcha::{Attempts, CaptchaConfig, CaptchaManager, CaptchaServiceProvider, Error, Verdict, testing};
use serde_json::{Value, json};
use tokio::sync::{Barrier, Semaphore};
use tokio::task::JoinSet;

mod support;

const SUBMISSIONS: usize = 16;
const STORE: &str = "captcha-test";
const CONNECTION: &str = "captcha";
const ANSWER: &str = "right";

fn builder() -> ApplicationBuilder {
    support::app_builder(CaptchaServiceProvider::new())
        .with_envs([("APP_KEY", "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")])
        .with_config(|config, _| {
            let captcha = config.section_mut::<CaptchaConfig>();
            captcha.store = Some(STORE.into());
            captcha.failure_limit_per_minute = 1_000;
            for (name, attempts) in [
                ("default", Attempts::Limited(3)),
                ("unlimited", Attempts::Unlimited),
                ("short", Attempts::Limited(1)),
            ] {
                let mut profile = captcha.profiles.get("default").unwrap().clone();
                profile.attempts = attempts;
                if name == "short" {
                    profile.expire = Some(Duration::from_secs(1));
                }
                captcha.profile(name, profile);
            }
        })
}

fn memory(builder: ApplicationBuilder, store: impl Store) -> ApplicationBuilder {
    builder
        .with_config(|config, _| {
            config.cache.add_store(STORE, StoreConfig::Memory);
        })
        .booted(|_| async move {
            laravel::cache::manager().add_store(STORE, store);
        })
}

fn database(url: String, outer: String, table: String) -> ApplicationBuilder {
    builder().with_config(move |config, _| {
        // A single SQLite writer makes blocked operations reproducible. Keep the two PostgreSQL
        // pools small so the race measures checks rather than simultaneous connection startup.
        let connection = if url.starts_with("sqlite:") {
            database::ConnectionConfig::new(url).max_connections(1)
        } else {
            // Crash recovery is outside this test. Avoid timing filesystem flushes on the test DB.
            database::ConnectionConfig::new(url)
                .max_connections(2)
                .initialize("SET synchronous_commit = off")
        };
        let mut database = database::Database {
            default: "outer".into(),
            ..database::Database::default()
        };
        database.add_connection("outer", database::ConnectionConfig::new(outer).max_connections(1));
        database.add_connection(CONNECTION, connection);
        config.set(database);

        let mut store = DatabaseStore::new().connection(CONNECTION).table(table);
        store.prune_every = None;
        config.cache.add_store(STORE, store);
    })
}

async fn setup_database(app: &Application, table: &str) {
    app.scope(async || {
        let connection = db::connection(CONNECTION).unwrap();
        connection.query(AssertSqlSafe(format!(
            "CREATE TABLE {table} (key VARCHAR(255) PRIMARY KEY, value TEXT NOT NULL, expiration TIMESTAMP NOT NULL)"
        ))).statement().await.unwrap();
    })
    .await;
}

async fn seed(app: &Application, profile: &str) -> String {
    app.scope(async || testing::seed_keyed(profile, ANSWER).await.unwrap())
        .await
}

async fn check(app: &Application, profile: &str, key: &str, answer: &str) -> Verdict {
    check_result(app, profile, key, answer).await.unwrap()
}

async fn check_result(app: &Application, profile: &str, key: &str, answer: &str) -> Result<Verdict, Error> {
    app.scope(async || {
        laravel::resolve::<CaptchaManager>()
            .await
            .unwrap()
            .check_keyed(Ipv4Addr::LOCALHOST.into(), key, profile, answer)
            .await
    })
    .await
}

async fn race(apps: &[Application; 2], profile: &'static str, key: &str, answer: &'static str) -> Vec<Verdict> {
    let ready = Arc::new(Barrier::new(SUBMISSIONS));
    let mut tasks = JoinSet::new();
    for i in 0..SUBMISSIONS {
        let app = apps[i % apps.len()].clone();
        let key = key.to_owned();
        let ready = Arc::clone(&ready);
        tasks.spawn(async move {
            ready.wait().await;
            check(&app, profile, &key, answer).await
        });
    }
    tasks.join_all().await
}

async fn evict(app: &Application, key: &str) {
    app.scope(async || {
        assert!(laravel::cache::store(STORE).unwrap().forget(key).await.unwrap());
    })
    .await;
}

async fn exercise(backend: &str, apps: [Application; 2]) {
    for app in &apps {
        app.scope(async || {
            assert!(
                laravel::cache::store(STORE)
                    .unwrap()
                    .get::<String>("ready")
                    .await
                    .unwrap()
                    .is_none()
            );
        })
        .await;
    }
    let key = seed(&apps[0], "unlimited").await;
    let results = race(&apps, "unlimited", &key, ANSWER).await;
    assert_eq!(
        results.iter().filter(|v| v.passed()).count(),
        1,
        "{backend}: {results:?}"
    );
    assert_eq!(
        results.iter().filter(|v| **v == Verdict::Missing).count(),
        SUBMISSIONS - 1
    );

    let key = seed(&apps[0], "default").await;
    for (app, remaining) in apps.iter().zip([2, 1]) {
        assert_eq!(
            check(app, "default", &key, "wrong").await,
            Verdict::Wrong {
                remaining: Some(remaining)
            }
        );
    }
    let results = race(&apps, "default", &key, "wrong").await;
    assert_eq!(
        results
            .iter()
            .filter(|v| **v == Verdict::Wrong { remaining: Some(0) })
            .count(),
        1,
        "{backend}: {results:?}"
    );
    assert_eq!(
        results.iter().filter(|v| **v == Verdict::Exhausted).count(),
        SUBMISSIONS - 1
    );
    assert_eq!(check(&apps[1], "default", &key, ANSWER).await, Verdict::Exhausted);

    for namespace in ["c", "n"] {
        let key = seed(&apps[0], "default").await;
        evict(&apps[1], &format!("captcha:{namespace}:{key}")).await;
        assert_eq!(check(&apps[0], "default", &key, ANSWER).await, Verdict::Missing);
    }

    let live = seed(&apps[0], "short").await;
    assert_eq!(check(&apps[1], "short", &live, ANSWER).await, Verdict::Passed);
    let expired = seed(&apps[0], "short").await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    apps[1]
        .scope(async || {
            let store = laravel::cache::store(STORE).unwrap();
            assert!(!store.has(&format!("captcha:c:{expired}")).await.unwrap());
            assert_eq!(store.increment(&format!("captcha:n:{expired}"), 1).await.unwrap(), None);
        })
        .await;
    assert_eq!(check(&apps[1], "short", &expired, ANSWER).await, Verdict::Missing);
    eprintln!(
        "{backend}: {SUBMISSIONS} concurrent correct, 1 pass; {SUBMISSIONS} concurrent final attempts, 1 admitted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_memory() {
    let shared = MemoryStore::default();
    exercise(
        "memory",
        std::array::from_fn(|_| memory(builder(), shared.clone()).create()),
    )
    .await;
}

fn sqlite(path: &std::path::Path) -> String {
    format!("sqlite://{}?mode=rwc", path.display())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_cache_and_rollback_isolation() {
    let files = tempfile::tempdir().unwrap();
    let outer = sqlite(&files.path().join("app.sqlite"));
    let url = sqlite(&files.path().join("captcha.sqlite"));
    let apps = std::array::from_fn(|_| database(url.clone(), outer.clone(), "captcha_cache".into()).create());
    setup_database(&apps[0], "captcha_cache").await;
    exercise("SQLite", apps.clone()).await;
    let app = &apps[0];

    let key = seed(app, "default").await;
    app.scope(async || {
        let outer = db::default_connection().unwrap();
        outer
            .query("CREATE TABLE writes (id INTEGER)")
            .statement()
            .await
            .unwrap();
        let rollback: laravel::Result<()> = outer
            .transaction(async |tx| {
                tx.query("INSERT INTO writes VALUES (1)").statement().await?;
                let manager = laravel::resolve::<CaptchaManager>().await?;
                let verdict = manager
                    .check_keyed(Ipv4Addr::LOCALHOST.into(), &key, "default", "wrong")
                    .await
                    .unwrap();
                assert_eq!(verdict, Verdict::Wrong { remaining: Some(2) });
                Err(laravel::abort_with(400, "roll back the caller"))
            })
            .await;
        assert!(rollback.unwrap_err().to_string().contains("roll back the caller"));
        let count = outer
            .query("SELECT COUNT(*) FROM writes")
            .scalar::<i64>()
            .await
            .unwrap();
        assert_eq!(count, Some(0));
    })
    .await;
    assert_eq!(
        check(&apps[1], "default", &key, "wrong").await,
        Verdict::Wrong { remaining: Some(1) }
    );

    let key = seed(app, "default").await;
    app.scope(async || {
        let connection = db::connection(CONNECTION).unwrap();
        connection
            .query("CREATE TABLE writes (id INTEGER)")
            .statement()
            .await
            .unwrap();
        let start = Instant::now();
        connection
            .transaction(async |tx| {
                tx.query("INSERT INTO writes VALUES (1)").statement().await?;
                let manager = laravel::resolve::<CaptchaManager>().await?;
                let result = tokio::time::timeout(
                    Duration::from_secs(4),
                    manager.check_keyed(Ipv4Addr::LOCALHOST.into(), &key, "default", ANSWER),
                )
                .await
                .expect("checking waited on its caller's SQLite transaction");
                assert!(matches!(result, Err(Error::Timeout(_))), "{result:?}");
                Ok(())
            })
            .await
            .unwrap();
        assert!(start.elapsed() < Duration::from_secs(4));
    })
    .await;
    assert_eq!(check(&apps[1], "default", &key, ANSWER).await, Verdict::Passed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_cache() {
    let Ok(url) = std::env::var("CAPTCHA_TEST_POSTGRES_URL") else {
        eprintln!("skip PostgreSQL: CAPTCHA_TEST_POSTGRES_URL is unset");
        return;
    };
    let files = tempfile::tempdir().unwrap();
    let table = format!("captcha_test_{}", laravel::str::random(16).to_ascii_lowercase());
    let apps = std::array::from_fn(|_| {
        database(url.clone(), sqlite(&files.path().join("app.sqlite")), table.clone()).create()
    });
    setup_database(&apps[0], &table).await;
    exercise("PostgreSQL", apps.clone()).await;
    let key = seed(&apps[0], "default").await;
    apps[0]
        .scope(async || {
            let connection = db::connection(CONNECTION).unwrap();
            let rollback: laravel::Result<()> = connection
                .transaction(async |tx| {
                    tx.query(AssertSqlSafe(format!(
                    "INSERT INTO {table} (key, value, expiration) VALUES ('caller-write', 'test', CURRENT_TIMESTAMP)"
                )))
                .statement()
                .await?;
                    let manager = laravel::resolve::<CaptchaManager>().await?;
                    assert_eq!(
                        manager
                            .check_keyed(Ipv4Addr::LOCALHOST.into(), &key, "default", "wrong")
                            .await
                            .unwrap(),
                        Verdict::Wrong { remaining: Some(2) }
                    );
                    Err(laravel::abort_with(400, "roll back the caller"))
                })
                .await;
            assert!(rollback.unwrap_err().to_string().contains("roll back the caller"));
            assert_eq!(
                connection
                    .query(AssertSqlSafe(format!(
                        "SELECT COUNT(*) FROM {table} WHERE key = 'caller-write'"
                    )))
                    .scalar::<i64>()
                    .await
                    .unwrap(),
                Some(0)
            );
        })
        .await;
    assert_eq!(
        check(&apps[1], "default", &key, "wrong").await,
        Verdict::Wrong { remaining: Some(1) }
    );
    apps[0]
        .scope(async || {
            db::connection(CONNECTION)
                .unwrap()
                .query(AssertSqlSafe(format!("DROP TABLE {table}")))
                .statement()
                .await
                .unwrap();
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redis_cache() {
    let Ok(url) = std::env::var("CAPTCHA_TEST_REDIS_URL") else {
        eprintln!("skip Redis: CAPTCHA_TEST_REDIS_URL is unset");
        return;
    };
    let prefix = format!("captcha_test_{}:", laravel::str::random(16));
    let apps = std::array::from_fn(|_| {
        let (url, prefix) = (url.clone(), prefix.clone());
        builder()
            .with_config(move |config, _| {
                let mut redis = redis::Redis::default();
                redis.add_connection(CONNECTION, redis::ConnectionConfig::new(url));
                config.set(redis);
                config.cache.prefix = prefix;
                config.cache.add_store(STORE, RedisStore::new().connection(CONNECTION));
            })
            .create()
    });
    exercise("Redis", apps).await;
}

#[derive(Clone, Copy, PartialEq)]
enum Operation {
    CurrentWrite,
    RecordRemoval,
    RecordRead,
}

struct Gate {
    reached: Semaphore,
    resume: Semaphore,
}

type ArmedGate = (Operation, Arc<Gate>);

#[derive(Clone)]
struct GatedStore {
    memory: MemoryStore,
    armed: Arc<Mutex<Option<ArmedGate>>>,
    fail_next_read: Arc<AtomicBool>,
}

impl GatedStore {
    fn new() -> Self {
        Self {
            memory: MemoryStore::default(),
            armed: Arc::new(Mutex::new(None)),
            fail_next_read: Arc::default(),
        }
    }

    fn pause_next(&self, operation: Operation) -> Arc<Gate> {
        let gate = Arc::new(Gate {
            reached: Semaphore::new(0),
            resume: Semaphore::new(0),
        });
        assert!(
            self.armed
                .lock()
                .unwrap()
                .replace((operation, Arc::clone(&gate)))
                .is_none()
        );
        gate
    }

    async fn pause(&self, operation: Operation) {
        let gate = {
            let mut armed = self.armed.lock().unwrap();
            if armed.as_ref().is_some_and(|(next, _)| *next == operation) {
                armed.take().map(|(_, gate)| gate)
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            gate.reached.add_permits(1);
            gate.resume.acquire().await.unwrap().forget();
        }
    }
}

impl Store for GatedStore {
    async fn get(&self, key: &str) -> laravel::Result<Option<String>> {
        if key.contains("captcha:c:") {
            if self.fail_next_read.swap(false, Ordering::AcqRel) {
                return Err(laravel::abort_with(500, "injected challenge read failure"));
            }
            self.pause(Operation::RecordRead).await;
        }
        self.memory.get(key).await
    }

    async fn put(&self, key: &str, value: String, ttl: Duration) -> laravel::Result<()> {
        self.memory.put(key, value, ttl).await?;
        if key.contains("captcha:s:") {
            self.pause(Operation::CurrentWrite).await;
        }
        Ok(())
    }

    async fn add(&self, key: &str, value: String, ttl: Duration) -> laravel::Result<bool> {
        self.memory.add(key, value, ttl).await
    }

    async fn increment(&self, key: &str, by: i64) -> laravel::Result<Option<i64>> {
        self.memory.increment(key, by).await
    }

    async fn forget(&self, key: &str) -> laravel::Result<bool> {
        if key.contains("captcha:c:") {
            self.pause(Operation::RecordRemoval).await;
        }
        self.memory.forget(key).await
    }

    async fn flush(&self) -> laravel::Result<()> {
        self.memory.flush().await
    }
}

async fn session_check(request: Request) -> laravel::Result<Json<Value>> {
    let verdict = laravel_rust_captcha::check(&request, "default", request.header("x-answer").unwrap()).await?;
    Ok(Json(json!(verdict.passed())))
}

async fn set_answer(app: &Application, answer: &str) {
    app.scope(async || testing::fix_answers(answer).await.unwrap()).await;
}

async fn post(app: &Application, image: &TestResponse, answer: &str) -> bool {
    app.post("/check")
        .with_cookies_from(image)
        .header("x-answer", answer)
        .await
        .assert_ok()
        .json()
        == true
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_outlives_reordered_responses_and_an_in_flight_check() {
    let store = GatedStore::new();
    let app = memory(builder(), store.clone())
        .with_routing(|routes, _| {
            routes.web(|routes| {
                routes.get("/form", || async {});
                routes.post("/check", session_check);
            });
        })
        .create();
    let form = app.get("/form").await;

    set_answer(&app, "first").await;
    let first_gate = store.pause_next(Operation::CurrentWrite);
    let first = tokio::spawn(app.get("/captcha").with_cookies_from(&form).into_future());
    tokio::time::timeout(Duration::from_secs(1), first_gate.reached.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    set_answer(&app, "second").await;
    let second = app.get("/captcha").with_cookies_from(&form).await;
    second.assert_ok();
    first_gate.resume.add_permits(1);
    let first = first.await.unwrap();
    first.assert_ok();
    assert!(!post(&app, &first, "first").await);

    let check_gate = store.pause_next(Operation::RecordRemoval);
    let checking = tokio::spawn(
        app.post("/check")
            .with_cookies_from(&second)
            .header("x-answer", "second")
            .into_future(),
    );
    tokio::time::timeout(Duration::from_secs(1), check_gate.reached.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    set_answer(&app, "third").await;
    let third = app.get("/captcha").with_cookies_from(&second).await;
    third.assert_ok();
    check_gate.resume.add_permits(1);
    checking.await.unwrap().assert_ok().assert_exact_json(false);
    assert!(post(&app, &third, "third").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_check_cannot_admit_another_final_attempt() {
    let store = GatedStore::new();
    let app = memory(builder(), store.clone())
        .with_config(|config, _| {
            let captcha = config.section_mut::<CaptchaConfig>();
            captcha.failure_limit_per_minute = 1;
            let mut profile = captcha.profiles.get("default").unwrap().clone();
            profile.attempts = Attempts::Limited(1);
            captcha.profile("default", profile);
        })
        .create();
    let key = seed(&app, "default").await;
    let gate = store.pause_next(Operation::RecordRemoval);
    let checking = tokio::spawn({
        let app = app.clone();
        let key = key.clone();
        async move { check(&app, "default", &key, ANSWER).await }
    });
    tokio::time::timeout(Duration::from_secs(1), gate.reached.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    checking.abort();
    assert!(checking.await.unwrap_err().is_cancelled());

    // The check's caller is gone. The background task must still return its reservation.
    tokio::time::timeout(
        Duration::from_secs(1),
        app.scope(async || {
            let limit = laravel::rate_limit::Limit::per(1, Duration::from_secs(60));
            while laravel::rate_limit::check("captcha:fail:default:127.0.0.1", limit)
                .await
                .unwrap()
                .is_err()
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }),
    )
    .await
    .expect("the cancelled check did not return its failure quota");
    assert_eq!(check(&app, "default", &key, ANSWER).await, Verdict::Exhausted);
    gate.resume.add_permits(1);
    assert_eq!(check(&app, "default", &key, ANSWER).await, Verdict::Exhausted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_checks_reserve_the_failure_quota_before_reading_the_challenge() {
    let store = GatedStore::new();
    let app = memory(builder(), store.clone())
        .with_config(|config, _| {
            let captcha = config.section_mut::<CaptchaConfig>();
            captcha.failure_limit_per_minute = 1;
            let mut profile = captcha.profiles.get("unlimited").unwrap().clone();
            profile.math = true;
            captcha.profile("math", profile);
        })
        .create();
    let key = app
        .scope(async || testing::seed_keyed("math", "24").await.unwrap())
        .await;
    let gate = store.pause_next(Operation::RecordRead);
    let admitted = tokio::spawn({
        let app = app.clone();
        let key = key.clone();
        async move { check(&app, "math", &key, "23").await }
    });
    tokio::time::timeout(Duration::from_secs(1), gate.reached.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    let apps = [app.clone(), app.clone()];
    let results = race(&apps, "math", &key, "25").await;
    assert_eq!(results, vec![Verdict::Throttled; SUBMISSIONS]);
    assert_eq!(check(&app, "math", &key, "24").await, Verdict::Throttled);
    gate.resume.add_permits(1);
    assert_eq!(admitted.await.unwrap(), Verdict::Wrong { remaining: None });
    assert_eq!(check(&app, "math", &key, "24").await, Verdict::Throttled);
}

#[tokio::test]
async fn a_store_error_returns_the_failure_quota_reservation() {
    let store = GatedStore::new();
    let app = memory(builder(), store.clone())
        .with_config(|config, _| config.section_mut::<CaptchaConfig>().failure_limit_per_minute = 1)
        .create();
    let key = seed(&app, "default").await;
    store.fail_next_read.store(true, Ordering::Release);
    assert!(matches!(
        check_result(&app, "default", &key, "wrong").await,
        Err(Error::Store(_))
    ));
    assert_eq!(
        check(&app, "default", &key, "wrong").await,
        Verdict::Wrong { remaining: Some(2) },
    );
    assert_eq!(check(&app, "default", &key, ANSWER).await, Verdict::Throttled);
}

#[cfg(feature = "database")]
#[tokio::test]
async fn production_refuses_replicas_and_the_app_sqlite_connection() {
    for replica in [true, false] {
        let app = builder()
            .with_config(move |config, _| {
                config.app.env = laravel::config::app::Environment::Production;
                let mut database = database::Database {
                    default: CONNECTION.into(),
                    ..database::Database::default()
                };
                if replica {
                    database.add_connection(
                        CONNECTION,
                        database::ConnectionConfig::new("postgres://writer/captcha")
                            .read(database::Endpoint::hosts(["replica"])),
                    );
                } else {
                    database.add_connection(CONNECTION, database::ConnectionConfig::new("sqlite::memory:"));
                }
                config.set(database);
                config.cache.add_store(STORE, DatabaseStore::new());
            })
            .create();
        let error = app.boot().await.unwrap_err();
        let expected = if replica {
            "writer-only connection"
        } else {
            "separate SQLite file"
        };
        assert!(error.to_string().contains(expected), "{error}");
    }
}
