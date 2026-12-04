//! Shared PHP parity scenarios exercised through the package routes and helpers.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test helpers fail on invalid setup"
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use laravel::http::{Json, Method, Request, StatusCode};
use laravel::session::Session;
use laravel::testing::{TestResponse, prelude::*};
use laravel::validation::{Rule, Rules, ValidatesRequest};
use laravel_rust_captcha::{
    Attempts, Captcha, CaptchaConfig, CaptchaServiceProvider, DefaultRenderer, Image, RenderInput, Renderer, check,
    check_keyed,
};
use serde::Deserialize;
use serde_json::{Value, json};

mod support;

#[derive(Deserialize)]
struct Cases {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(default)]
    config: BTreeMap<String, Value>,
    #[serde(default)]
    boot_config: BTreeMap<String, Value>,
    #[serde(default)]
    freeze_time: bool,
    #[serde(default)]
    fork: bool,
    steps: Vec<Value>,
}

#[derive(Deserialize)]
struct Differences {
    differences: Vec<Difference>,
}

#[derive(Deserialize)]
struct Difference {
    fixture: String,
    step: Option<usize>,
    ports: Value,
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Option<Observation>>>);

struct Observation {
    answer: String,
    size: Value,
    lines: u32,
    font_colors: Vec<String>,
}

impl Renderer for Recorder {
    fn render(&self, input: &RenderInput<'_>) -> Result<Image, String> {
        let image = DefaultRenderer.render(input)?;
        let text = input.drawn.concat();
        let answer = if input.profile.math {
            let terms: Vec<_> = text.split_whitespace().collect();
            assert_eq!(terms[1], "+");
            assert_eq!(terms[3], "=");
            let x = terms[0].parse::<u32>().unwrap();
            let y = terms[2].parse::<u32>().unwrap();
            assert!((10..=30).contains(&x) && (1..=9).contains(&y));
            (x + y).to_string()
        } else {
            text
        };
        let decoded = image::load_from_memory(&image.bytes).unwrap();
        let size = json!([decoded.width(), decoded.height(), image.content_type]);
        *self.0.lock().unwrap() = Some(Observation {
            answer,
            size,
            lines: input.profile.lines,
            font_colors: input.profile.font_colors.clone(),
        });
        Ok(image)
    }
}

#[derive(Deserialize, laravel::validation::Validate)]
struct Form {
    captcha: Option<String>,
}

impl ValidatesRequest for Form {
    async fn authorize(_: &Request) -> laravel::Result<bool> {
        Ok(true)
    }

    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let profile = request.header("x-profile").unwrap();
        let rule = match request.header("x-rule").unwrap() {
            "captcha" => Captcha::session(),
            "captcha_api" => Captcha::keyed(),
            "required|captcha" => {
                return Ok(rules.field("captcha", (Rule::required(), Captcha::session().profile(profile))));
            }
            name => panic!("unknown rule {name}"),
        };
        Ok(rules.field("captcha", [rule.profile(profile)]))
    }
}

async fn validate(request: Request) -> laravel::Result<Json<bool>> {
    let form = request.validate::<Form>().await?;
    Ok(Json(form.captcha.is_some()))
}

#[laravel::input]
struct Check {
    value: String,
}

async fn session_check(request: Request) -> laravel::Result<Json<bool>> {
    let input: Check = request.parse()?;
    Ok(Json(
        check(&request, request.header("x-profile").unwrap(), &input.value)
            .await?
            .passed(),
    ))
}

async fn facade_create(request: Request) -> laravel::Result<Json<bool>> {
    laravel_rust_captcha::issue(&request, request.header("x-profile").unwrap()).await?;
    Ok(Json(true))
}

struct CaseRun {
    app: Application,
    recorder: Recorder,
    cookies: Option<TestResponse>,
    answers: HashMap<String, String>,
    keys: HashMap<String, String>,
    last_image: Option<Observation>,
}

impl CaseRun {
    fn new(case: &Case) -> Self {
        let recorder = Recorder::default();
        let settings: BTreeMap<_, _> = case
            .config
            .iter()
            .chain(&case.boot_config)
            .map(|(key, value)| (key.strip_prefix("captcha.").unwrap().to_owned(), value.clone()))
            .collect();
        let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
        let settings = serde_json::to_string(&settings)
            .unwrap()
            .replace("{assets}", assets.to_str().unwrap());
        let config = CaptchaConfig::from_php_json(&settings).unwrap();
        let fork = case.fork;
        let app = support::app_builder(CaptchaServiceProvider::new().renderer(recorder.clone()))
            .with_config(move |app, _| {
                let target = app.section_mut::<CaptchaConfig>();
                target.disable = config.disable;
                for (name, profile) in config.profiles.iter() {
                    target.profile(name, profile.clone());
                }
                if fork {
                    let mut profile = target.profiles.get("default").unwrap().clone();
                    profile.attempts = Attempts::Unlimited;
                    profile.expire = None;
                    target.profile("default", profile);
                }
            })
            .with_routing(|routes, _| {
                routes.web(|route| {
                    route.post("/case/check", session_check);
                    route.post("/case/rule", validate);
                    route.get("/case/session", |session: Session| async move {
                        let has_marker = session
                            .get::<Value>("_captcha")
                            .and_then(|value| value.as_object().map(|map| !map.is_empty()))
                            .unwrap_or(false);
                        Json(has_marker)
                    });
                    route.get("/case/facade", facade_create);
                });
            })
            .create();
        if case.freeze_time {
            app.freeze_time();
        }
        Self {
            app,
            recorder,
            cookies: None,
            answers: HashMap::new(),
            keys: HashMap::new(),
            last_image: None,
        }
    }

    fn value(&self, value: &Value) -> Option<String> {
        if value.is_null() {
            return None;
        }
        if let Some(text) = value.as_str().or_else(|| value["literal"].as_str()) {
            return Some(text.to_owned());
        }
        if let Some(key) = value["key_of"].as_str() {
            return Some(self.keys[key].clone());
        }
        let answer = &self.answers[value["from"].as_str().expect("answer reference")];
        Some(match value["transform"].as_str() {
            None => answer.clone(),
            Some("upper") => answer.to_uppercase(),
            Some("lower") => answer.to_lowercase(),
            Some("pad") => format!("  {answer}  "),
            Some("swapcase") => answer
                .chars()
                .flat_map(|ch| {
                    if ch.is_uppercase() {
                        ch.to_lowercase().collect::<Vec<_>>()
                    } else {
                        ch.to_uppercase().collect()
                    }
                })
                .collect(),
            other => panic!("unknown transform {other:?}"),
        })
    }

    fn remember_cookies(&mut self, response: TestResponse) {
        if response.header("set-cookie").is_some() {
            self.cookies = Some(response);
        }
    }

    async fn step(&mut self, step: &Value) -> Value {
        let profile = step["profile"].as_str().unwrap_or("default");
        let cookie = |request: laravel::testing::TestRequest| match &self.cookies {
            Some(response) => request.with_cookies_from(response),
            None => request,
        };
        match step["op"].as_str().unwrap() {
            "issue" | "request" => {
                let issue = step["op"] == "issue";
                let via_api = step["via"] == "api";
                let path = if issue {
                    if via_api {
                        format!("/captcha/api/{profile}")
                    } else {
                        format!("/captcha/{profile}")
                    }
                } else {
                    step["path"].as_str().unwrap().to_owned()
                };
                let response = match step["method"].as_str().unwrap_or("GET") {
                    "GET" => cookie(self.app.get(&path)).await,
                    "HEAD" => cookie(self.app.request(Method::HEAD, &path)).await,
                    method => panic!("unknown method {method}"),
                };
                self.last_image = self.recorder.0.lock().unwrap().take();
                if issue && response.status() == StatusCode::OK {
                    let name = step["as"].as_str().unwrap();
                    self.answers
                        .insert(name.into(), self.last_image.as_ref().unwrap().answer.clone());
                    if via_api {
                        self.keys
                            .insert(name.into(), response.json()["key"].as_str().unwrap().into());
                    }
                }
                let status = response.status().as_u16();
                self.remember_cookies(response);
                json!({"status":status})
            }
            "check" => {
                let response = cookie(self.app.post("/case/check"))
                    .header("x-profile", profile)
                    .json(json!({"value": self.value(&step["value"]).unwrap_or_default()}))
                    .await;
                response.assert_ok();
                let result = response.json();
                self.remember_cookies(response);
                result
            }
            "api_check" => {
                let answer = self.value(&step["value"]).unwrap_or_default();
                let key = self.value(&step["key"]).unwrap_or_default();
                let verdict = self
                    .app
                    .scope(async || {
                        check_keyed(Ipv4Addr::LOCALHOST.into(), &key, profile, &answer)
                            .await
                            .unwrap()
                    })
                    .await;
                json!(verdict.passed())
            }
            "rule" => {
                let mut data = serde_json::Map::new();
                if let Some(answer) = self.value(&step["value"]) {
                    data.insert("captcha".into(), json!(answer));
                }
                if let Some(key) = self.value(&step["params"][0]) {
                    data.insert("captcha_key".into(), json!(key));
                }
                let profile = step["params"][1].as_str().unwrap_or(profile);
                let response = cookie(self.app.post("/case/rule"))
                    .header("x-profile", profile)
                    .header("x-rule", step["rule"].as_str().unwrap())
                    .json(data)
                    .await;
                let passed = match response.status().as_u16() {
                    200 => true,
                    422 => false,
                    status => panic!("unexpected rule status {status}: {}", response.text()),
                };
                self.remember_cookies(response);
                json!(passed)
            }
            "session_has" => cookie(self.app.get("/case/session")).await.json(),
            "travel" => {
                self.app.travel(step["seconds"].as_i64().unwrap().seconds());
                Value::Null
            }
            "image_size" => self.last_image.as_ref().map_or(Value::Null, |image| image.size.clone()),
            "answer_length" => json!(
                self.answers
                    .get(step["value"]["from"].as_str().unwrap())
                    .map(|answer| answer.chars().count())
            ),
            "key_shape" => {
                let key = self.value(&step["key"]).unwrap();
                if key.len() == 22 && URL_SAFE_NO_PAD.decode(&key).is_ok_and(|bytes| bytes.len() == 16) {
                    json!("id")
                } else {
                    json!(key)
                }
            }
            "offline_verify" => json!(self.value(&step["key"]).unwrap().starts_with("$2")),
            "facade_create" => {
                let response = self.app.get("/case/facade").header("x-profile", profile).await;
                self.last_image = self.recorder.0.lock().unwrap().take();
                json!(response.status().as_u16())
            }
            "facade_prop" => {
                let profile = self
                    .last_image
                    .as_ref()
                    .expect("facade_create recorded the renderer input");
                match step["name"].as_str().unwrap() {
                    "fontColors" => json!(profile.font_colors),
                    "lines" => json!(profile.lines),
                    name => panic!("unknown profile property {name}"),
                }
            }
            other => panic!("unimplemented fixture operation {other}"),
        }
    }
}

#[tokio::test]
async fn php_scenarios() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/fixtures");
    let differences: Differences =
        serde_json::from_slice(&fs::read(fixtures.join("differences.json")).unwrap()).unwrap();
    let mut differences: BTreeMap<_, _> = differences
        .differences
        .into_iter()
        .filter(|difference| difference.fixture.starts_with("cases/"))
        .map(|difference| {
            (
                (difference.fixture, difference.step.expect("case step")),
                difference.ports,
            )
        })
        .collect();
    let mut files: Vec<_> = fs::read_dir(fixtures.join("cases"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty());
    let mut cases_run = 0;
    let mut steps_run = 0;
    for file in files {
        let cases: Cases = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        for case in cases.cases {
            cases_run += 1;
            let name = format!("cases/{}#{}", file.file_name().unwrap().to_str().unwrap(), case.id);
            let mut run = CaseRun::new(&case);
            for (index, step) in case.steps.iter().enumerate() {
                let expected = differences
                    .remove(&(name.clone(), index))
                    .unwrap_or_else(|| step["php"].clone());
                if step["op"] == "layout" {
                    eprintln!("skip {name} step {index}: glyph placement belongs to the drawing milestone");
                    continue;
                }
                if expected["boot_error"] == true {
                    let error = run.app.boot().await.unwrap_err();
                    assert!(error.to_string().contains("length"), "{name}: {error}");
                } else {
                    assert_eq!(run.step(step).await, expected, "{name} step {index} ({})", step["op"]);
                }
                steps_run += 1;
            }
        }
    }
    assert!(differences.is_empty(), "unmatched differences: {differences:?}");
    eprintln!("{cases_run} PHP cases, {steps_run} steps checked");
}
