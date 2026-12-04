//! The service provider. PHP: `Mews\Captcha\CaptchaServiceProvider`.

use std::sync::Arc;

use laravel::config::cache::StoreConfig;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::session::StartSession;

use crate::config::CaptchaConfig;
use crate::manager::CaptchaManager;
use crate::render::{DefaultRenderer, Renderer};

/// Registers the captcha: its config section, the `CaptchaManager` service, both routes (unless
/// `CAPTCHA_DISABLE`), the MiniJinja functions (feature `minijinja`), and the boot checks.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_captcha::CaptchaServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(CaptchaServiceProvider::new());
/// });
/// ```
#[derive(Clone, Default)]
pub struct CaptchaServiceProvider {
    renderer: Option<Arc<dyn Renderer>>,
}

impl std::fmt::Debug for CaptchaServiceProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptchaServiceProvider")
            .field("custom_renderer", &self.renderer.is_some())
            .finish()
    }
}

impl CaptchaServiceProvider {
    /// The provider with the built-in renderer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Draws images with another renderer. PHP: binding your own `ImageManager`.
    #[must_use]
    pub fn renderer(mut self, renderer: impl Renderer) -> Self {
        self.renderer = Some(Arc::new(renderer));
        self
    }
}

impl ServiceProvider for CaptchaServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let renderer: Arc<dyn Renderer> = self.renderer.clone().unwrap_or_else(|| Arc::new(DefaultRenderer));
        app.singleton(move |app: Container| {
            let renderer = Arc::clone(&renderer);
            async move {
                let config = app.config();
                CaptchaManager::new(
                    config.section::<CaptchaConfig>().clone(),
                    config.app.key.as_deref(),
                    &config.app.previous_keys,
                    renderer,
                )
                .map_err(crate::Error::into_http)
            }
        });

        let captcha = app.config().section::<CaptchaConfig>().clone();
        app.errors()
            .dont_flash(["captcha".to_owned(), captcha.key_field.clone()]);
        if !captcha.disable {
            let path = captcha.path.trim_matches('/').to_owned();
            app.routing().web(move |route| {
                route
                    .get(&format!("/{path}/api/{{profile?}}"), crate::http::api)
                    .without_middleware::<StartSession>();
                route.get(&format!("/{path}/{{profile?}}"), crate::http::image);
            });
        }

        #[cfg(feature = "minijinja")]
        app.views().minijinja(move |env| crate::views::register(env, &captcha));
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        let captcha = config.section::<CaptchaConfig>();
        app.resolve::<CaptchaManager>().await?;
        check_stores(config, captcha).map_err(|message| laravel::abort_with(500, message))
    }
}

/// The challenge store must give one authority to every process: refuse stores that can't.
fn check_stores(config: &Config, captcha: &CaptchaConfig) -> Result<(), String> {
    let name = captcha.store.as_deref().unwrap_or(&config.cache.default);
    let Some(store) = config.cache.stores.get(name) else {
        return Err(format!("the captcha store `{name}` isn't a cache store"));
    };
    let production = config.app.env.is_production();
    match store {
        StoreConfig::Discard => {
            return Err(format!(
                "the captcha store `{name}` is `discard`, which keeps nothing: every check would fail"
            ));
        }
        StoreConfig::Failover(_) => {
            return Err(format!(
                "the captcha store `{name}` is a failover store, which can answer from different stores per \
                 operation; set CAPTCHA_STORE to one shared store"
            ));
        }
        StoreConfig::Memory if production && !captcha.single_process => {
            return Err(format!(
                "the captcha store `{name}` keeps challenges in this process's memory; set CAPTCHA_STORE to a shared \
                 store (redis, database), or CAPTCHA_SINGLE_PROCESS=true if the app runs as one process"
            ));
        }
        StoreConfig::Database(database) if production && database.connection.is_none() => {
            tracing::warn!(
                store = name,
                "the captcha store uses the default database connection; on SQLite give it its own file, or a check \
                 inside an open write transaction waits and fails closed"
            );
        }
        _ => {}
    }
    if production
        && matches!(
            config.cache.stores.get(&config.cache.default),
            Some(StoreConfig::Memory)
        )
        && !captcha.single_process
    {
        tracing::warn!(
            "the captcha's image and failure limits use the default cache store, which is process-local; they are \
             per process"
        );
    }
    Ok(())
}
