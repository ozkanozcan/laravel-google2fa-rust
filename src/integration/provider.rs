use ::laravel::config::{Config, Env};
use ::laravel::container::Registrar;
use ::laravel::foundation::ServiceProvider;

use crate::integration::config::Google2FaConfig;
use crate::integration::session::TwoFactorSession;

/// Registers the `google2fa` config section and the [`TwoFactorSession`] singleton.
///
/// ```ignore
/// Application::configure().with_providers(|providers| {
///     providers.add(laravel_google2fa::Google2FaServiceProvider);
/// })
/// ```
///
/// Then protect routes with [`TwoFactor`](crate::TwoFactor).
#[derive(Debug, Clone, Copy, Default)]
pub struct Google2FaServiceProvider;

impl ServiceProvider for Google2FaServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(async |app| {
            let settings = app.config().section::<Google2FaConfig>().clone();

            Ok(TwoFactorSession::new(settings)?)
        });
    }
}
