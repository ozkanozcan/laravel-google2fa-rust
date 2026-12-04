//! The Laravel Rust integration, behind the `laravel` feature.
//!
//! Everything that touches the framework's API lives in this module so beta changes stay local.
//! The core ([`crate::Google2Fa`]) never depends on it.
//!
//! - [`Google2FaConfig`] is the `google2fa` configuration (`config/google2fa.php` in the PHP package).
//! - [`Google2FaServiceProvider`] registers it and the [`TwoFactorSession`] singleton.
//! - [`TwoFactor`] is the route middleware: the counterpart of the `Middleware` and `MiddlewareStateless` classes.
//! - [`TwoFactorUser`] says where a user keeps the secret (the `otp_secret_column` setting in PHP).
//! - The [events](LoginSucceeded) are dispatched through `laravel::event`.

mod config;
mod events;
mod middleware;
mod provider;
mod response;
mod session;
mod user;

pub use config::Google2FaConfig;
pub use events::{
    EmptyOneTimePasswordReceived, LoggedOut, LoginFailed, LoginSucceeded, OneTimePasswordExpired,
    OneTimePasswordRequested,
};
pub use middleware::TwoFactor;
pub use provider::Google2FaServiceProvider;
pub use session::TwoFactorSession;
pub use user::TwoFactorUser;
