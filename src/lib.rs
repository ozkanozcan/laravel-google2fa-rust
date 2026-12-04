//! Google Authenticator compatible two-factor authentication for [Laravel Rust](https://laravel.com/rust), the
//! counterpart of the PHP packages `pragmarx/google2fa` and `pragmarx/google2fa-laravel`.
//!
//! The crate has two layers:
//!
//! - The **core** ([`Google2Fa`], [`Algorithm`], [`base32`], [`Error`]) does not depend on any framework and
//!   compiles with `--no-default-features`: secret generation, RFC 6238 TOTP and RFC 4226 HOTP codes, verification
//!   with a window and replay protection, and the `otpauth://` provisioning URL. With the `qrcode` feature it
//!   also draws that URL as an inline QR code.
//! - The **`laravel` feature** (on by default) adds [`integration`]: the [`Google2FaConfig`] section, the
//!   [`Google2FaServiceProvider`], the [`TwoFactor`] route middleware with the OTP prompt, the session
//!   bookkeeping (lifetime, keep-alive, replay protection) and the events.
//!
//! ```
//! use laravel_google2fa::Google2Fa;
//!
//! let google2fa = Google2Fa::new();
//! let secret = google2fa.generate_secret_key().unwrap();
//!
//! // Show this as a QR code (or use the `qrcode` feature) so the user can add it to their app.
//! let url = google2fa.qr_code_url("Acme", "ada@example.com", &secret);
//! assert!(url.starts_with("otpauth://totp/Acme:ada%40example.com?secret="));
//!
//! // Later, check what the user typed.
//! let typed = google2fa.get_current_otp(&secret).unwrap();
//! assert!(google2fa.verify_key(&secret, &typed).unwrap());
//! ```
//!
//! Secrets are never logged: [`Google2Fa`] holds settings only, and the middleware reads the secret from the user
//! when it needs it.

mod algorithm;
pub mod base32;
mod error;
mod google2fa;
#[cfg(feature = "qrcode")]
mod qr;

#[cfg(feature = "laravel")]
pub mod integration;

pub use algorithm::Algorithm;
pub use error::{Error, Result};
pub use google2fa::{Google2Fa, MIN_SECRET_LENGTH};

#[cfg(feature = "laravel")]
pub use integration::{
    EmptyOneTimePasswordReceived, Google2FaConfig, Google2FaServiceProvider, LoggedOut, LoginFailed, LoginSucceeded,
    OneTimePasswordExpired, OneTimePasswordRequested, TwoFactor, TwoFactorSession, TwoFactorUser,
};
