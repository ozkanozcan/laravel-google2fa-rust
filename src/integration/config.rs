use ::laravel::config::Section;

use crate::algorithm::Algorithm;

/// The `google2fa` configuration section, read from the environment.
///
/// The keys are those of the PHP package's `config/google2fa.php` where they make sense in Rust. Override single
/// fields in `src/app.rs` with `config.section_mut::<Google2FaConfig>().window = 2`.
///
/// Not carried over: `auth` and `guard` (the guard is the one that authenticates the user type of
/// [`TwoFactor`](crate::TwoFactor)), `otp_secret_column` (see [`TwoFactorUser`](crate::TwoFactorUser)),
/// `throw_exceptions` and `qrcode_image_backend` (the QR code is always an SVG, see the `qrcode` feature).
#[derive(Debug, Clone, Section)]
pub struct Google2FaConfig {
    /// Turns the whole middleware off, for example in tests (`OTP_ENABLED`).
    #[env("OTP_ENABLED", default = true)]
    pub enabled: bool,
    /// How many minutes of inactivity a verified session lasts. `0` means forever (`OTP_LIFETIME`).
    #[env("OTP_LIFETIME", default = 0)]
    pub lifetime: u64,
    /// Whether activity extends the session's lifetime (`OTP_KEEP_ALIVE`).
    #[env("OTP_KEEP_ALIVE", default = true)]
    pub keep_alive: bool,
    /// The session key that holds the package's state.
    #[env("GOOGLE2FA_SESSION_VAR", default = "google2fa")]
    pub session_var: String,
    /// The name of the input field that carries the one time password.
    #[env("GOOGLE2FA_OTP_INPUT", default = "one_time_password")]
    pub otp_input: String,
    /// How many periods either side of now still verify.
    #[env("GOOGLE2FA_WINDOW", default = 1)]
    pub window: u64,
    /// Refuse a code whose period was already used (replay protection). Stored in the session, so it does not
    /// apply to the stateless middleware.
    #[env("GOOGLE2FA_FORBID_OLD_PASSWORDS", default = false)]
    pub forbid_old_passwords: bool,
    /// The view that asks for the code. When no view of this name exists, a built-in form is shown.
    #[env("GOOGLE2FA_VIEW", default = "google2fa.index")]
    pub view: String,
    /// The message for a wrong code (`error_messages.wrong_otp`).
    #[env("GOOGLE2FA_MESSAGE_WRONG_OTP", default = "The 'One Time Password' typed was wrong.")]
    pub wrong_otp: String,
    /// The message for an empty code (`error_messages.cannot_be_empty`).
    #[env("GOOGLE2FA_MESSAGE_CANNOT_BE_EMPTY", default = "One Time Password cannot be empty.")]
    pub cannot_be_empty: String,
    /// The message for anything else (`error_messages.unknown`).
    #[env(
        "GOOGLE2FA_MESSAGE_UNKNOWN",
        default = "An unknown error has occurred. Please try again."
    )]
    pub unknown: String,
    /// The period of a code, in seconds.
    #[env("GOOGLE2FA_KEY_REGENERATION", default = 30)]
    pub key_regeneration: u64,
    /// How many digits a code has.
    #[env("GOOGLE2FA_OTP_LENGTH", default = 6)]
    pub otp_length: u32,
    /// The HMAC hash: `sha1`, `sha256` or `sha512`. Google Authenticator only supports `sha1`.
    #[env("GOOGLE2FA_ALGORITHM", default = Algorithm::Sha1)]
    pub algorithm: Algorithm,
    /// How many base32 characters a generated secret has.
    #[env("GOOGLE2FA_SECRET_LENGTH", default = 16)]
    pub secret_length: usize,
    /// Require secrets that Google Authenticator accepts (16, 32, ... characters).
    #[env("GOOGLE2FA_ENFORCE_COMPATIBILITY", default = true)]
    pub enforce_compatibility: bool,
    /// The issuer shown in the authenticator app, usually the application name.
    #[env("GOOGLE2FA_ISSUER")]
    pub issuer: Option<String>,
    /// The side of the QR code in pixels (with the `qrcode` feature).
    #[env("GOOGLE2FA_QR_SIZE", default = 200)]
    pub qr_size: u32,
}
