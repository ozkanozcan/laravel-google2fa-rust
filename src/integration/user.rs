use ::laravel::auth::Authenticatable;

/// A user that can have two-factor authentication: where its secret key lives.
///
/// This replaces the `otp_secret_column` setting of the PHP package. Return `None`, or an empty string, for a
/// user who has not turned two-factor authentication on, and the middleware lets them through.
///
/// ```
/// # use laravel::auth::Authenticatable;
/// use laravel_google2fa::TwoFactorUser;
///
/// #[derive(Clone, Authenticatable)]
/// struct User {
///     id: u64,
///     password: Option<laravel::hash::PasswordHash>,
///     remember_token: Option<laravel::auth::RememberToken>,
///     google2fa_secret: Option<String>,
/// }
///
/// impl TwoFactorUser for User {
///     fn google2fa_secret(&self) -> Option<&str> {
///         self.google2fa_secret.as_deref()
///     }
/// }
/// ```
pub trait TwoFactorUser: Authenticatable {
    /// The user's base32 secret key, if two-factor authentication is on for them. Keep it encrypted at rest
    /// (for example with `laravel::crypt`) and decrypt it here.
    fn google2fa_secret(&self) -> Option<&str>;
}
