use ::laravel::Result;
use ::laravel::event;
use ::laravel::http::Request;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::google2fa::Google2Fa;
use crate::integration::config::Google2FaConfig;
use crate::integration::events::{
    EmptyOneTimePasswordReceived, LoggedOut, LoginFailed, LoginSucceeded, OneTimePasswordExpired,
};

/// The session keys under the configured `session_var`.
const AUTH_PASSED: &str = "auth_passed";
const AUTH_TIME: &str = "auth_time";
const OTP_TIMESTAMP: &str = "otp_timestamp";

/// What the code in a request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Passed,
    Empty,
    Invalid,
}

/// The two-factor state of a session, and the [`Google2Fa`] engine built from the configuration. It is the
/// counterpart of the `Google2FA` facade of the PHP package.
///
/// The container holds one instance; resolve it with `Inject<TwoFactorSession>` or
/// `laravel::resolve::<TwoFactorSession>().await?`. The [`TwoFactor`](crate::TwoFactor) middleware uses it, and
/// applications use it to mark a session as verified right after enabling two-factor authentication, to log out
/// of two-factor authentication, and to generate secrets and QR codes.
#[derive(Debug, Clone)]
pub struct TwoFactorSession {
    config: Google2FaConfig,
    google2fa: Google2Fa,
}

impl TwoFactorSession {
    /// A session helper for this configuration.
    ///
    /// # Errors
    ///
    /// When the period or the number of digits in the configuration is not valid.
    pub fn new(config: Google2FaConfig) -> crate::Result<Self> {
        let google2fa = Google2Fa::new()
            .key_regeneration(config.key_regeneration)?
            .one_time_password_length(config.otp_length)?
            .algorithm(config.algorithm)
            .window(config.window)
            .secret_length(config.secret_length)
            .enforce_google_authenticator_compatibility(config.enforce_compatibility);

        Ok(Self { config, google2fa })
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &Google2FaConfig {
        &self.config
    }

    /// The TOTP engine, with the configured period, digits, hash, window and secret length.
    #[must_use]
    pub const fn google2fa(&self) -> &Google2Fa {
        &self.google2fa
    }

    /// The provisioning URL for a user, with the configured issuer (`GOOGLE2FA_ISSUER`, or `Laravel` when none
    /// is set) as the company.
    #[must_use]
    pub fn qr_code_url(&self, holder: &str, secret: &str) -> String {
        self.google2fa.qr_code_url(self.issuer(), holder, secret)
    }

    /// The provisioning QR code for a user as a `data:image/svg+xml;base64,...` URI, at the configured size.
    ///
    /// # Errors
    ///
    /// [`Error::QrCode`](crate::Error::QrCode) when the data does not fit a QR code.
    #[cfg(feature = "qrcode")]
    pub fn qr_code_inline(&self, holder: &str, secret: &str) -> crate::Result<String> {
        self.google2fa
            .qr_code_inline(self.issuer(), holder, secret, self.config.qr_size)
    }

    fn issuer(&self) -> &str {
        self.config
            .issuer
            .as_deref()
            .filter(|issuer| !issuer.is_empty())
            .unwrap_or("Laravel")
    }

    /// Marks the session as verified, as a correct code does (`Google2FA::login`). Call it after the user
    /// enables two-factor authentication or logs in some way that already proved a second factor (for
    /// example a "remember this device" cookie). It also starts the lifetime clock.
    ///
    /// # Errors
    ///
    /// When the request has no session.
    pub fn login(&self, request: &Request) -> Result<()> {
        self.put(request, false, AUTH_PASSED, true)?;
        self.touch(request, false)
    }

    /// Ends the verified state: the user must enter a code again (`Google2FA::logout`). Dispatches
    /// [`LoggedOut`].
    ///
    /// # Errors
    ///
    /// When the request has no session.
    pub async fn logout(&self, request: &Request, user_id: Option<Value>) -> Result<()> {
        request.session()?.forget(&self.config.session_var);

        event::dispatch(LoggedOut { user_id }).await
    }

    /// Whether this session passed the one time password check and has not expired. This does not extend the
    /// lifetime and does not dispatch events.
    ///
    /// # Errors
    ///
    /// When the request has no session.
    pub fn is_logged_in(&self, request: &Request) -> Result<bool> {
        if !self.get(request, false, AUTH_PASSED)?.unwrap_or(false) {
            return Ok(false);
        }

        Ok(!self.is_expired(request)?)
    }

    fn key(&self, name: &str) -> String {
        format!("{}.{name}", self.config.session_var)
    }

    fn get<T: DeserializeOwned>(&self, request: &Request, stateless: bool, name: &str) -> Result<Option<T>> {
        if stateless {
            return Ok(None);
        }

        Ok(request.session()?.get(&self.key(name)))
    }

    fn put(&self, request: &Request, stateless: bool, name: &str, value: impl serde::Serialize) -> Result<()> {
        if !stateless {
            request.session()?.put(&self.key(name), value);
        }

        Ok(())
    }

    fn touch(&self, request: &Request, stateless: bool) -> Result<()> {
        self.put(request, stateless, AUTH_TIME, ::laravel::now().timestamp().as_second())
    }

    fn is_expired(&self, request: &Request) -> Result<bool> {
        if self.config.lifetime == 0 {
            return Ok(false);
        }

        let last = self
            .get::<i64>(request, false, AUTH_TIME)?
            .unwrap_or_else(|| ::laravel::now().timestamp().as_second());
        let minutes = (::laravel::now().timestamp().as_second() - last).unsigned_abs() / 60;

        Ok(minutes > self.config.lifetime)
    }

    /// Whether the session is verified, ending it (and dispatching the events) when it expired and extending it
    /// when `keep_alive` is on.
    async fn still_valid(&self, request: &Request, user_id: &Option<Value>) -> Result<bool> {
        if !self.get(request, false, AUTH_PASSED)?.unwrap_or(false) {
            return Ok(false);
        }

        if self.is_expired(request)? {
            event::dispatch(OneTimePasswordExpired {
                user_id: user_id.clone(),
            })
            .await?;
            self.logout(request, user_id.clone()).await?;

            return Ok(false);
        }

        if self.config.keep_alive {
            self.touch(request, false)?;
        }

        Ok(true)
    }

    /// Verifies a code and, with `forbid_old_passwords`, remembers its time step in the session so the same code
    /// cannot be used again in this session (`Google2FA::verifyGoogle2FA`). Use it in your own controllers, for
    /// example to confirm the first code when a user turns two-factor authentication on.
    ///
    /// # Errors
    ///
    /// When the request has no session, or the secret is not a valid secret key.
    pub fn verify_google2fa(&self, request: &Request, secret: &str, code: &str) -> Result<bool> {
        Ok(self.verify_code(request, secret, code, false)?.is_some())
    }

    fn verify_code(&self, request: &Request, secret: &str, code: &str, stateless: bool) -> Result<Option<u64>> {
        let old = if self.config.forbid_old_passwords {
            self.get::<u64>(request, stateless, OTP_TIMESTAMP)?
        } else {
            None
        };
        let counter = self.google2fa.verify_key_newer(secret, code, old)?;

        if let (Some(counter), true) = (counter, self.config.forbid_old_passwords) {
            self.put(request, stateless, OTP_TIMESTAMP, counter)?;
        }

        Ok(counter)
    }

    /// The code the request carries: `None` when the field is missing, `Some(None)` when it is empty.
    fn submitted(&self, request: &Request) -> Option<Option<String>> {
        let input = request.parse::<Map<String, Value>>().ok()?;
        let value = input.get(&self.config.otp_input)?;
        let text = match value {
            Value::String(text) => text.clone(),
            // A JSON number loses its leading zeros, so they are put back.
            Value::Number(number) => format!("{number:0>width$}", width = self.config.otp_length as usize),
            _ => String::new(),
        };
        let text: String = text.chars().filter(|character| !character.is_whitespace()).collect();

        Some(Some(text).filter(|text| !text.is_empty()))
    }

    /// Runs the whole check for a user who has a secret: a still valid session passes, otherwise the submitted
    /// code decides.
    pub(crate) async fn authenticate(
        &self,
        request: &Request,
        secret: &str,
        user_id: &Option<Value>,
        stateless: bool,
    ) -> Result<Outcome> {
        if !stateless && self.still_valid(request, user_id).await? {
            return Ok(Outcome::Passed);
        }

        let code = match self.submitted(request) {
            None => return Ok(Outcome::Empty),
            Some(None) => {
                event::dispatch(EmptyOneTimePasswordReceived).await?;

                return Ok(Outcome::Empty);
            }
            Some(Some(code)) => code,
        };

        match self.verify_code(request, secret, &code, stateless)? {
            Some(_) => {
                self.put(request, stateless, AUTH_PASSED, true)?;
                self.touch(request, stateless)?;
                event::dispatch(LoginSucceeded {
                    user_id: user_id.clone(),
                })
                .await?;

                Ok(Outcome::Passed)
            }
            None => {
                event::dispatch(LoginFailed {
                    user_id: user_id.clone(),
                })
                .await?;

                Ok(Outcome::Invalid)
            }
        }
    }
}
