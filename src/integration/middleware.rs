use std::fmt;
use std::marker::PhantomData;

use ::laravel::Result;
use ::laravel::event;
use ::laravel::http::{Middleware, Next, Request, Response};

use crate::integration::events::OneTimePasswordRequested;
use crate::integration::response;
use crate::integration::session::{Outcome, TwoFactorSession};
use crate::integration::user::TwoFactorUser;

/// Route middleware that asks users who turned on two-factor authentication for a one time password.
///
/// It is the counterpart of the `Middleware` and `MiddlewareStateless` classes of `pragmarx/google2fa-laravel`.
/// A request passes when
///
/// - `OTP_ENABLED` is off, or
/// - nobody is logged in (the authentication middleware deals with that), or
/// - the user has no secret ([`TwoFactorUser::google2fa_secret`]), or
/// - the session already passed the check and has not expired, or
/// - the request carries the correct code in the `one_time_password` field.
///
/// Otherwise the user gets the OTP view (`GOOGLE2FA_VIEW`, or a built-in form) with status `200` for a `GET`,
/// `400` for an empty code and `422` for a wrong one, or JSON with the same statuses for clients that expect
/// JSON. A correct code is remembered in the session, so the user is asked once per session (or per
/// `OTP_LIFETIME` minutes of inactivity).
///
/// ```ignore
/// use laravel_google2fa::TwoFactor;
///
/// route.get("/dashboard", dashboard)
///     .middleware(Authenticate)
///     .middleware(TwoFactor::<User>::new());
/// ```
///
/// [`stateless`](Self::stateless) never reads or writes the session, so every request must carry a code. Use
/// it for APIs.
pub struct TwoFactor<U> {
    stateless: bool,
    user: PhantomData<fn() -> U>,
}

impl<U> TwoFactor<U> {
    /// The session-based middleware.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stateless: false,
            user: PhantomData,
        }
    }

    /// The stateless middleware (`MiddlewareStateless`): no session, a code on every request.
    #[must_use]
    pub const fn stateless() -> Self {
        Self {
            stateless: true,
            user: PhantomData,
        }
    }
}

impl<U> Default for TwoFactor<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Clone for TwoFactor<U> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<U> Copy for TwoFactor<U> {}

impl<U> fmt::Debug for TwoFactor<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwoFactor")
            .field("user", &std::any::type_name::<U>())
            .field("stateless", &self.stateless)
            .finish()
    }
}

impl<U: TwoFactorUser> Middleware for TwoFactor<U> {
    async fn handle(&self, mut request: Request, next: Next) -> Result<Response> {
        let session = ::laravel::resolve::<TwoFactorSession>().await?;

        if !session.config().enabled {
            return Ok(next.run(request).await);
        }

        let Some(user) = request.user::<U>().await? else {
            return Ok(next.run(request).await);
        };
        let Some(secret) = user.google2fa_secret().filter(|secret| !secret.is_empty()) else {
            return Ok(next.run(request).await);
        };
        let user_id = serde_json::to_value(user.auth_id()).ok();

        // The code is in the body, which a middleware has to ask for (it does nothing when already read).
        request.load_input().await?;

        match session.authenticate(&request, secret, &user_id, self.stateless).await? {
            Outcome::Passed => Ok(next.run(request).await),
            outcome => {
                event::dispatch(OneTimePasswordRequested { user_id }).await?;

                response::challenge(&request, session.config(), outcome)
            }
        }
    }
}
