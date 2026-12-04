//! Protecting routes with the OTP middleware. This example only builds; the README explains how to run it in an
//! application.
//!
//! The user type says where its secret lives ([`TwoFactorUser`]); the routes add [`TwoFactor`] after the
//! authentication middleware.

use laravel::auth::{Authenticatable, Authenticate, Authenticated, RememberToken};
use laravel::hash::PasswordHash;
use laravel::routing::Router;
use laravel_google2fa::{Google2FaServiceProvider, TwoFactor, TwoFactorSession, TwoFactorUser};

#[derive(Clone, Authenticatable)]
struct User {
    id: u64,
    password: Option<PasswordHash>,
    remember_token: Option<RememberToken>,
    google2fa_secret: Option<String>,
}

impl TwoFactorUser for User {
    fn google2fa_secret(&self) -> Option<&str> {
        self.google2fa_secret.as_deref()
    }
}

async fn dashboard(user: Authenticated<User>) -> String {
    format!("Hello, user {}", user.id)
}

/// Shows the provisioning URL for a user who is about to enable two-factor authentication.
async fn enable(
    user: Authenticated<User>,
    session: laravel::container::Inject<TwoFactorSession>,
) -> laravel::Result<String> {
    let secret = session.google2fa().generate_secret_key()?;

    Ok(session.qr_code_url(&format!("user-{}", user.id), &secret))
}

fn routes(route: &mut Router) {
    route.get("/2fa/enable", enable).middleware(Authenticate);
    route
        .get("/dashboard", dashboard)
        .middleware(Authenticate)
        .middleware(TwoFactor::<User>::new());
}

fn main() {
    let _ = (routes, Google2FaServiceProvider);
}
