//! The Laravel Rust integration: config section, provider, middleware, session handling and events.
#![cfg(feature = "laravel")]

use std::sync::{Mutex, PoisonError};

use laravel::auth::{Auth, Authenticatable, Authenticate, RememberToken, UserProvider};
use laravel::container::Inject;
use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::{Redirect, Request};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use laravel_google2fa::{
    EmptyOneTimePasswordReceived, Google2Fa, Google2FaConfig, Google2FaServiceProvider, LoggedOut, LoginFailed,
    LoginSucceeded, OneTimePasswordExpired, OneTimePasswordRequested, TwoFactor, TwoFactorSession, TwoFactorUser,
};
use serde_json::{Map, Value, json};

/// The RFC key as a base32 secret, so a code can be computed for any time.
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

#[derive(Clone, Debug, Authenticatable)]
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

struct Users {
    users: Mutex<Vec<User>>,
}

impl Users {
    fn new() -> Self {
        let user = |id, secret: Option<&str>| User {
            id,
            password: None,
            remember_token: None,
            google2fa_secret: secret.map(str::to_owned),
        };

        Self {
            // 1 has two-factor authentication on, 2 has not, 3 has an empty secret.
            users: Mutex::new(vec![user(1, Some(SECRET)), user(2, None), user(3, Some(""))]),
        }
    }
}

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &u64) -> laravel::Result<Option<User>> {
        let users = self.users.lock().unwrap_or_else(PoisonError::into_inner);

        Ok(users.iter().find(|user| user.id == *id).cloned())
    }

    async fn find_for_login(&self, _login: &str) -> laravel::Result<Option<User>> {
        Ok(None)
    }

    async fn update_password(&self, _user: &User, _password: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _user: &User, _token: &str) -> laravel::Result<()> {
        Ok(())
    }
}

async fn log_in_as(auth: Auth<User>, users: Inject<Users>, request: Request) -> laravel::Result<Redirect> {
    let id: u64 = request.route("id").and_then(|id| id.parse().ok()).unwrap_or_default();
    let user = users
        .find(&id)
        .await?
        .ok_or_else(|| laravel::abort_with(404, "no such user"))?;
    auth.login(&user).await?;

    Ok(Redirect::to("/dashboard"))
}

async fn hello() -> &'static str {
    "Hello"
}

async fn open() -> &'static str {
    "Open"
}

async fn passed(session: Inject<TwoFactorSession>, request: Request) -> laravel::Result<String> {
    Ok(session.is_logged_in(&request)?.to_string())
}

async fn forget(session: Inject<TwoFactorSession>, request: Request) -> laravel::Result<&'static str> {
    session.logout(&request, Some(json!(1))).await?;

    Ok("forgotten")
}

async fn mark_verified(session: Inject<TwoFactorSession>, request: Request) -> laravel::Result<&'static str> {
    session.login(&request)?;

    Ok("verified")
}

/// Verifies the posted `code` against the secret, as an enrolment controller would.
async fn confirm(session: Inject<TwoFactorSession>, request: Request) -> laravel::Result<String> {
    let input: Map<String, Value> = request.parse()?;
    let code = input.get("code").and_then(Value::as_str).unwrap_or_default();

    Ok(session.verify_google2fa(&request, SECRET, code)?.to_string())
}

fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(Google2FaServiceProvider);
        })
        .with_services(|app| {
            app.instance(Users::new());
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_views(|views, _| {
            views.namespace("tfa", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/views"));
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/sessions/{id}", log_in_as);
                route
                    .any("/dashboard", hello)
                    .middleware(Authenticate)
                    .middleware(TwoFactor::<User>::new());
                route
                    .any("/stateless", hello)
                    .middleware(Authenticate)
                    .middleware(TwoFactor::<User>::stateless());
                route.any("/open", open).middleware(TwoFactor::<User>::new());
                route.get("/passed", passed);
                route.post("/forget", forget);
                route.post("/mark-verified", mark_verified);
                route.post("/confirm", confirm);
            });
        })
}

fn app() -> Application {
    configure().create()
}

/// The code that is valid now. The window of one period absorbs a period change during a test.
fn code_now() -> String {
    Google2Fa::new().get_current_otp(SECRET).unwrap()
}

async fn log_in(app: &Application, id: u64) -> TestResponse {
    app.post(format!("/sessions/{id}")).await
}

fn form(code: &str) -> Value {
    json!({ "one_time_password": code })
}

#[test]
fn the_config_section_has_the_documented_defaults() {
    let app = app();
    let section = app.config().section::<Google2FaConfig>().clone();

    assert!(section.enabled);
    assert_eq!(section.lifetime, 0);
    assert!(section.keep_alive);
    assert_eq!(section.session_var, "google2fa");
    assert_eq!(section.otp_input, "one_time_password");
    assert_eq!(section.window, 1);
    assert!(!section.forbid_old_passwords);
    assert_eq!(section.view, "google2fa.index");
    assert_eq!(section.wrong_otp, "The 'One Time Password' typed was wrong.");
    assert_eq!(section.cannot_be_empty, "One Time Password cannot be empty.");
    assert_eq!(section.unknown, "An unknown error has occurred. Please try again.");
    assert_eq!(section.key_regeneration, 30);
    assert_eq!(section.otp_length, 6);
    assert_eq!(section.secret_length, 16);
    assert_eq!(section.issuer, None);
}

#[test]
fn the_config_section_reads_the_environment() {
    let app = configure()
        .with_envs([
            ("OTP_ENABLED", "false"),
            ("OTP_LIFETIME", "15"),
            ("OTP_KEEP_ALIVE", "false"),
            ("GOOGLE2FA_OTP_INPUT", "code"),
            ("GOOGLE2FA_WINDOW", "2"),
            ("GOOGLE2FA_FORBID_OLD_PASSWORDS", "true"),
            ("GOOGLE2FA_ALGORITHM", "sha256"),
            ("GOOGLE2FA_OTP_LENGTH", "8"),
            ("GOOGLE2FA_ISSUER", "Acme"),
        ])
        .create();
    let section = app.config().section::<Google2FaConfig>().clone();

    assert!(!section.enabled);
    assert_eq!(section.lifetime, 15);
    assert!(!section.keep_alive);
    assert_eq!(section.otp_input, "code");
    assert_eq!(section.window, 2);
    assert!(section.forbid_old_passwords);
    assert_eq!(section.algorithm.name(), "sha256");
    assert_eq!(section.otp_length, 8);
    assert_eq!(section.issuer.as_deref(), Some("Acme"));
}

#[tokio::test]
async fn the_session_helper_is_a_singleton_built_from_the_configuration() {
    let app = configure()
        .with_envs([("GOOGLE2FA_WINDOW", "3"), ("GOOGLE2FA_ISSUER", "Acme Inc")])
        .create();
    let session = app.resolve::<TwoFactorSession>().await;

    assert_eq!(session.google2fa().get_window(), 3);
    assert_eq!(
        session.qr_code_url("ada@example.com", "JBSWY3DPEHPK3PXP"),
        "otpauth://totp/Acme%20Inc:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Inc&algorithm=SHA1&digits=6&period=30"
    );
}

#[tokio::test]
async fn a_guest_a_user_without_a_secret_and_a_disabled_module_all_pass() {
    let app = app();

    app.get("/open").await.assert_ok().assert_see("Open");

    let plain = log_in(&app, 2).await;
    app.get("/dashboard")
        .with_cookies_from(&plain)
        .await
        .assert_ok()
        .assert_see("Hello");

    let empty_secret = log_in(&app, 3).await;
    app.get("/dashboard")
        .with_cookies_from(&empty_secret)
        .await
        .assert_ok()
        .assert_see("Hello");

    let disabled = configure().with_env("OTP_ENABLED", "false").create();
    let user = log_in(&disabled, 1).await;
    disabled
        .get("/dashboard")
        .with_cookies_from(&user)
        .await
        .assert_ok()
        .assert_see("Hello");
}

#[tokio::test]
async fn a_user_with_a_secret_is_asked_for_a_code() {
    let app = app();
    let user = log_in(&app, 1).await;

    let page = app.get("/dashboard").with_cookies_from(&user).await;
    page.assert_ok()
        .assert_see("name=\"one_time_password\"")
        .assert_see("Two-factor authentication")
        .assert_dont_see("Hello");
}

#[tokio::test]
async fn an_empty_code_is_a_400_and_a_wrong_one_a_422() {
    let app = app();
    let user = log_in(&app, 1).await;

    app.post("/dashboard")
        .with_cookies_from(&user)
        .form(form(""))
        .await
        .assert_status(400)
        .assert_see("One Time Password cannot be empty.");
    app.post("/dashboard")
        .with_cookies_from(&user)
        .form(json!({}))
        .await
        .assert_status(400);
    app.post("/dashboard")
        .with_cookies_from(&user)
        .form(form("000000"))
        .await
        .assert_status(422)
        .assert_see("The &#39;One Time Password&#39; typed was wrong.");
}

#[tokio::test]
async fn a_correct_code_passes_and_the_session_remembers_it() {
    let app = app();
    let user = log_in(&app, 1).await;

    let response = app
        .post("/dashboard")
        .with_cookies_from(&user)
        .form(form(&code_now()))
        .await;
    response.assert_ok().assert_see("Hello");

    // No code is needed any more in this session...
    app.get("/dashboard")
        .with_cookies_from(&response)
        .await
        .assert_ok()
        .assert_see("Hello");
    app.get("/passed").with_cookies_from(&response).await.assert_see("true");

    // ...but another session still needs one.
    let other = log_in(&app, 1).await;
    app.get("/dashboard")
        .with_cookies_from(&other)
        .await
        .assert_see("Two-factor authentication");
}

#[tokio::test]
async fn a_code_typed_with_spaces_or_sent_as_a_json_number_passes() {
    let app = app();
    let code = code_now();
    let spaced = format!("{} {}", &code[..3], &code[3..]);

    let user = log_in(&app, 1).await;
    app.post("/dashboard")
        .with_cookies_from(&user)
        .form(form(&spaced))
        .await
        .assert_ok()
        .assert_see("Hello");

    let json_user = log_in(&app, 1).await;
    let number: u64 = code.parse().unwrap();
    app.post("/dashboard")
        .with_cookies_from(&json_user)
        .json(json!({ "one_time_password": number }))
        .await
        .assert_ok()
        .assert_see("Hello");
}

#[tokio::test]
async fn clients_that_expect_json_get_json() {
    let app = app();
    let user = log_in(&app, 1).await;

    let wrong = app
        .post("/dashboard")
        .with_cookies_from(&user)
        .header("accept", "application/json")
        .json(form("000000"))
        .await;
    wrong
        .assert_status(422)
        .assert_json(json!({ "message": "The 'One Time Password' typed was wrong." }));

    app.post("/dashboard")
        .with_cookies_from(&user)
        .header("accept", "application/json")
        .json(form(""))
        .await
        .assert_status(400)
        .assert_json(json!({ "message": "One Time Password cannot be empty." }));
}

#[tokio::test]
async fn a_custom_view_gets_the_field_name_and_the_error() {
    let app = configure()
        .with_env("GOOGLE2FA_VIEW", "tfa::prompt")
        .with_env("GOOGLE2FA_OTP_INPUT", "token")
        .create();
    let user = log_in(&app, 1).await;

    app.get("/dashboard")
        .with_cookies_from(&user)
        .await
        .assert_ok()
        .assert_see("name=\"token\"")
        .assert_dont_see("class=\"error\"");
    app.post("/dashboard")
        .with_cookies_from(&user)
        .form(json!({ "token": "000000" }))
        .await
        .assert_status(422)
        .assert_see("class=\"error\"")
        .assert_see("typed was wrong");
}

#[tokio::test]
async fn events_report_what_happened() {
    let app = app();
    let user = log_in(&app, 1).await;

    app.scope(async || {
        let events = event::fake();

        app.get("/dashboard").with_cookies_from(&user).await;
        events.assert_dispatched_where::<OneTimePasswordRequested>(|event| event.user_id == Some(json!(1)));

        app.post("/dashboard")
            .with_cookies_from(&user)
            .form(form("000000"))
            .await;
        events.assert_dispatched_where::<LoginFailed>(|event| event.user_id == Some(json!(1)));

        app.post("/dashboard").with_cookies_from(&user).form(form("")).await;
        events.assert_dispatched::<EmptyOneTimePasswordReceived>();
        events.assert_not_dispatched::<LoginSucceeded>();

        app.post("/dashboard")
            .with_cookies_from(&user)
            .form(form(&code_now()))
            .await;
        events.assert_dispatched_where::<LoginSucceeded>(|event| event.user_id == Some(json!(1)));
    })
    .await;
}

#[tokio::test]
async fn logging_out_of_two_factor_authentication_asks_for_a_code_again() {
    let app = app();
    let user = log_in(&app, 1).await;
    let verified = app
        .post("/dashboard")
        .with_cookies_from(&user)
        .form(form(&code_now()))
        .await;

    app.scope(async || {
        let events = event::fake();
        let gone = app.post("/forget").with_cookies_from(&verified).await;

        events.assert_dispatched::<LoggedOut>();
        app.get("/dashboard")
            .with_cookies_from(&gone)
            .await
            .assert_see("Two-factor authentication");
    })
    .await;
}

#[tokio::test]
async fn an_application_can_mark_the_session_as_verified_itself() {
    let app = app();
    let user = log_in(&app, 1).await;
    let verified = app.post("/mark-verified").with_cookies_from(&user).await;

    app.get("/dashboard")
        .with_cookies_from(&verified)
        .await
        .assert_ok()
        .assert_see("Hello");
}

#[tokio::test]
async fn an_idle_session_expires_after_the_lifetime() {
    let app = configure().with_env("OTP_LIFETIME", "1").create();
    app.freeze_time();
    let user = log_in(&app, 1).await;
    let verified = app
        .post("/dashboard")
        .with_cookies_from(&user)
        .form(form(&code_now()))
        .await;

    app.scope(async || {
        let events = event::fake();

        // A minute later is still inside the lifetime (it must be exceeded)...
        app.travel(60.seconds());
        app.get("/dashboard")
            .with_cookies_from(&verified)
            .await
            .assert_ok()
            .assert_see("Hello");

        // ...the activity above extended it, so two more minutes without activity end it.
        app.travel(2.minutes());
        app.get("/dashboard")
            .with_cookies_from(&verified)
            .await
            .assert_see("Two-factor authentication");
        events.assert_dispatched::<OneTimePasswordExpired>();
        events.assert_dispatched::<LoggedOut>();
    })
    .await;
}

#[tokio::test]
async fn without_keep_alive_the_lifetime_counts_from_the_code() {
    let app = configure()
        .with_envs([("OTP_LIFETIME", "1"), ("OTP_KEEP_ALIVE", "false")])
        .create();
    app.freeze_time();
    let user = log_in(&app, 1).await;
    let verified = app
        .post("/dashboard")
        .with_cookies_from(&user)
        .form(form(&code_now()))
        .await;

    app.travel(90.seconds());
    app.get("/dashboard")
        .with_cookies_from(&verified)
        .await
        .assert_ok()
        .assert_see("Hello");
    // Another 90 seconds: three minutes in total would have been kept alive, but now it is over two.
    app.travel(90.seconds());
    app.get("/dashboard")
        .with_cookies_from(&verified)
        .await
        .assert_see("Two-factor authentication");
}

#[tokio::test]
async fn the_stateless_middleware_asks_for_a_code_on_every_request() {
    let app = app();
    let user = log_in(&app, 1).await;
    let code = code_now();

    let first = app.post("/stateless").with_cookies_from(&user).form(form(&code)).await;
    first.assert_ok().assert_see("Hello");

    // Nothing was remembered, so the same session is asked again.
    app.get("/stateless")
        .with_cookies_from(&first)
        .await
        .assert_see("Two-factor authentication");
    app.get("/passed").with_cookies_from(&first).await.assert_see("false");
    app.post("/stateless")
        .with_cookies_from(&first)
        .form(form("000000"))
        .await
        .assert_status(422);
}

#[tokio::test]
async fn with_forbid_old_passwords_a_code_cannot_be_confirmed_twice_in_a_session() {
    let strict = configure().with_env("GOOGLE2FA_FORBID_OLD_PASSWORDS", "true").create();
    let user = log_in(&strict, 2).await;
    let code = code_now();

    let first = strict
        .post("/confirm")
        .with_cookies_from(&user)
        .form(json!({ "code": code }))
        .await;
    first.assert_see("true");
    strict
        .post("/confirm")
        .with_cookies_from(&first)
        .form(json!({ "code": code }))
        .await
        .assert_see("false");

    // Without the option the same code confirms again.
    let relaxed = self::app();
    let user = log_in(&relaxed, 2).await;
    let first = relaxed
        .post("/confirm")
        .with_cookies_from(&user)
        .form(json!({ "code": code }))
        .await;
    first.assert_see("true");
    relaxed
        .post("/confirm")
        .with_cookies_from(&first)
        .form(json!({ "code": code }))
        .await
        .assert_see("true");
}

#[tokio::test]
async fn a_user_whose_secret_is_not_valid_is_an_error_not_a_pass() {
    let app = configure()
        .with_services(|app| {
            app.instance(Users {
                users: Mutex::new(vec![User {
                    id: 1,
                    password: None,
                    remember_token: None,
                    google2fa_secret: Some("short".to_owned()),
                }]),
            });
        })
        .create();
    let user = log_in(&app, 1).await;

    app.post("/dashboard")
        .with_cookies_from(&user)
        .form(form("123456"))
        .await
        .assert_status(500);
}
