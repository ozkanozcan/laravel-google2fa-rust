# laravel-google2fa

OzSuite: Google Authenticator compatible two-factor authentication for Laravel Rust. Laravel Rust counterpart of
[pragmarx/google2fa-laravel](https://github.com/antonioribeiro/google2fa-laravel) and
[pragmarx/google2fa](https://github.com/antonioribeiro/google2fa), by Antonio Carlos Ribeiro.

> Part of **OzSuite**, open-source packages for Laravel Rust by Özkan Özcan. A community package, not an official Laravel package. See [all OzSuite packages](https://github.com/ozkanozcan/laravel-rust-packages).

> Laravel Rust is pre-1.0 (beta). This crate follows its API and may change with it.

## Install

```sh
cargo add laravel-google2fa
```

Register the provider:

```rust
Application::configure().with_providers(|providers| {
    providers.add(laravel_google2fa::Google2FaServiceProvider);
})
```

## Usage in Laravel Rust

Say where a user keeps the secret (replaces the `otp_secret_column` setting), then add the middleware after
`Authenticate`:

```rust
impl TwoFactorUser for User {
    fn google2fa_secret(&self) -> Option<&str> {
        self.google2fa_secret.as_deref()
    }
}

route.get("/dashboard", dashboard)
    .middleware(Authenticate)
    .middleware(TwoFactor::<User>::new());       // session based
// .middleware(TwoFactor::<User>::stateless())   // a code on every request, no session
```

Users without a secret, guests and disabled modules pass. Others see the OTP view (`GOOGLE2FA_VIEW`, default a
built-in form) with status 200 for GET, 400 for an empty code and 422 for a wrong one, or JSON `{"message": ...}`
for clients that expect JSON. A correct code is remembered in the session.

Enrolment: generate a secret with `TwoFactorSession` (`Inject<TwoFactorSession>`), show `qr_code_url(holder, secret)`
or `qr_code_inline` (feature `qrcode`), confirm the first code with `verify_google2fa`, then call `login` to mark
the session verified. Listen to the events with `#[listener]`.

## Usage in plain Rust

```rust
use laravel_google2fa::Google2Fa;

let google2fa = Google2Fa::new();
let secret = google2fa.generate_secret_key()?;
let url = google2fa.qr_code_url("Acme", "ada@example.com", &secret);
let counter = google2fa.verify_key_newer(&secret, "123456", None)?; // store it to refuse replays
```

## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `OTP_ENABLED` | `true` | Turn the middleware off |
| `OTP_LIFETIME` | `0` | Idle minutes a verified session lasts, 0 = forever |
| `OTP_KEEP_ALIVE` | `true` | Activity extends the lifetime |
| `GOOGLE2FA_SESSION_VAR` | `google2fa` | Session key |
| `GOOGLE2FA_OTP_INPUT` | `one_time_password` | Input field name |
| `GOOGLE2FA_WINDOW` | `1` | Periods either side that verify |
| `GOOGLE2FA_FORBID_OLD_PASSWORDS` | `false` | Per-session replay protection |
| `GOOGLE2FA_VIEW` | `google2fa.index` | View; built-in form when missing |
| `GOOGLE2FA_MESSAGE_WRONG_OTP` / `_CANNOT_BE_EMPTY` / `_UNKNOWN` | PHP messages | Error messages |
| `GOOGLE2FA_KEY_REGENERATION` | `30` | Period in seconds |
| `GOOGLE2FA_OTP_LENGTH` | `6` | Digits |
| `GOOGLE2FA_ALGORITHM` | `sha1` | `sha1`, `sha256`, `sha512` |
| `GOOGLE2FA_SECRET_LENGTH` | `16` | Generated secret length |
| `GOOGLE2FA_ENFORCE_COMPATIBILITY` | `true` | Google Authenticator secret rules |
| `GOOGLE2FA_ISSUER` | none | Issuer in the app |
| `GOOGLE2FA_QR_SIZE` | `200` | QR size in pixels |

## Not ported

`auth` and `guard` settings (the user type picks the guard), `otp_secret_column` (the `TwoFactorUser` trait),
`throw_exceptions`, `qrcode_image_backend` (SVG and PNG only), the `LoginViaRemember` listener (Laravel Rust has no
login event; call `TwoFactorSession::login` yourself) and the `OneTimePasswordRequested53` event.

## Feature flags

`laravel` (default): the integration. `qrcode`: inline QR codes. `png`: PNG QR codes.

## Testing

`cargo test`. The core is checked against the RFC 4226 and RFC 6238 vectors; the integration runs through the
framework's test application.

## OzSuite packages

OzSuite is a family of open-source packages for Laravel Rust, maintained by Özkan Özcan. The full, up-to-date list lives at [ozkanozcan/laravel-rust-packages](https://github.com/ozkanozcan/laravel-rust-packages).

## Support and custom work

This package is built and maintained by [Özkan Özcan](https://ozkanozcan.com). See it running in the
[live demo](https://rustdemo.ozkanozcan.com).

Need a fix sooner, a custom feature, a port of another Laravel package, or a project moved to Laravel Rust?
[Hire me](https://ozkanozcan.com/laravel-rust/?utm_source=github&utm_medium=readme&utm_campaign=laravel-google2fa-rust): I reply within one working day.

## License

MIT. See `LICENSE` and `NOTICE` (the original packages are MIT licensed too).
