# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/) (0.x releases may change the API between minor versions).

## [0.1.4] - 2026-12-25

### Changed

- Accept Laravel Rust 0.5 as well as 0.1 to 0.4 (`laravel-rust = ">=0.1, <0.6"`). No code changes; the package builds
  and its tests pass on 0.5.

## [0.1.3] - 2026-12-18

### Changed

- The `laravel` feature now accepts Laravel Rust 0.4 as well as 0.1 to 0.3 (`laravel-rust = ">=0.1, <0.5"`). No
  code changes; the package builds and its tests pass on 0.4.

## [0.1.2] - 2026-12-09

### Changed

- The `laravel` feature now accepts Laravel Rust 0.3 as well as 0.1 and 0.2 (`laravel-rust = ">=0.1, <0.4"`). No
  code changes; the package builds and its tests pass on 0.3.

## [0.1.1] - 2026-12-05

### Changed

- The `laravel` feature now accepts Laravel Rust 0.2 as well as 0.1 (`laravel-rust = ">=0.1, <0.3"`). No code
  changes; the package builds and its tests pass on both lines.

## [0.1.0] - 2026-12-03

### Added

- Core (no framework needed): `Google2Fa` with base32 secret generation (length, prefix, Google Authenticator
  compatibility check), RFC 4226 HOTP and RFC 6238 TOTP (SHA-1, SHA-256, SHA-512, 1 to 10 digits, custom period),
  verification with a window, replay protection (`verify_key_newer`), HOTP look-ahead, constant-time comparison and
  the `otpauth://` provisioning URL. `base32` module. RFC 4226 and RFC 6238 test vectors.
- `qrcode` and `png` features: inline SVG, SVG `data:` URI and PNG `data:` URI QR codes through `laravel-qrcode`.
- `laravel` feature: `Google2FaConfig` section (`OTP_ENABLED`, `OTP_LIFETIME`, `OTP_KEEP_ALIVE`, `GOOGLE2FA_*`),
  `Google2FaServiceProvider`, `TwoFactorSession` (login, logout, lifetime, keep-alive, replay protection,
  `verify_google2fa`), the `TwoFactor` middleware (session and stateless) with a built-in OTP form, custom view and
  JSON responses, the `TwoFactorUser` trait, and the events `LoginSucceeded`, `LoginFailed`, `LoggedOut`,
  `OneTimePasswordExpired`, `OneTimePasswordRequested` and `EmptyOneTimePasswordReceived`.
