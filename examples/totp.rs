//! The framework-independent core: a secret, a provisioning URL, a code and its verification.
//!
//! ```text
//! cargo run --example totp
//! ```

use laravel_google2fa::{Algorithm, Google2Fa};

fn main() -> laravel_google2fa::Result<()> {
    let google2fa = Google2Fa::new().algorithm(Algorithm::Sha1).window(1);

    // 1. When the user turns two-factor authentication on: make a secret and show it as a QR code.
    let secret = google2fa.generate_secret_key()?;
    println!("secret: {secret}");
    println!("url:    {}", google2fa.qr_code_url("Acme", "ada@example.com", &secret));

    // 2. The user types the code their app shows.
    let typed = google2fa.get_current_otp(&secret)?;
    println!("code:   {typed}");

    // 3. Verify it. Store the returned time step to refuse the same code a second time.
    let counter = google2fa.verify_key_newer(&secret, &typed, None)?;
    println!("valid:  {counter:?}");
    println!("replay: {:?}", google2fa.verify_key_newer(&secret, &typed, counter)?);

    Ok(())
}
