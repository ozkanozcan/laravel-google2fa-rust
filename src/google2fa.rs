use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::algorithm::Algorithm;
use crate::base32;
use crate::error::{Error, Result};

/// The shortest secret key (in base32 characters) this crate accepts.
pub const MIN_SECRET_LENGTH: usize = 8;

/// The shortest secret key that Google Authenticator accepts.
const GOOGLE_AUTHENTICATOR_MIN_LENGTH: usize = 16;

/// A TOTP/HOTP engine, the counterpart of `PragmaRX\Google2FA\Google2FA`.
///
/// It holds only settings, never a secret, so it is cheap to clone and safe to log. Secrets are base32
/// strings, as Google Authenticator shows them.
///
/// ```
/// use laravel_google2fa::Google2Fa;
///
/// let google2fa = Google2Fa::new();
/// let secret = google2fa.generate_secret_key().unwrap();
/// let code = google2fa.get_current_otp(&secret).unwrap();
///
/// assert!(google2fa.verify_key(&secret, &code).unwrap());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Google2Fa {
    key_regeneration: u64,
    otp_length: u32,
    algorithm: Algorithm,
    window: u64,
    secret_length: usize,
    enforce_google_authenticator_compatibility: bool,
}

impl Default for Google2Fa {
    fn default() -> Self {
        Self {
            key_regeneration: 30,
            otp_length: 6,
            algorithm: Algorithm::Sha1,
            window: 1,
            secret_length: 16,
            enforce_google_authenticator_compatibility: true,
        }
    }
}

impl Google2Fa {
    /// An engine with the Google Authenticator defaults: 30 second periods, 6 digits, SHA-1, a window of
    /// one period either side and 16 character secrets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many seconds one code lasts (`getKeyRegeneration`). Default 30.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKeyRegeneration`] for zero.
    pub fn key_regeneration(mut self, seconds: u64) -> Result<Self> {
        if seconds == 0 {
            return Err(Error::InvalidKeyRegeneration);
        }
        self.key_regeneration = seconds;

        Ok(self)
    }

    /// How many digits a code has (`setOneTimePasswordLength`). Default 6.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOtpLength`] outside `1..=10`.
    pub fn one_time_password_length(mut self, digits: u32) -> Result<Self> {
        if !(1..=10).contains(&digits) {
            return Err(Error::InvalidOtpLength);
        }
        self.otp_length = digits;

        Ok(self)
    }

    /// The hash behind the codes (`setAlgorithm`). Default [`Algorithm::Sha1`].
    #[must_use]
    pub const fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// How many periods either side of now still verify (`setWindow`). Default 1, so a code is accepted
    /// from 30 seconds before to 30 seconds after its own period, which absorbs clock drift.
    #[must_use]
    pub const fn window(mut self, window: u64) -> Self {
        self.window = window;
        self
    }

    /// How many base32 characters [`generate_secret_key`](Self::generate_secret_key) makes
    /// (`setSecretKeyLength`). Default 16 (80 bits).
    #[must_use]
    pub const fn secret_length(mut self, length: usize) -> Self {
        self.secret_length = length;
        self
    }

    /// Whether secrets must suit Google Authenticator: at least 16 characters and a power of two
    /// (`setEnforceGoogleAuthenticatorCompatibility`). On by default.
    #[must_use]
    pub const fn enforce_google_authenticator_compatibility(mut self, enforce: bool) -> Self {
        self.enforce_google_authenticator_compatibility = enforce;
        self
    }

    /// The configured period in seconds.
    #[must_use]
    pub const fn get_key_regeneration(&self) -> u64 {
        self.key_regeneration
    }

    /// The configured number of digits.
    #[must_use]
    pub const fn get_one_time_password_length(&self) -> u32 {
        self.otp_length
    }

    /// The configured hash.
    #[must_use]
    pub const fn get_algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The configured verification window.
    #[must_use]
    pub const fn get_window(&self) -> u64 {
        self.window
    }

    /// The configured secret length.
    #[must_use]
    pub const fn get_secret_length(&self) -> usize {
        self.secret_length
    }

    /// A new random base32 secret key of the configured length (`generateSecretKey`).
    ///
    /// # Errors
    ///
    /// [`Error::IncompatibleWithGoogleAuthenticator`] or [`Error::SecretKeyTooShort`] when the configured
    /// length is not allowed, and [`Error::Random`] when the system has no random numbers.
    pub fn generate_secret_key(&self) -> Result<String> {
        self.generate_secret_key_with_prefix("")
    }

    /// Like [`generate_secret_key`](Self::generate_secret_key), but the secret starts with `prefix`, which
    /// counts towards the length. A prefix makes secrets recognizable, for instance to carry a tenant id.
    ///
    /// # Errors
    ///
    /// The errors of [`generate_secret_key`](Self::generate_secret_key), and [`Error::InvalidCharacters`] when
    /// the prefix is not base32 or is longer than the secret.
    pub fn generate_secret_key_with_prefix(&self, prefix: &str) -> Result<String> {
        let length = self.secret_length;

        self.check_length(length)?;

        let prefix = prefix.to_ascii_uppercase();
        if !base32::is_valid(&prefix) || prefix.contains('=') || prefix.len() > length {
            return Err(Error::InvalidCharacters);
        }

        let mut random = vec![0_u8; length - prefix.len()];
        getrandom::fill(&mut random).map_err(|error| Error::Random(error.to_string()))?;

        let mut secret = prefix;
        // 32 characters, so the low five bits of a random byte are uniform.
        secret.extend(
            random
                .into_iter()
                .map(|byte| char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[usize::from(byte & 0x1f)])),
        );

        Ok(secret)
    }

    /// Checks a secret the way every verification does: base32 characters, a length that is long enough
    /// and, when enforced, one that Google Authenticator accepts. Returns the decoded key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCharacters`], [`Error::SecretKeyTooShort`] or
    /// [`Error::IncompatibleWithGoogleAuthenticator`].
    pub fn validate_secret(&self, secret: &str) -> Result<Vec<u8>> {
        let key = base32::decode(secret)?;
        let length = secret
            .bytes()
            .filter(|byte| !matches!(byte, b'=' | b' ' | b'\t' | b'\r' | b'\n'))
            .count();

        self.check_length(length)?;

        Ok(key)
    }

    fn check_length(&self, length: usize) -> Result<()> {
        if length < MIN_SECRET_LENGTH {
            return Err(Error::SecretKeyTooShort { min: MIN_SECRET_LENGTH });
        }

        if self.enforce_google_authenticator_compatibility
            && (length < GOOGLE_AUTHENTICATOR_MIN_LENGTH || !length.is_power_of_two())
        {
            return Err(Error::IncompatibleWithGoogleAuthenticator);
        }

        Ok(())
    }

    /// The current time step: Unix time divided by the period (`getTimestamp`).
    #[must_use]
    pub fn get_timestamp(&self) -> u64 {
        self.counter_at(unix_now())
    }

    /// The time step that contains the Unix time `seconds`.
    #[must_use]
    pub const fn counter_at(&self, seconds: u64) -> u64 {
        seconds / self.key_regeneration
    }

    /// The code for a time step: HOTP over the step number (`oathTotp`).
    ///
    /// # Errors
    ///
    /// The errors of [`validate_secret`](Self::validate_secret).
    pub fn oath_totp(&self, secret: &str, counter: u64) -> Result<String> {
        Ok(self.oath_hotp_bytes(&self.validate_secret(secret)?, counter))
    }

    /// The code that is valid now (`getCurrentOtp`).
    ///
    /// # Errors
    ///
    /// The errors of [`validate_secret`](Self::validate_secret).
    pub fn get_current_otp(&self, secret: &str) -> Result<String> {
        self.oath_totp(secret, self.get_timestamp())
    }

    /// The code that is valid at a Unix time, in seconds.
    ///
    /// # Errors
    ///
    /// The errors of [`validate_secret`](Self::validate_secret).
    pub fn get_otp_at(&self, secret: &str, unix_seconds: u64) -> Result<String> {
        self.oath_totp(secret, self.counter_at(unix_seconds))
    }

    /// The RFC 4226 HOTP value for a raw key and a counter (`oathHotp`), with the configured hash and number
    /// of digits. RFC 6238 TOTP is this with a time step as the counter.
    #[must_use]
    pub fn oath_hotp_bytes(&self, key: &[u8], counter: u64) -> String {
        let digest = self.hmac(key, &counter.to_be_bytes());
        let offset = digest.last().map_or(0, |byte| usize::from(byte & 0x0f));
        let mut truncated = [0_u8; 4];

        if let Some(chunk) = digest.get(offset..offset + 4) {
            truncated.copy_from_slice(chunk);
        }

        let binary = u64::from(u32::from_be_bytes(truncated) & 0x7fff_ffff);
        let code = binary % 10_u64.pow(self.otp_length);

        format!("{code:0width$}", width = self.otp_length as usize)
    }

    fn hmac(&self, key: &[u8], message: &[u8]) -> Vec<u8> {
        // HMAC accepts keys of any length, so `new_from_slice` cannot fail; an empty result would only make the
        // check fail closed.
        match self.algorithm {
            Algorithm::Sha1 => {
                Hmac::<Sha1>::new_from_slice(key).map(|mac| mac.chain_update(message).finalize().into_bytes().to_vec())
            }
            Algorithm::Sha256 => Hmac::<Sha256>::new_from_slice(key)
                .map(|mac| mac.chain_update(message).finalize().into_bytes().to_vec()),
            Algorithm::Sha512 => Hmac::<Sha512>::new_from_slice(key)
                .map(|mac| mac.chain_update(message).finalize().into_bytes().to_vec()),
        }
        .unwrap_or_default()
    }

    /// Whether `key` is valid now, within the configured window (`verifyKey`).
    ///
    /// # Errors
    ///
    /// The errors of [`validate_secret`](Self::validate_secret).
    pub fn verify_key(&self, secret: &str, key: &str) -> Result<bool> {
        Ok(self.verify_key_with(secret, key, None, None, None)?.is_some())
    }

    /// Like [`verify_key`](Self::verify_key), but a code only counts when its time step is newer than
    /// `old_counter`, so a code that was already used cannot be used again (`verifyKeyNewer`). Returns the
    /// matching time step, which the caller stores for the next call.
    ///
    /// ```
    /// use laravel_google2fa::Google2Fa;
    ///
    /// let google2fa = Google2Fa::new();
    /// let secret = google2fa.generate_secret_key().unwrap();
    /// let code = google2fa.get_current_otp(&secret).unwrap();
    ///
    /// let counter = google2fa.verify_key_newer(&secret, &code, None).unwrap().unwrap();
    /// assert_eq!(google2fa.verify_key_newer(&secret, &code, Some(counter)).unwrap(), None);
    /// ```
    ///
    /// # Errors
    ///
    /// The errors of [`validate_secret`](Self::validate_secret).
    pub fn verify_key_newer(&self, secret: &str, key: &str, old_counter: Option<u64>) -> Result<Option<u64>> {
        self.verify_key_with(secret, key, None, None, old_counter)
    }

    /// The general verification (`verifyKey` with all its arguments): `window` overrides the configured one,
    /// `counter` replaces "now" (a time step, see [`counter_at`](Self::counter_at)) and `old_counter` is the
    /// last accepted time step. Returns the time step that matched.
    ///
    /// Every step of the window is compared, whether or not an earlier one matched, so the time taken does not
    /// say where the match was.
    ///
    /// # Errors
    ///
    /// The errors of [`validate_secret`](Self::validate_secret).
    pub fn verify_key_with(
        &self,
        secret: &str,
        key: &str,
        window: Option<u64>,
        counter: Option<u64>,
        old_counter: Option<u64>,
    ) -> Result<Option<u64>> {
        let key_bytes = self.validate_secret(secret)?;
        let window = window.unwrap_or(self.window);
        let counter = counter.unwrap_or_else(|| self.get_timestamp());
        let ending = counter.saturating_add(window);
        let mut starting = counter.saturating_sub(window);

        if let Some(old) = old_counter {
            starting = starting.max(old.saturating_add(1));
        }

        let key = self.pad(key);
        let mut matched = None;

        for step in starting..=ending {
            if constant_time_eq(self.oath_hotp_bytes(&key_bytes, step).as_bytes(), key.as_bytes()) && matched.is_none()
            {
                matched = Some(step);
            }
        }

        Ok(matched)
    }

    /// RFC 4226 HOTP verification with look-ahead: the first counter in `counter..=counter + look_ahead` whose
    /// code is `key`. The caller stores the returned counter plus one.
    ///
    /// # Errors
    ///
    /// The errors of [`validate_secret`](Self::validate_secret).
    pub fn verify_hotp(&self, secret: &str, key: &str, counter: u64, look_ahead: u64) -> Result<Option<u64>> {
        let key_bytes = self.validate_secret(secret)?;
        let key = self.pad(key);
        let mut matched = None;

        for step in counter..=counter.saturating_add(look_ahead) {
            if constant_time_eq(self.oath_hotp_bytes(&key_bytes, step).as_bytes(), key.as_bytes()) && matched.is_none()
            {
                matched = Some(step);
            }
        }

        Ok(matched)
    }

    /// The `otpauth://` provisioning URL that authenticator apps read from a QR code (`getQRCodeUrl`).
    ///
    /// ```
    /// use laravel_google2fa::Google2Fa;
    ///
    /// let url = Google2Fa::new().qr_code_url("Acme Inc", "ada@example.com", "JBSWY3DPEHPK3PXP");
    ///
    /// assert_eq!(
    ///     url,
    ///     "otpauth://totp/Acme%20Inc:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Inc&algorithm=SHA1&digits=6&period=30"
    /// );
    /// ```
    #[must_use]
    pub fn qr_code_url(&self, company: &str, holder: &str, secret: &str) -> String {
        let company = rawurlencode(company);

        format!(
            "otpauth://totp/{company}:{holder}?secret={secret}&issuer={company}&algorithm={algorithm}&digits={digits}&period={period}",
            holder = rawurlencode(holder),
            secret = rawurlencode(secret),
            algorithm = self.algorithm.name().to_ascii_uppercase(),
            digits = self.otp_length,
            period = self.key_regeneration,
        )
    }

    fn pad(&self, key: &str) -> String {
        format!("{key:0>width$}", width = self.otp_length as usize)
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Compares in time that depends only on the length, like PHP's `hash_equals`.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

/// PHP's `rawurlencode`: everything but `A-Za-z0-9-_.~` is percent encoded.
fn rawurlencode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());

    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }

    out
}
