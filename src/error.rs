/// Everything the core can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The secret key has a character outside the base32 alphabet (`A-Z` and `2-7`).
    #[error("the secret key contains a character that is not in the base32 alphabet (A-Z, 2-7)")]
    InvalidCharacters,
    /// The secret key has fewer than [`MIN_SECRET_LENGTH`](crate::MIN_SECRET_LENGTH) characters.
    #[error("the secret key is too short: it needs at least {min} base32 characters")]
    SecretKeyTooShort {
        /// The shortest accepted length.
        min: usize,
    },
    /// Google Authenticator only accepts secret keys whose length is a power of two of at least 16.
    #[error(
        "the secret key is not compatible with Google Authenticator: its length must be a power of two of at least 16 \
         characters"
    )]
    IncompatibleWithGoogleAuthenticator,
    /// The one time password length is outside `1..=10`.
    #[error("the one time password length must be between 1 and 10 digits")]
    InvalidOtpLength,
    /// The key regeneration period is zero.
    #[error("the key regeneration period must be at least one second")]
    InvalidKeyRegeneration,
    /// An algorithm name other than `sha1`, `sha256` or `sha512`.
    #[error("unknown algorithm `{0}`: use sha1, sha256 or sha512")]
    UnknownAlgorithm(String),
    /// The operating system's random number generator failed.
    #[error("the system random number generator failed: {0}")]
    Random(String),
    /// The QR code could not be drawn.
    #[cfg(feature = "qrcode")]
    #[error("the QR code could not be drawn: {0}")]
    QrCode(#[from] laravel_qrcode::Error),
}

/// A `Result` with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;
