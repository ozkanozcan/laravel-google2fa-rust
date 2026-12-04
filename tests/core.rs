//! The framework-independent core: RFC test vectors, secrets, windows, replay protection and the provisioning URL.

use laravel_google2fa::{Algorithm, Error, Google2Fa, base32};

/// RFC 4226 appendix D: the key `12345678901234567890`, six digits.
const HOTP_VECTORS: [&str; 10] = [
    "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
];

const SHA1_KEY: &[u8] = b"12345678901234567890";
const SHA256_KEY: &[u8] = b"12345678901234567890123456789012";
const SHA512_KEY: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

/// RFC 6238 appendix B: time, then the SHA-1, SHA-256 and SHA-512 eight digit codes.
const TOTP_VECTORS: [(u64, &str, &str, &str); 6] = [
    (59, "94287082", "46119246", "90693936"),
    (1_111_111_109, "07081804", "68084774", "25091201"),
    (1_111_111_111, "14050471", "67062674", "99943326"),
    (1_234_567_890, "89005924", "91819424", "93441116"),
    (2_000_000_000, "69279037", "90698825", "38618901"),
    (20_000_000_000, "65353130", "77737706", "47863826"),
];

fn engine(algorithm: Algorithm) -> Google2Fa {
    Google2Fa::new()
        .algorithm(algorithm)
        .one_time_password_length(8)
        .unwrap()
        .key_regeneration(30)
        .unwrap()
}

#[test]
fn hotp_matches_the_rfc_4226_vectors() {
    let google2fa = Google2Fa::new();

    for (counter, expected) in HOTP_VECTORS.iter().enumerate() {
        assert_eq!(
            google2fa.oath_hotp_bytes(SHA1_KEY, counter as u64),
            *expected,
            "counter {counter}"
        );
    }
}

#[test]
fn totp_matches_the_rfc_6238_vectors_for_all_three_hashes() {
    for (time, sha1, sha256, sha512) in TOTP_VECTORS {
        for (algorithm, key, expected) in [
            (Algorithm::Sha1, SHA1_KEY, sha1),
            (Algorithm::Sha256, SHA256_KEY, sha256),
            (Algorithm::Sha512, SHA512_KEY, sha512),
        ] {
            let google2fa = engine(algorithm);
            let counter = google2fa.counter_at(time);

            assert_eq!(
                google2fa.oath_hotp_bytes(key, counter),
                expected,
                "{algorithm} at {time}"
            );
        }
    }
}

#[test]
fn totp_from_a_base32_secret_matches_the_rfc_6238_vectors() {
    // The RFC key, as Google Authenticator would store it.
    let secret = base32::encode(SHA1_KEY);
    assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

    let google2fa = engine(Algorithm::Sha1);

    for (time, sha1, ..) in TOTP_VECTORS {
        assert_eq!(google2fa.get_otp_at(&secret, time).unwrap(), sha1, "at {time}");
    }
}

#[test]
fn the_current_code_verifies_and_a_wrong_one_does_not() {
    let google2fa = Google2Fa::new();
    let secret = google2fa.generate_secret_key().unwrap();
    let code = google2fa.get_current_otp(&secret).unwrap();
    let wrong = if code == "000000" { "000001" } else { "000000" };

    assert_eq!(code.len(), 6);
    assert!(google2fa.verify_key(&secret, &code).unwrap());
    assert!(!google2fa.verify_key(&secret, wrong).unwrap());
    assert!(!google2fa.verify_key(&secret, "").unwrap());
    assert!(!google2fa.verify_key(&secret, &format!("{code}0")).unwrap());
}

#[test]
fn the_window_decides_which_neighbouring_periods_verify() {
    let google2fa = Google2Fa::new();
    let secret = base32::encode(SHA1_KEY).replace('=', "");
    let now = 1_111_111_109_u64;
    let counter = google2fa.counter_at(now);
    let code_at = |step: u64| google2fa.oath_totp(&secret, step).unwrap();

    // One period of drift either side verifies with the default window of one...
    for step in [counter - 1, counter, counter + 1] {
        assert_eq!(
            google2fa
                .verify_key_with(&secret, &code_at(step), None, Some(counter), None)
                .unwrap(),
            Some(step)
        );
    }

    // ...two periods do not, unless the window grows or shrinks.
    assert_eq!(
        google2fa
            .verify_key_with(&secret, &code_at(counter + 2), None, Some(counter), None)
            .unwrap(),
        None
    );
    assert_eq!(
        google2fa
            .verify_key_with(&secret, &code_at(counter + 2), Some(2), Some(counter), None)
            .unwrap(),
        Some(counter + 2)
    );
    assert_eq!(
        google2fa
            .verify_key_with(&secret, &code_at(counter + 1), Some(0), Some(counter), None)
            .unwrap(),
        None
    );
}

#[test]
fn a_code_cannot_be_replayed_once_its_time_step_is_stored() {
    let google2fa = Google2Fa::new();
    let secret = base32::encode(SHA1_KEY);
    let counter = google2fa.counter_at(1_111_111_109);
    let code = google2fa.oath_totp(&secret, counter).unwrap();

    let first = google2fa
        .verify_key_with(&secret, &code, None, Some(counter), None)
        .unwrap();
    assert_eq!(first, Some(counter));

    // The same code again, with the first step stored as the old timestamp.
    assert_eq!(
        google2fa
            .verify_key_with(&secret, &code, None, Some(counter), first)
            .unwrap(),
        None
    );

    // The next period's code is newer, so it still verifies.
    let next = google2fa.oath_totp(&secret, counter + 1).unwrap();
    assert_eq!(
        google2fa
            .verify_key_with(&secret, &next, None, Some(counter), first)
            .unwrap(),
        Some(counter + 1)
    );
}

#[test]
fn a_code_without_its_leading_zeros_is_padded_before_comparing() {
    let google2fa = Google2Fa::new();
    let secret = base32::encode(SHA1_KEY);
    // At time 1_111_111_109 with 6 digits the code is 081804 (the RFC's 07081804 truncated).
    let counter = google2fa.counter_at(1_111_111_109);
    let code = google2fa.oath_totp(&secret, counter).unwrap();

    assert_eq!(code, "081804");
    assert!(
        google2fa
            .verify_key_with(&secret, "81804", None, Some(counter), None)
            .unwrap()
            .is_some()
    );
}

#[test]
fn hotp_verification_looks_ahead_from_the_counter() {
    let google2fa = Google2Fa::new();
    let secret = base32::encode(SHA1_KEY);

    assert_eq!(google2fa.verify_hotp(&secret, HOTP_VECTORS[3], 1, 5).unwrap(), Some(3));
    assert_eq!(google2fa.verify_hotp(&secret, HOTP_VECTORS[3], 4, 5).unwrap(), None);
    assert_eq!(google2fa.verify_hotp(&secret, HOTP_VECTORS[0], 0, 0).unwrap(), Some(0));
}

#[test]
fn generated_secrets_are_base32_of_the_configured_length_and_differ() {
    let google2fa = Google2Fa::new();
    let first = google2fa.generate_secret_key().unwrap();
    let second = google2fa.generate_secret_key().unwrap();

    assert_eq!(first.len(), 16);
    assert!(
        first
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
    );
    assert_ne!(first, second);

    let long = Google2Fa::new().secret_length(32).generate_secret_key().unwrap();
    assert_eq!(long.len(), 32);
    assert_eq!(base32::decode(&long).unwrap().len(), 20);
}

#[test]
fn a_prefix_starts_the_secret_and_counts_towards_its_length() {
    let google2fa = Google2Fa::new();
    let secret = google2fa.generate_secret_key_with_prefix("ab2c").unwrap();

    assert!(secret.starts_with("AB2C"));
    assert_eq!(secret.len(), 16);
    assert!(matches!(
        google2fa.generate_secret_key_with_prefix("AB1C"),
        Err(Error::InvalidCharacters)
    ));
    assert!(matches!(
        google2fa.generate_secret_key_with_prefix(&"A".repeat(17)),
        Err(Error::InvalidCharacters)
    ));
}

#[test]
fn google_authenticator_compatibility_is_enforced_unless_switched_off() {
    let odd = Google2Fa::new().secret_length(20);

    assert!(matches!(
        odd.generate_secret_key(),
        Err(Error::IncompatibleWithGoogleAuthenticator)
    ));
    assert!(matches!(
        Google2Fa::new().validate_secret("JBSWY3DPEHPK3PXPAB"),
        Err(Error::IncompatibleWithGoogleAuthenticator)
    ));
    assert!(matches!(
        Google2Fa::new().validate_secret("JBSWY3D"),
        Err(Error::SecretKeyTooShort { .. })
    ));
    assert!(matches!(
        Google2Fa::new().validate_secret("JBSWY3DP1HPK3PXP"),
        Err(Error::InvalidCharacters)
    ));

    let relaxed = odd.enforce_google_authenticator_compatibility(false);
    assert_eq!(relaxed.generate_secret_key().unwrap().len(), 20);
    assert!(relaxed.validate_secret("JBSWY3DPEHPK3PXPAB").is_ok());
}

#[test]
fn settings_are_validated() {
    assert!(matches!(
        Google2Fa::new().one_time_password_length(0),
        Err(Error::InvalidOtpLength)
    ));
    assert!(matches!(
        Google2Fa::new().one_time_password_length(11),
        Err(Error::InvalidOtpLength)
    ));
    assert!(matches!(
        Google2Fa::new().key_regeneration(0),
        Err(Error::InvalidKeyRegeneration)
    ));
    assert_eq!("SHA-256".parse::<Algorithm>().unwrap(), Algorithm::Sha256);
    assert!(matches!("md5".parse::<Algorithm>(), Err(Error::UnknownAlgorithm(_))));
}

#[test]
fn the_provisioning_url_is_percent_encoded() {
    let google2fa = Google2Fa::new();

    assert_eq!(
        google2fa.qr_code_url("Acme Inc", "ada@example.com", "JBSWY3DPEHPK3PXP"),
        "otpauth://totp/Acme%20Inc:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Inc&algorithm=SHA1&digits=6&period=30"
    );

    let custom = Google2Fa::new()
        .algorithm(Algorithm::Sha256)
        .one_time_password_length(8)
        .unwrap()
        .key_regeneration(60)
        .unwrap();

    assert!(
        custom
            .qr_code_url("A&B", "x y", "JBSWY3DPEHPK3PXP")
            .ends_with("issuer=A%26B&algorithm=SHA256&digits=8&period=60")
    );
}

#[test]
fn an_invalid_secret_is_an_error_not_a_panic() {
    let google2fa = Google2Fa::new();

    assert!(google2fa.verify_key("not base32!!!!!!!!", "123456").is_err());
    assert!(google2fa.get_current_otp("").is_err());
}
