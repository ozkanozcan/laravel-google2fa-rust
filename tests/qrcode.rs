//! Inline QR codes for the provisioning URL.
#![cfg(feature = "qrcode")]

use laravel_google2fa::Google2Fa;

#[test]
fn the_provisioning_url_is_drawn_as_svg() {
    let google2fa = Google2Fa::new();
    let svg = google2fa
        .qr_code_svg("Acme", "ada@example.com", "JBSWY3DPEHPK3PXP", 160)
        .unwrap();
    let uri = google2fa
        .qr_code_inline("Acme", "ada@example.com", "JBSWY3DPEHPK3PXP", 160)
        .unwrap();

    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("width=\"160\""));
    assert!(uri.starts_with("data:image/svg+xml;base64,"));
}

#[cfg(feature = "png")]
#[test]
fn the_provisioning_url_is_drawn_as_png() {
    let uri = Google2Fa::new()
        .qr_code_png_inline("Acme", "ada@example.com", "JBSWY3DPEHPK3PXP", 160)
        .unwrap();

    assert!(uri.starts_with("data:image/png;base64,"));
}
