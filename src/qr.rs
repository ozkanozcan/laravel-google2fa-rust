use laravel_qrcode::QrCode;

use crate::error::Result;
use crate::google2fa::Google2Fa;

impl Google2Fa {
    /// The provisioning QR code as an inline `<svg>` element (the counterpart of `getQRCodeInline` with the
    /// SVG backend). `size` is the side in pixels; use `200` for a phone to scan from a screen.
    ///
    /// # Errors
    ///
    /// [`Error::QrCode`](crate::Error::QrCode) when the data does not fit a QR code.
    pub fn qr_code_svg(&self, company: &str, holder: &str, secret: &str, size: u32) -> Result<String> {
        let url = self.qr_code_url(company, holder, secret);

        Ok(QrCode::new().size(size).svg_inline(url)?)
    }

    /// The provisioning QR code as a `data:image/svg+xml;base64,...` URI, for `<img src="...">`.
    ///
    /// # Errors
    ///
    /// [`Error::QrCode`](crate::Error::QrCode) when the data does not fit a QR code.
    pub fn qr_code_inline(&self, company: &str, holder: &str, secret: &str, size: u32) -> Result<String> {
        let url = self.qr_code_url(company, holder, secret);

        Ok(QrCode::new().size(size).svg_data_uri(url)?)
    }

    /// The provisioning QR code as a `data:image/png;base64,...` URI (the `png` feature).
    ///
    /// # Errors
    ///
    /// [`Error::QrCode`](crate::Error::QrCode) when the data does not fit a QR code.
    #[cfg(feature = "png")]
    pub fn qr_code_png_inline(&self, company: &str, holder: &str, secret: &str, size: u32) -> Result<String> {
        let url = self.qr_code_url(company, holder, secret);

        Ok(QrCode::new().size(size).png_data_uri(url)?)
    }
}
