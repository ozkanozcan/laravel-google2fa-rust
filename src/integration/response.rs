use ::laravel::Result;
use ::laravel::http::{Json, Method, Request, Response};
use ::laravel::view::{Html, ViewData, view};
use serde_json::json;

use crate::integration::config::Google2FaConfig;
use crate::integration::session::Outcome;

/// The response that asks for a one time password.
///
/// The status follows the PHP package: `200` for a `GET` (the form itself), else `400` for an empty code and
/// `422` for a wrong one.
pub(crate) fn challenge(request: &Request, config: &Google2FaConfig, outcome: Outcome) -> Result<Response> {
    let status = if *request.method() == Method::GET {
        200
    } else if outcome == Outcome::Empty {
        400
    } else {
        422
    };
    let message = match status {
        422 => &config.wrong_otp,
        400 => &config.cannot_be_empty,
        _ => &config.unknown,
    };

    if request.expects_json() {
        return Ok(Response::new(Json(json!({ "message": message }))).with_status(status));
    }

    if ::laravel::view::exists(&config.view) {
        let mut data = ViewData::new();
        data.insert("otp_input", &config.otp_input);
        data.insert("message", (status != 200).then_some(message));
        if status != 200 {
            data.insert("errors", json!({ "message": [message] }));
        }

        return Ok(Response::new(view(config.view.clone(), data).with_status(status)));
    }

    let page = fallback_page(config, (status != 200).then_some(message.as_str()));

    Ok(Response::new(Html::raw(page)).with_status(status))
}

fn fallback_page(config: &Google2FaConfig, error: Option<&str>) -> String {
    let token = ::laravel::session::csrf_field()
        .map(|field| field.into_string())
        .unwrap_or_default();
    let error = error.map_or_else(String::new, |message| {
        format!("<p role=\"alert\" style=\"color:#b91c1c\">{}</p>", escape(message))
    });

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, \
         initial-scale=1\"><title>Two-factor authentication</title></head><body style=\"font-family:system-ui,sans-serif;\
         max-width:24rem;margin:4rem auto;padding:0 1rem\"><h1>Two-factor authentication</h1><p>Enter the code from your \
         authenticator app.</p>{error}<form method=\"post\">{token}<input name=\"{name}\" inputmode=\"numeric\" \
         autocomplete=\"one-time-code\" autofocus required style=\"font-size:1.25rem;width:100%;box-sizing:border-box\">\
         <p><button type=\"submit\">Verify</button></p></form></body></html>",
        name = escape(&config.otp_input),
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
