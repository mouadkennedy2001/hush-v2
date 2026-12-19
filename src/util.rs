use base64::Engine;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use worker::{js_sys, wasm_bindgen::JsValue, Request, Response};

pub fn now_secs() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

pub fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| format!("random: {e}"))?;
    Ok(buf)
}

pub fn random_token(len: usize) -> Result<String, String> {
    Ok(hex::encode(random_bytes(len)?))
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn secure(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    let _ = headers.set(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    let _ = headers.set("X-Content-Type-Options", "nosniff");
    let _ = headers.set("Referrer-Policy", "no-referrer");
    let _ = headers.set("X-Frame-Options", "DENY");
    let _ = headers.set(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=()",
    );
    let _ = headers.set(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    );
    resp
}

pub fn api_error(msg: &str, status: u16) -> Response {
    secure(Response::error(msg, status).unwrap_or_else(|_| {
        Response::ok("error").unwrap().with_status(status)
    }))
}

pub async fn json_body<T: DeserializeOwned>(req: &mut Request) -> Result<T, Response> {
    req.json::<T>()
        .await
        .map_err(|_| api_error("Invalid JSON body", 400))
}

pub fn is_valid_email(email: &str) -> bool {
    let email = email.trim();
    if email.len() < 6 || email.len() > 254 || email.chars().any(char::is_whitespace) {
        return false;
    }
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    parts.next().is_none()
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

pub fn valid_b64(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && base64::engine::general_purpose::STANDARD
            .decode(s)
            .map(|v| v.len() <= max_len)
            .unwrap_or(false)
}

pub fn js(s: &str) -> JsValue {
    JsValue::from_str(s)
}
