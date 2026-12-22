use base64::Engine;
use serde::de::DeserializeOwned;
use serde_json::Value;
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

/// Apply the full security header set to every response, including errors.
pub fn secure(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    let _ = headers.set(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' https://*.supabase.co wss://*.supabase.co; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    let _ = headers.set("X-Content-Type-Options", "nosniff");
    let _ = headers.set("Referrer-Policy", "no-referrer");
    let _ = headers.set("X-Frame-Options", "DENY");
    let _ = headers.set(
        "Permissions-Policy",
        "camera=(self), microphone=(self), display-capture=(self), geolocation=(), payment=()",
    );
    let _ = headers.set(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    );
    let _ = headers.set("Cross-Origin-Opener-Policy", "same-origin");
    let _ = headers.set("Cross-Origin-Resource-Policy", "same-origin");
    resp
}

/// JSON error responses with security headers and no caching.
pub fn api_error(msg: &str, status: u16) -> Response {
    let body = serde_json::json!({ "message": msg }).to_string();
    let mut resp = secure(
        Response::ok(body)
            .unwrap_or_else(|_| Response::ok("{}").unwrap())
            .with_status(status),
    );
    let _ = resp.headers_mut().set("Content-Type", "application/json; charset=utf-8");
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    resp
}

pub async fn json_body<T: DeserializeOwned>(req: &mut Request) -> Result<T, Response> {
    req.json::<T>()
        .await
        .map_err(|_| api_error("Invalid JSON body", 400))
}

/// Reject cross-origin state changes. Browsers send an Origin header on POST.
pub fn valid_origin(req: &Request) -> bool {
    let origin = match req.headers().get("Origin") {
        Ok(Some(o)) => o,
        Ok(None) => return true, // non-browser clients
        Err(_) => return false,
    };
    let url = match req.url() {
        Ok(u) => u,
        Err(_) => return false,
    };
    let scheme = url.scheme();
    let host = match url.host_str() {
        Some(h) => h,
        None => return false,
    };
    let expected = match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    origin.trim() == expected || origin.trim_end_matches('/') == expected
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

fn b64url_bytes(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() > 8192 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return None;
    }
    let padded = s.replace('-', "+").replace('_', "/");
    let padded = format!("{padded}{}", "=".repeat((4 - padded.len() % 4) % 4));
    base64::engine::general_purpose::STANDARD.decode(padded).ok()
}

/// Validate a browser-generated P-256 JWK string.
pub fn valid_jwk(raw: &str) -> bool {
    if raw.len() > 4096 {
        return false;
    }
    let jwk: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if jwk.get("kty").and_then(|v| v.as_str()) != Some("EC")
        || jwk.get("crv").and_then(|v| v.as_str()) != Some("P-256")
    {
        return false;
    }
    for field in ["x", "y"] {
        let value = match jwk.get(field).and_then(|v| v.as_str()) {
            Some(v) => v,
            None => return false,
        };
        match b64url_bytes(value) {
            Some(bytes) if bytes.len() == 32 => {}
            _ => return false,
        }
    }
    true
}

/// Validate a wrapped-key bundle (salt 16B, IV 12B, ciphertext 1..8192B).
pub fn valid_wrapped_bundle(raw: &str) -> bool {
    if raw.len() > 8192 {
        return false;
    }
    let bundle: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let salt = match bundle.get("s").and_then(|v| v.as_str()).and_then(b64url_bytes) {
        Some(b) if b.len() == 16 => b,
        _ => return false,
    };
    let iv = match bundle.get("i").and_then(|v| v.as_str()).and_then(b64url_bytes) {
        Some(b) if b.len() == 12 => b,
        _ => return false,
    };
    let data = match bundle.get("d").and_then(|v| v.as_str()).and_then(b64url_bytes) {
        Some(b) if !b.is_empty() && b.len() <= 8192 => b,
        _ => return false,
    };
    let _ = (salt, iv, data);
    true
}

pub fn valid_b64(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'+' || b == b'/')
        && base64::engine::general_purpose::STANDARD
            .decode(s)
            .map(|v| v.len() <= max_len)
            .unwrap_or(false)
}

pub fn js(s: &str) -> JsValue {
    JsValue::from_str(s)
}
