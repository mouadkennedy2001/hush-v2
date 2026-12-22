mod auth;
mod model;
mod util;

use auth::cookie_value;
use model::*;
use serde_json::{json, Value};
use util::*;
use wasm_bindgen::JsValue;
use worker::*;

const SESSION_MAX_AGE: i64 = 60 * 60 * 24 * 30;
const MAGIC_MAX_AGE: i64 = 60 * 15;

fn internal<E: std::fmt::Display>(e: E) -> Error {
    console_error!("{}", e);
    Error::RustError("Internal server error".to_string())
}

fn json_response(value: &Value) -> Result<Response> {
    let mut resp = secure(Response::from_json(value)?);
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    Ok(resp)
}

fn page(html: &str) -> Result<Response> {
    Ok(secure(Response::from_html(html)?))
}

fn asset(body: &'static str, content_type: &str) -> Result<Response> {
    let mut resp = secure(Response::ok(body)?);
    let _ = resp.headers_mut().set("Content-Type", content_type);
    Ok(resp)
}

fn db(ctx: &RouteContext<()>) -> Result<D1Database> {
    ctx.env.d1("DB")
}

fn optional_secret(env: &Env, name: &str) -> String {
    if let Ok(s) = env.secret(name) { return s.to_string(); }
    if let Ok(v) = env.var(name) { return v.to_string(); }
    String::new()
}

async fn current_user(req: &Request, ctx: &RouteContext<()>) -> Result<Option<UserRow>> {
    let cookie = req.headers().get("Cookie")?;
    let token = match cookie_value(cookie, auth::SESSION_COOKIE) {
        Some(t) => t,
        None => return Ok(None),
    };
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let d1 = db(ctx)?;
    let session = d1
        .prepare("SELECT user_id, expires_at FROM sessions WHERE token_hash = ?1")
        .bind(&[js(&hash_token(&token))])?
        .first::<SessionRow>(None)
        .await?;
    let session = match session {
        Some(s) if s.expires_at > now_secs() as f64 => s,
        _ => return Ok(None),
    };
    // Opportunistic cleanup of expired sessions.
    let _ = d1
        .prepare("DELETE FROM sessions WHERE expires_at <= ?1")
        .bind(&[JsValue::from_f64(now_secs() as f64)])?
        .run()
        .await;
    let user = d1
        .prepare(
            "SELECT id, email, display_name, password_hash, public_key, wrapped_private_key, email_verified FROM users WHERE id = ?1",
        )
        .bind(&[JsValue::from_f64(session.user_id)])?
        .first::<UserRow>(None)
        .await?;
    Ok(user)
}

fn me_json(user: &UserRow) -> Value {
    json!({
        "id": user.id as i64,
        "email": user.email,
        "display_name": user.display_name,
        "public_key": user.public_key,
        "wrapped_private_key": user.wrapped_private_key
    })
}

async fn start_session(d1: &D1Database, user_id: f64) -> Result<String> {
    let token = random_token(32).map_err(internal)?;
    d1.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)")
        .bind(&[
            js(&hash_token(&token)),
            JsValue::from_f64(user_id),
            JsValue::from_f64((now_secs() + SESSION_MAX_AGE) as f64),
        ])?
        .run()
        .await?;
    Ok(token)
}

fn require_origin(req: &Request) -> Result<Option<Response>> {
    if valid_origin(req) {
        Ok(None)
    } else {
        Ok(Some(api_error("Cross-origin request rejected", 403)))
    }
}

// ---------- static pages ----------

fn index(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    page(include_str!("../web/index.html"))
}

fn styles(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../web/styles.css"), "text/css; charset=utf-8")
}

fn tokens(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../design-tokens.css"), "text/css; charset=utf-8")
}

fn app(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../web/app.js"), "application/javascript; charset=utf-8")
}

fn lang_en(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../lang/en.json"), "application/json; charset=utf-8")
}

fn lang_ar(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../lang/ar.json"), "application/json; charset=utf-8")
}

fn manifest(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../web/manifest.webmanifest"), "application/manifest+json; charset=utf-8")
}

fn sw(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../web/sw.js"), "application/javascript; charset=utf-8")
}

fn icon(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    asset(include_str!("../web/icon.svg"), "image/svg+xml")
}

fn config(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    json_response(&json!({
        "app_name": "VEIL",
        "supabase_url": optional_secret(&ctx.env, "SUPABASE_URL"),
        "supabase_anon_key": optional_secret(&ctx.env, "SUPABASE_ANON_KEY"),
        "magic_email_enabled": !optional_secret(&ctx.env, "RESEND_API_KEY").is_empty(),
    }))
}

// ---------- auth ----------

async fn register(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let body: RegisterBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let email = body.email.trim().to_lowercase();
    let display_name = body.display_name.trim();
    if !is_valid_email(&email) {
        return Ok(api_error("Enter a valid email address", 400));
    }
    if display_name.is_empty() || display_name.chars().count() > 80 {
        return Ok(api_error("Display name must be 1-80 characters", 400));
    }
    if body.password.len() < 12 || body.password.len() > 200 {
        return Ok(api_error("Password must be at least 12 characters", 400));
    }
    if !valid_jwk(&body.public_key) {
        return Ok(api_error("Invalid public key", 400));
    }
    if !valid_wrapped_bundle(&body.wrapped_private_key) {
        return Ok(api_error("Invalid encryption key material", 400));
    }

    let d1 = db(&ctx)?;
    let existing = d1
        .prepare("SELECT id FROM users WHERE email = ?1")
        .bind(&[js(&email)])?
        .first::<f64>(Some("id"))
        .await?;
    if existing.is_some() {
        return Ok(api_error("An account with that email already exists", 409));
    }
    let password_hash = auth::hash_password(&body.password).map_err(internal)?;
    let created_at = now_secs();
    d1.prepare(
        "INSERT INTO users (email, display_name, password_hash, public_key, wrapped_private_key, email_verified, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
    )
    .bind(&[
        js(&email),
        js(display_name),
        js(&password_hash),
        js(&body.public_key),
        js(&body.wrapped_private_key),
        JsValue::from_f64(created_at as f64),
    ])?
    .run()
    .await?;

    let user = d1
        .prepare(
            "SELECT id, email, display_name, password_hash, public_key, wrapped_private_key, email_verified FROM users WHERE email = ?1",
        )
        .bind(&[js(&email)])?
        .first::<UserRow>(None)
        .await?
        .ok_or_else(|| internal("user not found after insert"))?;
    let token = start_session(&d1, user.id).await?;
    let mut resp = json_response(&me_json(&user))?;
    let _ = resp.headers_mut().set("Set-Cookie", &auth::session_cookie(&token, SESSION_MAX_AGE));
    Ok(resp)
}

async fn login(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let body: LoginBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let email = body.email.trim().to_lowercase();
    if body.password.len() > 200 {
        return Ok(api_error("Invalid email or password", 401));
    }
    let d1 = db(&ctx)?;
    let user = d1
        .prepare(
            "SELECT id, email, display_name, password_hash, public_key, wrapped_private_key, email_verified FROM users WHERE email = ?1",
        )
        .bind(&[js(&email)])?
        .first::<UserRow>(None)
        .await?;
    let user = match user {
        Some(u) if auth::verify_password(&body.password, &u.password_hash) => u,
        _ => return Ok(api_error("Invalid email or password", 401)),
    };
    let token = start_session(&d1, user.id).await?;
    let mut resp = json_response(&me_json(&user))?;
    let _ = resp.headers_mut().set("Set-Cookie", &auth::session_cookie(&token, SESSION_MAX_AGE));
    Ok(resp)
}

async fn logout(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let cookie = req.headers().get("Cookie")?;
    if let Some(token) = cookie_value(cookie, auth::SESSION_COOKIE) {
        let d1 = db(&ctx)?;
        d1.prepare("DELETE FROM sessions WHERE token_hash = ?1")
            .bind(&[js(&hash_token(&token))])?
            .run()
            .await?;
    }
    let mut resp = json_response(&json!({"ok": true}))?;
    let _ = resp.headers_mut().set("Set-Cookie", &auth::clear_cookie());
    Ok(resp)
}

async fn me(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    match current_user(&req, &ctx).await? {
        Some(user) => json_response(&me_json(&user)),
        None => Ok(api_error("Not signed in", 401)),
    }
}

async fn update_wrapped_key(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let body: WrappedKeyBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if !valid_wrapped_bundle(&body.wrapped_private_key) {
        return Ok(api_error("Invalid encryption key material", 400));
    }
    let d1 = db(&ctx)?;
    d1.prepare("UPDATE users SET wrapped_private_key = ?1 WHERE id = ?2")
        .bind(&[js(&body.wrapped_private_key), JsValue::from_f64(user.id)])?
        .run()
        .await?;
    json_response(&json!({"ok": true}))
}

/// Send a JSON POST via the Worker runtime (Resend / Supabase admin).
fn origin_of(url: &worker::Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

async fn http_post(url: &str, headers: &[(&str, &str)], body: &str) -> Result<String, String> {
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let hs = Headers::new();
    for (k, v) in headers {
        let _ = hs.set(k, v);
    }
    init.with_headers(hs);
    init.with_body(Some(JsValue::from_str(body)));
    let req = Request::new_with_init(url, &init).map_err(|e| e.to_string())?;
    let mut resp = Fetch::Request(req).send().await.map_err(|e| e.to_string())?;
    resp.text().await.map_err(|e| e.to_string())
}

async fn magic_request(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let body: EmailBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let email = body.email.trim().to_lowercase();
    // Always respond the same way to avoid account enumeration.
    let generic = json_response(&json!({"ok": true, "message": "If the account exists, a link has been sent."}))?;
    if !is_valid_email(&email) {
        return Ok(generic);
    }
    let d1 = db(&ctx)?;
    let user = d1
        .prepare("SELECT id, display_name FROM users WHERE email = ?1")
        .bind(&[js(&email)])?
        .first::<Value>(None)
        .await?;
    let user = match user {
        Some(u) => u,
        None => return Ok(generic),
    };

    let resend_key = optional_secret(&ctx.env, "RESEND_API_KEY");
    if resend_key.is_empty() {
        return Ok(api_error("Email provider is not configured", 503));
    }

    let token = random_token(32).map_err(internal)?;
    d1.prepare("INSERT INTO magic_links (token_hash, email, expires_at, used) VALUES (?1, ?2, ?3, 0)")
        .bind(&[
            js(&hash_token(&token)),
            js(&email),
            JsValue::from_f64((now_secs() + MAGIC_MAX_AGE) as f64),
        ])?
        .run()
        .await?;

    // Mirror the account into Supabase Auth when configured (magic-link identity).
    let supabase_url = optional_secret(&ctx.env, "SUPABASE_URL");
    let service_key = optional_secret(&ctx.env, "SUPABASE_SERVICE_ROLE_KEY");
    if !supabase_url.is_empty() && !service_key.is_empty() {
        let admin_url = format!("{supabase_url}/auth/v1/admin/generateLink");
        let origin = origin_of(&req.url()?);
        let payload = json!({
            "email": email,
            "type": "magiclink",
            "redirect_to": format!("{origin}/?magic=ok"),
        }).to_string();
        let _ = http_post(
            &admin_url,
            &[
                ("apikey", &service_key),
                ("Authorization", &format!("Bearer {service_key}")),
                ("Content-Type", "application/json"),
            ],
            &payload,
        ).await;
    }

    let origin = origin_of(&req.url()?);
    let link = format!("{origin}/api/auth/magic/verify?token={token}");
    let from = optional_secret(&ctx.env, "RESEND_FROM");
    let from = if from.is_empty() { "VEIL <onboarding@resend.dev>".to_string() } else { from };
    let display = user.get("display_name").and_then(|v| v.as_str()).unwrap_or("there");
    let email_body = json!({
        "from": from,
        "to": [email],
        "subject": "Your VEIL sign-in link",
        "text": format!("Hi {display},\n\nSign in to VEIL: {link}\n\nThis link expires in 15 minutes. If you did not ask for it, ignore this email."),
    }).to_string();
    let sent = http_post(
        "https://api.resend.com/emails",
        &[
            ("Authorization", &format!("Bearer {resend_key}")),
            ("Content-Type", "application/json"),
        ],
        &email_body,
    ).await;
    match sent {
        Ok(_) => Ok(generic),
        Err(e) => {
            console_error!("resend: {}", e);
            Ok(api_error("Could not send the sign-in email", 502))
        }
    }
}

async fn magic_verify(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let url = req.url()?;
    let token = url
        .query_pairs()
        .find(|(k, _)| k == "token")
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(api_error("Invalid sign-in link", 400));
    }
    let d1 = db(&ctx)?;
    let row = d1
        .prepare("SELECT email, expires_at, used FROM magic_links WHERE token_hash = ?1")
        .bind(&[js(&hash_token(&token))])?
        .first::<Value>(None)
        .await?;
    let row = match row {
        Some(r) => r,
        None => return Ok(api_error("Invalid sign-in link", 400)),
    };
    let used = row.get("used").and_then(|v| v.as_f64()).unwrap_or(1.0);
    let expires = row.get("expires_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if used != 0.0 || expires <= now_secs() as f64 {
        return Ok(api_error("This sign-in link has expired", 400));
    }
    let email = row.get("email").and_then(|v| v.as_str()).unwrap_or("");
    let user = d1
        .prepare("SELECT id FROM users WHERE email = ?1")
        .bind(&[js(email)])?
        .first::<f64>(Some("id"))
        .await?;
    let user_id = match user {
        Some(id) => id,
        None => return Ok(api_error("Invalid sign-in link", 400)),
    };
    d1.prepare("UPDATE magic_links SET used = 1 WHERE token_hash = ?1")
        .bind(&[js(&hash_token(&token))])?
        .run()
        .await?;
    let session = start_session(&d1, user_id).await?;
    let target = format!("{}/?magic=ok", origin_of(&url));
    let mut resp = secure(Response::redirect(worker::Url::parse(&target)?)?);
    let _ = resp.headers_mut().set("Set-Cookie", &auth::session_cookie(&session, SESSION_MAX_AGE));
    Ok(resp)
}

// ---------- contacts and conversations ----------

async fn find_user(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if current_user(&req, &ctx).await?.is_none() {
        return Ok(api_error("Not signed in", 401));
    }
    let url = req.url()?;
    let email = url
        .query_pairs()
        .find(|(k, _)| k == "email")
        .map(|(_, v)| v.trim().to_lowercase())
        .unwrap_or_default();
    if !is_valid_email(&email) {
        return Ok(api_error("Enter a valid email address", 400));
    }
    let d1 = db(&ctx)?;
    let user = d1
        .prepare("SELECT id, display_name, public_key FROM users WHERE email = ?1")
        .bind(&[js(&email)])?
        .first::<Value>(None)
        .await?;
    match user {
        Some(u) => json_response(&u),
        None => Ok(api_error("No account with that email", 404)),
    }
}

fn conversation_json(row: &ConversationRow, me_id: f64, peer: Option<&Value>) -> Value {
    let key = if row.user_a == me_id { &row.key_for_a } else { &row.key_for_b };
    let peer_name = peer
        .and_then(|p| p.get("display_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");
    let peer_public_key = peer
        .and_then(|p| p.get("public_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let peer_id = if row.user_a == me_id { row.user_b } else { row.user_a };
    json!({
        "id": row.id as i64,
        "peer_id": peer_id as i64,
        "peer_name": peer_name,
        "peer_public_key": peer_public_key,
        "key": key,
        "created_at": row.created_at as i64
    })
}

async fn create_conversation(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let body: ConversationBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if body.peer_id <= 0.0 || body.peer_id.fract() != 0.0 || body.peer_id == user.id {
        return Ok(api_error("Invalid peer", 400));
    }
    if !valid_wrapped_bundle(&body.key_for_a) || !valid_wrapped_bundle(&body.key_for_b) {
        return Ok(api_error("Invalid conversation key", 400));
    }
    let d1 = db(&ctx)?;
    let peer = d1
        .prepare("SELECT id FROM users WHERE id = ?1")
        .bind(&[JsValue::from_f64(body.peer_id)])?
        .first::<f64>(Some("id"))
        .await?;
    if peer.is_none() {
        return Ok(api_error("No such user", 404));
    }
    let (a, b, key_a, key_b) = if user.id < body.peer_id {
        (user.id, body.peer_id, body.key_for_a, body.key_for_b)
    } else {
        (body.peer_id, user.id, body.key_for_b, body.key_for_a)
    };
    d1.prepare(
        "INSERT OR IGNORE INTO conversations (user_a, user_b, key_for_a, key_for_b, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&[
        JsValue::from_f64(a),
        JsValue::from_f64(b),
        js(&key_a),
        js(&key_b),
        JsValue::from_f64(now_secs() as f64),
    ])?
    .run()
    .await?;
    let row = d1
        .prepare("SELECT id, user_a, user_b, created_at, key_for_a, key_for_b FROM conversations WHERE user_a = ?1 AND user_b = ?2")
        .bind(&[JsValue::from_f64(a), JsValue::from_f64(b)])?
        .first::<ConversationRow>(None)
        .await?
        .ok_or_else(|| internal("conversation not found"))?;
    json_response(&conversation_json(&row, user.id, None))
}

async fn list_conversations(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let d1 = db(&ctx)?;
    let rows = d1
        .prepare("SELECT id, user_a, user_b, created_at, key_for_a, key_for_b FROM conversations WHERE user_a = ?1 OR user_b = ?1 ORDER BY created_at DESC")
        .bind(&[JsValue::from_f64(user.id)])?
        .all()
        .await?
        .results::<ConversationRow>()?;
    let mut out = Vec::new();
    for row in &rows {
        let peer_id = if row.user_a == user.id { row.user_b } else { row.user_a };
        let peer = d1
            .prepare("SELECT id, display_name, public_key FROM users WHERE id = ?1")
            .bind(&[JsValue::from_f64(peer_id)])?
            .first::<Value>(None)
            .await?;
        out.push(conversation_json(row, user.id, peer.as_ref()));
    }
    json_response(&json!(out))
}

async fn conversation_access(
    d1: &D1Database,
    user_id: f64,
    conversation_id: f64,
) -> Result<Option<ConversationRow>> {
    let row = d1
        .prepare("SELECT id, user_a, user_b, created_at, key_for_a, key_for_b FROM conversations WHERE id = ?1")
        .bind(&[JsValue::from_f64(conversation_id)])?
        .first::<ConversationRow>(None)
        .await?;
    Ok(row.filter(|r| r.user_a == user_id || r.user_b == user_id))
}

async fn send_message(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let body: MessageBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if !valid_b64(&body.ciphertext, 65_536) || !valid_b64(&body.iv, 128) {
        return Ok(api_error("Invalid encrypted payload", 400));
    }
    if body.conversation_id <= 0.0 || body.conversation_id.fract() != 0.0 {
        return Ok(api_error("Invalid conversation", 400));
    }
    let d1 = db(&ctx)?;
    if conversation_access(&d1, user.id, body.conversation_id).await?.is_none() {
        return Ok(api_error("No such conversation", 404));
    }
    d1.prepare(
        "INSERT INTO messages (conversation_id, sender_id, ciphertext, iv, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&[
        JsValue::from_f64(body.conversation_id),
        JsValue::from_f64(user.id),
        js(&body.ciphertext),
        js(&body.iv),
        JsValue::from_f64(now_secs() as f64),
    ])?
    .run()
    .await?;
    json_response(&json!({"ok": true}))
}

async fn list_messages(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let url = req.url()?;
    let conversation_id = url
        .query_pairs()
        .find(|(k, _)| k == "conversation_id")
        .and_then(|(_, v)| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let after = url
        .query_pairs()
        .find(|(k, _)| k == "after")
        .and_then(|(_, v)| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    if conversation_id <= 0.0 || conversation_id.fract() != 0.0 || after < 0.0 {
        return Ok(api_error("Invalid conversation", 400));
    }
    let d1 = db(&ctx)?;
    if conversation_access(&d1, user.id, conversation_id).await?.is_none() {
        return Ok(api_error("No such conversation", 404));
    }
    let rows = d1
        .prepare(
            "SELECT id, conversation_id, sender_id, ciphertext, iv, created_at FROM messages WHERE conversation_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT 200",
        )
        .bind(&[JsValue::from_f64(conversation_id), JsValue::from_f64(after)])?
        .all()
        .await?
        .results::<MessageRow>()?;
    let out: Vec<Value> = rows
        .iter()
        .map(|m| {
            json!({
                "id": m.id as i64,
                "sender_id": m.sender_id as i64,
                "ciphertext": m.ciphertext,
                "iv": m.iv,
                "created_at": m.created_at as i64
            })
        })
        .collect();
    json_response(&json!(out))
}

// ---------- groups ----------

async fn group_access(d1: &D1Database, user_id: f64, group_id: f64) -> Result<Option<GroupRow>> {
    let row = d1
        .prepare(
            "SELECT g.id, g.name, g.creator_id, g.created_at FROM groups g
             JOIN group_members m ON m.group_id = g.id
             WHERE g.id = ?1 AND m.user_id = ?2",
        )
        .bind(&[JsValue::from_f64(group_id), JsValue::from_f64(user_id)])?
        .first::<GroupRow>(None)
        .await?;
    Ok(row)
}

async fn create_group(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let body: CreateGroupBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Ok(api_error("Group name must be 1-80 characters", 400));
    }
    if !valid_wrapped_bundle(&body.wrapped_key) {
        return Ok(api_error("Invalid group key", 400));
    }
    let d1 = db(&ctx)?;
    d1.prepare("INSERT INTO groups (name, creator_id, created_at) VALUES (?1, ?2, ?3)")
        .bind(&[js(name), JsValue::from_f64(user.id), JsValue::from_f64(now_secs() as f64)])?
        .run()
        .await?;
    let group = d1
        .prepare("SELECT id, name, creator_id, created_at FROM groups WHERE creator_id = ?1 ORDER BY id DESC LIMIT 1")
        .bind(&[JsValue::from_f64(user.id)])?
        .first::<GroupRow>(None)
        .await?
        .ok_or_else(|| internal("group not found"))?;
    d1.prepare("INSERT INTO group_members (group_id, user_id, wrapped_key) VALUES (?1, ?2, ?3)")
        .bind(&[JsValue::from_f64(group.id), JsValue::from_f64(user.id), js(&body.wrapped_key)])?
        .run()
        .await?;
    json_response(&json!({
        "id": group.id as i64,
        "name": group.name,
        "creator_id": group.creator_id as i64,
        "created_at": group.created_at as i64
    }))
}

async fn list_groups(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let d1 = db(&ctx)?;
    let rows = d1
        .prepare(
            "SELECT g.id, g.name, g.creator_id, g.created_at FROM groups g
             JOIN group_members m ON m.group_id = g.id
             WHERE m.user_id = ?1 ORDER BY g.created_at DESC",
        )
        .bind(&[JsValue::from_f64(user.id)])?
        .all()
        .await?
        .results::<GroupRow>()?;
    let out: Vec<Value> = rows
        .iter()
        .map(|g| {
            json!({
                "id": g.id as i64,
                "name": g.name,
                "creator_id": g.creator_id as i64,
                "created_at": g.created_at as i64
            })
        })
        .collect();
    json_response(&json!(out))
}

async fn group_key(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let group_id = ctx
        .param("id")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    if group_id <= 0.0 || group_id.fract() != 0.0 {
        return Ok(api_error("Invalid group", 400));
    }
    let d1 = db(&ctx)?;
    if group_access(&d1, user.id, group_id).await?.is_none() {
        return Ok(api_error("No such group", 404));
    }
    let wrapped = d1
        .prepare("SELECT wrapped_key FROM group_members WHERE group_id = ?1 AND user_id = ?2")
        .bind(&[JsValue::from_f64(group_id), JsValue::from_f64(user.id)])?
        .first::<String>(Some("wrapped_key"))
        .await?;
    json_response(&json!({ "wrapped_key": wrapped.unwrap_or_default() }))
}

async fn add_group_member(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let group_id = ctx
        .param("id")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let body: AddMemberBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if group_id <= 0.0 || group_id.fract() != 0.0
        || body.user_id <= 0.0 || body.user_id.fract() != 0.0 {
        return Ok(api_error("Invalid group or member", 400));
    }
    if !valid_wrapped_bundle(&body.wrapped_key) {
        return Ok(api_error("Invalid group key", 400));
    }
    let d1 = db(&ctx)?;
    let group = match group_access(&d1, user.id, group_id).await? {
        Some(g) => g,
        None => return Ok(api_error("No such group", 404)),
    };
    if group.creator_id != user.id {
        return Ok(api_error("Only the group creator can add members", 403));
    }
    let exists = d1
        .prepare("SELECT id FROM users WHERE id = ?1")
        .bind(&[JsValue::from_f64(body.user_id)])?
        .first::<f64>(Some("id"))
        .await?;
    if exists.is_none() {
        return Ok(api_error("No such user", 404));
    }
    d1.prepare(
        "INSERT INTO group_members (group_id, user_id, wrapped_key) VALUES (?1, ?2, ?3)
         ON CONFLICT(group_id, user_id) DO UPDATE SET wrapped_key = excluded.wrapped_key",
    )
    .bind(&[JsValue::from_f64(group_id), JsValue::from_f64(body.user_id), js(&body.wrapped_key)])?
    .run()
    .await?;
    json_response(&json!({"ok": true}))
}

async fn send_group_message(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let body: GroupMessageBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if !valid_b64(&body.ciphertext, 65_536) || !valid_b64(&body.iv, 128) {
        return Ok(api_error("Invalid encrypted payload", 400));
    }
    if body.group_id <= 0.0 || body.group_id.fract() != 0.0 {
        return Ok(api_error("Invalid group", 400));
    }
    let d1 = db(&ctx)?;
    if group_access(&d1, user.id, body.group_id).await?.is_none() {
        return Ok(api_error("No such group", 404));
    }
    d1.prepare(
        "INSERT INTO group_messages (group_id, sender_id, ciphertext, iv, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&[
        JsValue::from_f64(body.group_id),
        JsValue::from_f64(user.id),
        js(&body.ciphertext),
        js(&body.iv),
        JsValue::from_f64(now_secs() as f64),
    ])?
    .run()
    .await?;
    json_response(&json!({"ok": true}))
}

async fn list_group_messages(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let group_id = ctx
        .param("id")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    if group_id <= 0.0 || group_id.fract() != 0.0 {
        return Ok(api_error("Invalid group", 400));
    }
    let url = req.url()?;
    let after = url
        .query_pairs()
        .find(|(k, _)| k == "after")
        .and_then(|(_, v)| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let d1 = db(&ctx)?;
    if group_access(&d1, user.id, group_id).await?.is_none() {
        return Ok(api_error("No such group", 404));
    }
    let rows = d1
        .prepare(
            "SELECT id, sender_id, ciphertext, iv, created_at FROM group_messages WHERE group_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT 200",
        )
        .bind(&[JsValue::from_f64(group_id), JsValue::from_f64(after)])?
        .all()
        .await?
        .results::<MessageRow>()?;
    let out: Vec<Value> = rows
        .iter()
        .map(|m| {
            json!({
                "id": m.id as i64,
                "sender_id": m.sender_id as i64,
                "ciphertext": m.ciphertext,
                "iv": m.iv,
                "created_at": m.created_at as i64
            })
        })
        .collect();
    json_response(&json!(out))
}

// ---------- WebRTC signaling relay ----------

async fn send_signal(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    if let Some(resp) = require_origin(&req)? { return Ok(resp); }
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let body: SignalBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if body.conversation_id <= 0.0 || body.conversation_id.fract() != 0.0
        || body.to_user_id <= 0.0 || body.to_user_id.fract() != 0.0 {
        return Ok(api_error("Invalid signal target", 400));
    }
    if !matches!(body.kind.as_str(), "offer" | "answer" | "ice" | "hangup") {
        return Ok(api_error("Invalid signal kind", 400));
    }
    let payload = body.data.to_string();
    if payload.len() > 16_384 {
        return Ok(api_error("Signal too large", 400));
    }
    let d1 = db(&ctx)?;
    let conv = match conversation_access(&d1, user.id, body.conversation_id).await? {
        Some(c) => c,
        None => return Ok(api_error("No such conversation", 404)),
    };
    let peer = if conv.user_a == user.id { conv.user_b } else { conv.user_a };
    if body.to_user_id != peer {
        return Ok(api_error("Invalid signal target", 400));
    }
    d1.prepare(
        "INSERT INTO call_signals (conversation_id, from_user, to_user, kind, data, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&[
        JsValue::from_f64(body.conversation_id),
        JsValue::from_f64(user.id),
        JsValue::from_f64(body.to_user_id),
        js(&body.kind),
        js(&payload),
        JsValue::from_f64(now_secs() as f64),
    ])?
    .run()
    .await?;
    json_response(&json!({"ok": true}))
}

async fn list_signals(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let url = req.url()?;
    let conversation_id = url
        .query_pairs()
        .find(|(k, _)| k == "conversation_id")
        .and_then(|(_, v)| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    if conversation_id <= 0.0 || conversation_id.fract() != 0.0 {
        return Ok(api_error("Invalid conversation", 400));
    }
    let d1 = db(&ctx)?;
    if conversation_access(&d1, user.id, conversation_id).await?.is_none() {
        return Ok(api_error("No such conversation", 404));
    }
    let rows = d1
        .prepare(
            "SELECT id, conversation_id, from_user, to_user, kind, data, created_at FROM call_signals
             WHERE conversation_id = ?1 AND to_user = ?2 AND id > ?3 ORDER BY id ASC LIMIT 100",
        )
        .bind(&[
            JsValue::from_f64(conversation_id),
            JsValue::from_f64(user.id),
            JsValue::from_f64(url.query_pairs().find(|(k, _)| k == "after")
                .and_then(|(_, v)| v.parse::<f64>().ok()).unwrap_or(0.0)),
        ])?
        .all()
        .await?
        .results::<SignalRow>()?;
    let out: Vec<Value> = rows
        .iter()
        .map(|s| {
            json!({
                "id": s.id as i64,
                "conversation_id": s.conversation_id as i64,
                "from_user_id": s.from_user as i64,
                "kind": s.kind,
                "data": serde_json::from_str::<Value>(&s.data).unwrap_or(Value::Null),
                "created_at": s.created_at as i64
            })
        })
        .collect();
    json_response(&json!(out))
}

#[event(fetch)]
async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let result = Router::new()
        .get("/", index)
        .get("/styles.css", styles)
        .get("/tokens.css", tokens)
        .get("/app.js", app)
        .get("/lang/en.json", lang_en)
        .get("/lang/ar.json", lang_ar)
        .get("/manifest.webmanifest", manifest)
        .get("/sw.js", sw)
        .get("/icon.svg", icon)
        .get("/api/config", config)
        .post_async("/api/auth/register", register)
        .post_async("/api/auth/login", login)
        .post_async("/api/auth/logout", logout)
        .get_async("/api/auth/me", me)
        .post_async("/api/auth/wrapped-key", update_wrapped_key)
        .post_async("/api/auth/magic/request", magic_request)
        .get_async("/api/auth/magic/verify", magic_verify)
        .get_async("/api/users/find", find_user)
        .post_async("/api/conversations", create_conversation)
        .get_async("/api/conversations", list_conversations)
        .post_async("/api/messages", send_message)
        .get_async("/api/messages", list_messages)
        .post_async("/api/groups", create_group)
        .get_async("/api/groups", list_groups)
        .get_async("/api/groups/:id/key", group_key)
        .get_async("/api/groups/:id/messages", list_group_messages)
        .post_async("/api/groups/:id/members", add_group_member)
        .post_async("/api/groups/messages", send_group_message)
        .post_async("/api/calls/signal", send_signal)
        .get_async("/api/calls/signal", list_signals)
        .run(req, env)
        .await;

    // Guarantee security headers on success and convert unexpected errors to a
    // safe 500 that still carries the full header set.
    match result {
        Ok(resp) => Ok(secure(resp)),
        Err(e) => {
            console_error!("unhandled: {}", e);
            Ok(api_error("Internal server error", 500))
        }
    }
}
