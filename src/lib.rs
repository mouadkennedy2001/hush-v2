mod auth;
mod model;
mod util;

use auth::cookie_value;
use model::*;
use serde_json::{json, Value};
use util::*;
use worker::wasm_bindgen::JsValue;
use worker::*;

const SESSION_MAX_AGE: i64 = 60 * 60 * 24 * 30;
const SESSION_COOKIE: &str = "hush_session";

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

async fn current_user(req: &Request, ctx: &RouteContext<()>) -> Result<Option<UserRow>> {
    let cookie = req.headers().get("Cookie")?;
    let token = match cookie_value(cookie, SESSION_COOKIE) {
        Some(t) => t,
        None => return Ok(None),
    };
    if token.len() < 32 || token.len() > 128 {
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
        "email_verified": user.email_verified != 0.0,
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
    asset(
        include_str!("../web/app.js"),
        "application/javascript; charset=utf-8",
    )
}

// ---------- auth ----------

async fn register(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let body: RegisterBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let email = body.email.trim().to_lowercase();
    let display_name = body.display_name.trim();
    if !is_valid_email(&email) {
        return Ok(api_error("Enter a valid email address", 400));
    }
    if display_name.is_empty() || display_name.len() > 80 {
        return Ok(api_error("Display name must be 1-80 characters", 400));
    }
    if body.password.len() < 12 || body.password.len() > 200 {
        return Ok(api_error("Password must be at least 12 characters", 400));
    }
    if body.public_key.len() > 4096 || body.wrapped_private_key.len() > 8192 {
        return Ok(api_error("Invalid key material", 400));
    }
    // The public key is a JSON JWK generated in the browser by WebCrypto.
    if serde_json::from_str::<Value>(&body.public_key).is_err() {
        return Ok(api_error("Invalid public key", 400));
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
    let _ = resp
        .headers_mut()
        .set("Set-Cookie", &auth::session_cookie(&token, SESSION_MAX_AGE));
    Ok(resp)
}

async fn login(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let body: LoginBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let email = body.email.trim().to_lowercase();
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
    let _ = resp
        .headers_mut()
        .set("Set-Cookie", &auth::session_cookie(&token, SESSION_MAX_AGE));
    Ok(resp)
}

async fn logout(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let cookie = req.headers().get("Cookie")?;
    if let Some(token) = cookie_value(cookie, SESSION_COOKIE) {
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

async fn magic_request(_req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    // No email provider is configured. Deliberately do not generate or send a link.
    Ok(api_error(
        "Magic-link sign-in is disabled: configure an email provider first (see README)",
        501,
    ))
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
        .map(|(_, v)| v.to_lowercase())
        .unwrap_or_default();
    if !is_valid_email(&email) {
        return Ok(api_error("Enter a valid email address", 400));
    }
    let d1 = db(&ctx)?;
    let user = d1
        .prepare("SELECT id, email, display_name, public_key FROM users WHERE email = ?1")
        .bind(&[js(&email)])?
        .first::<Value>(None)
        .await?;
    match user {
        Some(u) => json_response(&u),
        None => Ok(api_error("No account with that email", 404)),
    }
}

fn conversation_json(row: &ConversationRow, me_id: f64, peer: Option<&Value>) -> Value {
    let key = if row.user_a == me_id {
        &row.key_for_a
    } else {
        &row.key_for_b
    };
    let peer_name = peer
        .and_then(|p| p.get("display_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");
    let peer_public_key = peer
        .and_then(|p| p.get("public_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let peer_id = if row.user_a == me_id {
        row.user_b
    } else {
        row.user_a
    };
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
    let user = match current_user(&req, &ctx).await? {
        Some(u) => u,
        None => return Ok(api_error("Not signed in", 401)),
    };
    let body: ConversationBody = match json_body(&mut req).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    if body.peer_id <= 0.0 || body.peer_id == user.id {
        return Ok(api_error("Invalid peer", 400));
    }
    if body.key_for_a.is_empty()
        || body.key_for_a.len() > 4096
        || body.key_for_b.is_empty()
        || body.key_for_b.len() > 4096
    {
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
        let peer_id = if row.user_a == user.id {
            row.user_b
        } else {
            row.user_a
        };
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
    let d1 = db(&ctx)?;
    if conversation_access(&d1, user.id, body.conversation_id)
        .await?
        .is_none()
    {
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
    if conversation_id <= 0.0 {
        return Ok(api_error("Invalid conversation", 400));
    }
    let d1 = db(&ctx)?;
    if conversation_access(&d1, user.id, conversation_id)
        .await?
        .is_none()
    {
        return Ok(api_error("No such conversation", 404));
    }
    let rows = d1
        .prepare(
            "SELECT id, conversation_id, sender_id, ciphertext, iv, created_at FROM messages WHERE conversation_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT 200",
        )
        .bind(&[
            JsValue::from_f64(conversation_id),
            JsValue::from_f64(after),
        ])?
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

#[event(fetch)]
async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    Router::new()
        .get("/", index)
        .get("/styles.css", styles)
        .get("/tokens.css", tokens)
        .get("/app.js", app)
        .post_async("/api/auth/register", register)
        .post_async("/api/auth/login", login)
        .post_async("/api/auth/logout", logout)
        .get_async("/api/auth/me", me)
        .post_async("/api/auth/magic/request", magic_request)
        .get_async("/api/users/find", find_user)
        .post_async("/api/conversations", create_conversation)
        .get_async("/api/conversations", list_conversations)
        .post_async("/api/messages", send_message)
        .get_async("/api/messages", list_messages)
        .run(req, env)
        .await
}
