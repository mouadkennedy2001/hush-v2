use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::util::random_bytes;

pub const SESSION_COOKIE: &str = "veil_session";

const MEMORY_KIB: u32 = 19_456;
const TIME_COSTS: u32 = 2;
const OUTPUT_LEN: usize = 32;

fn argon() -> Result<Argon2<'static>, String> {
    let params = Params::new(MEMORY_KIB, TIME_COSTS, 1, Some(OUTPUT_LEN))
        .map_err(|e| format!("argon params: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt_bytes = random_bytes(16)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| format!("salt: {e}"))?;
    let hash = argon()?
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("hash: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parsed = match PasswordHash::new(stored) {
        Ok(p) => p,
        Err(_) => return false,
    };
    match argon() {
        Ok(a) => a.verify_password(password.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

pub fn cookie_value(header: Option<String>, name: &str) -> Option<String> {
    let header = header?;
    for part in header.split(';') {
        let mut pair = part.splitn(2, '=');
        let key = pair.next().unwrap_or("").trim();
        if key == name {
            return pair.next().map(|v| v.trim().to_string());
        }
    }
    None
}

pub fn session_cookie(token: &str, max_age: i64) -> String {
    format!(
        "{name}={token}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Strict; Priority=High",
        name = SESSION_COOKIE,
    )
}

pub fn clear_cookie() -> String {
    format!("{name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict", name = SESSION_COOKIE)
}
