use serde::Deserialize;

// D1 returns integers as JavaScript numbers, so database rows use f64 and the
// handlers convert to i64 only for JSON responses.
#[derive(Clone, Deserialize)]
pub struct UserRow {
    pub id: f64,
    pub email: String,
    pub display_name: String,
    pub password_hash: String,
    pub public_key: String,
    pub wrapped_private_key: String,
    pub email_verified: f64,
}

#[derive(Clone, Deserialize)]
pub struct SessionRow {
    pub user_id: f64,
    pub expires_at: f64,
}

#[derive(Clone, Deserialize)]
pub struct ConversationRow {
    pub id: f64,
    pub user_a: f64,
    pub user_b: f64,
    pub created_at: f64,
    pub key_for_a: String,
    pub key_for_b: String,
}

#[derive(Clone, Deserialize)]
pub struct MessageRow {
    pub id: f64,
    pub sender_id: f64,
    pub ciphertext: String,
    pub iv: String,
    pub created_at: f64,
}

#[derive(Deserialize)]
pub struct RegisterBody {
    pub email: String,
    pub password: String,
    pub display_name: String,
    pub public_key: String,
    pub wrapped_private_key: String,
}

#[derive(Deserialize)]
pub struct LoginBody {
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct ConversationBody {
    pub peer_id: f64,
    pub key_for_a: String,
    pub key_for_b: String,
}

#[derive(Deserialize)]
pub struct MessageBody {
    pub conversation_id: f64,
    pub ciphertext: String,
    pub iv: String,
}
