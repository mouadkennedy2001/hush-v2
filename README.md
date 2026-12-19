# hush-v2

Private, end-to-end encrypted chat with **email accounts** (no phone number). The API is Rust on Cloudflare Workers with D1; the browser client does all message encryption with WebCrypto.

The UI follows `DESIGN.md` (Intercom design from getdesign.md) via `design-tokens.css`. Saans is proprietary, so this project uses **Inter** as the documented free substitute. Fin Orange is reserved for product accents and is not used as a general CTA color.

## What is implemented

- Email + password accounts (Argon2id PHC hashes), salted, 12-character minimum.
- Server-side sessions in D1: random 256-bit token, only its SHA-256 hash stored, `HttpOnly; Secure; SameSite=Strict` cookie, 30-day expiry.
- Passwordless magic links are intentionally **disabled** until an email provider is configured. `POST /api/auth/magic/request` returns `501`.
- A P-256 ECDH identity key per account. The private key is wrapped with AES-GCM under a PBKDF2 key derived from the account password (250,000 rounds, SHA-256) before it is stored. The server never receives a usable private key.
- Per-conversation AES-256-GCM key, wrapped separately for each participant via ECDH + HKDF-SHA256. Messages in D1 are ciphertext + IV only.
- Conversation membership is checked on every message read/write.
- Security headers on every response, including a strict CSP, `nosniff`, `no-referrer`, `frame-ancestors 'none'` and HSTS.

### Security limits to know

- The browser holds the unwrapped private key in memory until reload. After a reload you unlock it with your password again. The wrapped key is fetched from the server.
- A compromised browser or a malicious script can read plaintext. The strict CSP and absence of third-party scripts reduce this risk; do not add inline scripts or external JS.
- Server-side metadata (who talks to whom, and when) is not encrypted. Message content is.
- This has not had an external security audit. Do not use it for high-risk communications without one.

## Layout

- `src/` — Rust Worker, routes and D1 access.
- `web/` — static HTML, CSS and the WebCrypto client.
- `DESIGN.md`, `design-tokens.css`, `AGENTS.md` — design system.
- `schema.sql` — D1 tables.
- `wrangler.toml` — Workers config.

## Local development

```bash
cargo install worker-build --locked
rustup target add wasm32-unknown-unknown
npm install
npx wrangler login
npx wrangler d1 create hush-v2-db
# copy the returned database_id into wrangler.toml
npx wrangler d1 execute hush-v2-db --local --file=schema.sql
npx wrangler dev
```

Open the URL that `wrangler dev` prints (normally `http://localhost:8787`). WebCrypto requires a secure context; `localhost` is treated as secure.

## Deploy

```bash
npx wrangler d1 execute hush-v2-db --remote --file=schema.sql
npx wrangler deploy
```

Cloudflare's free Workers plan and D1 free tier are enough for a small app. Set the real D1 `database_id` in `wrangler.toml` before deploying.

## Enabling magic links later

`src/lib.rs` has `magic_request` returning `501` by design. To enable it, add an email provider (for example Resend's free tier), store its API key with `npx wrangler secret put EMAIL_API_KEY`, create the `magic_links` flow in that handler, and use the existing `magic_links` table. Never log or store raw link tokens — the schema stores only their SHA-256 hash.

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/register` | Create account with wrapped encryption key |
| POST | `/api/auth/login` | Start session, return wrapped key |
| POST | `/api/auth/logout` | Delete session |
| GET | `/api/auth/me` | Current account |
| POST | `/api/auth/magic/request` | Disabled until a provider is configured |
| GET | `/api/users/find?email=…` | Find a peer and its public key |
| POST | `/api/conversations` | Create a conversation with wrapped keys |
| GET | `/api/conversations` | List conversations |
| POST | `/api/messages` | Send ciphertext |
| GET | `/api/messages?conversation_id=…&after=…` | Read ciphertext |

Live app: https://hush-v2.mouad-kennedy-2001.workers.dev

Repository: https://github.com/mouadkennedy2001/hush-v2
