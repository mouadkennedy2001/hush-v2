# VEIL / حجاب

VEIL is an end-to-end encrypted chat app (Rust/WASM Cloudflare Worker + D1 + WebCrypto). Arabic name: **حجاب**.

Live: https://veil.mouad-kennedy-2001.workers.dev

## What it does

- Email + password accounts, plus passwordless magic-link sign-in (Resend).
- **Vault passphrase is separate from the account password** and is never sent to the server. The private key is wrapped locally with AES-GCM (PBKDF2-SHA-256) and only the wrapped bundle is stored.
- 1:1 E2E messages (ECDH P-256 + HKDF-SHA-256 + AES-GCM). Ciphertext/IV only on the server.
- E2E group chats (per-member wrapped group key).
- Encrypted file attachments (encrypted in browser, stored in Supabase Storage bucket `veil-files`).
- WebRTC voice/video/screen-share signaling relay (P2P media; signaling via Worker). STUN is configured; add TURN for strict NATs.
- Bilingual UI (`lang/en.json`, `lang/ar.json`) with RTL support.
- PWA shell offline cache (`sw.js`) and Tauri Windows desktop scaffold (`src-tauri/`).

## Security notes

- The account password authenticates to the server; the **vault passphrase** decrypts the private key locally. They must be different.
- Magic-link sign-in signs the user in, but messages still require the vault passphrase on that device.
- Server validates Origin, key material shape, and encrypted payload sizes. Error responses keep security headers.
- This is not a full audited Signal protocol; it is a pragmatic E2EE design for this app.

## Develop / deploy

```bash
npm install
npx wrangler d1 execute hush-v2-db --remote --file=schema.sql
npx wrangler deploy
```

Worker secrets/vars:

- `RESEND_API_KEY` (secret) – Resend API key for magic-link email.
- `RESEND_FROM` (optional var/secret) – from address (must be a verified Resend domain; default is Resend onboarding sender).
- `SUPABASE_URL` / `SUPABASE_ANON_KEY` – public Supabase project values for file storage.

## Supabase

Supabase project: `dhueicbcqwfgmddiclhq`. Storage migration: `supabase/migrations/202612190001_veil_storage.sql` (creates private `veil-files` bucket and anon insert/select policies for encrypted blobs).

## Desktop (Windows / Tauri)

```bash
cd src-tauri
cargo tauri build
```

The desktop app bundles the web UI (`web/`) and provides local cache commands. For full offline messaging, messages are queued locally in the web client and synced when back online.
