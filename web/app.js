"use strict";

// hush-v2 browser client. All plaintext encryption/decryption happens here.
// The Worker sees only ciphertext, IVs and wrapped keys.

const enc = new TextEncoder();
const dec = new TextDecoder();
const INFO = enc.encode("hush-v2 conversation key v1");
const PBKDF2_ROUNDS = 250000;

const state = {
  me: null,
  privateKey: null,
  conversations: [],
  activeId: null,
  keys: new Map(),
  lastId: new Map(),
  poll: null,
};

const $ = (id) => document.getElementById(id);

function b64url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function fromB64url(text) {
  const base64 = text.replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: options.body ? { "Content-Type": "application/json", ...(options.headers || {}) } : options.headers || {},
  });
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch (_) { data = { message: text }; }
  if (!response.ok) throw new Error(data.message || `Request failed (${response.status})`);
  return data;
}

function setStatus(id, message) {
  const el = $(id);
  if (el) el.textContent = message || "";
}

async function derivePasswordKey(password, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ROUNDS, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapPrivateKey(privateKey, password) {
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await derivePasswordKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pkcs8);
  return JSON.stringify({ s: b64url(salt), i: b64url(iv), d: b64url(ciphertext) });
}

async function unwrapPrivateKey(bundle, password) {
  let parts;
  try { parts = JSON.parse(bundle); } catch (_) { throw new Error("No encryption key found for this account"); }
  const key = await derivePasswordKey(password, fromB64url(parts.s));
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(parts.i) },
    key,
    fromB64url(parts.d),
  );
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

async function generateIdentity() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { privateKey: pair.privateKey, publicJwk: JSON.stringify(publicJwk) };
}

async function wrapKeyFor(peerJwk, rawKey) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapKey = await deriveWrapKey(peerJwk, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrapKey, rawKey);
  return JSON.stringify({ s: b64url(salt), i: b64url(iv), d: b64url(ciphertext) });
}

async function unwrapKeyFor(peerJwk, bundle) {
  const parts = JSON.parse(bundle);
  const wrapKey = await deriveWrapKey(peerJwk, fromB64url(parts.s));
  const raw = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(parts.i) },
    wrapKey,
    fromB64url(parts.d),
  );
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function deriveWrapKey(peerJwk, salt) {
  const peerKey = await crypto.subtle.importKey(
    "jwk",
    typeof peerJwk === "string" ? JSON.parse(peerJwk) : peerJwk,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, state.privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: INFO },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptText(text, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(text));
  return { ciphertext: b64url(ciphertext), iv: b64url(iv) };
}

async function decryptText(ciphertext, iv, key) {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(iv) },
    key,
    fromB64url(ciphertext),
  );
  return dec.decode(plaintext);
}

function selectTab(which) {
  const login = which === "login";
  $("login-form").hidden = !login;
  $("register-form").hidden = login;
  $("tab-login").classList.toggle("is-selected", login);
  $("tab-register").classList.toggle("is-selected", !login);
  $("tab-login").setAttribute("aria-selected", String(login));
  $("tab-register").setAttribute("aria-selected", String(!login));
}

function showLanding() {
  $("landing").hidden = false;
  $("app").hidden = true;
  $("unlock").hidden = true;
  $("sign-out").hidden = true;
}

function showUnlock() {
  $("landing").hidden = true;
  $("app").hidden = true;
  $("unlock").hidden = false;
  $("sign-out").hidden = false;
}

function showApp() {
  $("landing").hidden = true;
  $("unlock").hidden = true;
  $("app").hidden = false;
  $("sign-out").hidden = false;
  $("my-email").textContent = state.me.email;
}

async function register(event) {
  event.preventDefault();
  setStatus("auth-status", "Creating your keys and account…");
  try {
    const password = $("register-password").value;
    const identity = await generateIdentity();
    const wrapped = await wrapPrivateKey(identity.privateKey, password);
    state.me = await api("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({
        email: $("register-email").value,
        password,
        display_name: $("register-name").value,
        public_key: identity.publicJwk,
        wrapped_private_key: wrapped,
      }),
    });
    state.privateKey = identity.privateKey;
    showApp();
    await loadConversations();
  } catch (error) {
    setStatus("auth-status", error.message);
  }
}

async function login(event) {
  event.preventDefault();
  setStatus("auth-status", "Signing in…");
  try {
    const password = $("login-password").value;
    state.me = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email: $("login-email").value, password }),
    });
    state.privateKey = await unwrapPrivateKey(state.me.wrapped_private_key, password);
    showApp();
    await loadConversations();
  } catch (error) {
    setStatus("auth-status", error.message);
  }
}

async function unlock(event) {
  event.preventDefault();
  setStatus("unlock-status", "Unlocking…");
  try {
    state.privateKey = await unwrapPrivateKey(state.me.wrapped_private_key, $("unlock-password").value);
    showApp();
    await loadConversations();
  } catch (error) {
    setStatus("unlock-status", error.message);
  }
}

async function startChat(event) {
  event.preventDefault();
  setStatus("sidebar-status", "Finding that account…");
  try {
    const peer = await api(`/api/users/find?email=${encodeURIComponent($("peer-email").value)}`);
    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    // The account stores its public key as a JSON JWK string.
    const ownPublic = state.me.public_key;
    const mine = await wrapKeyFor(ownPublic, rawKey);
    const theirs = await wrapKeyFor(peer.public_key, rawKey);
    const mineId = state.me.id;
    const keyForA = mineId < peer.id ? mine : theirs;
    const keyForB = mineId < peer.id ? theirs : mine;
    await api("/api/conversations", {
      method: "POST",
      body: JSON.stringify({ peer_id: peer.id, key_for_a: keyForA, key_for_b: keyForB }),
    });
    $("peer-email").value = "";
    setStatus("sidebar-status", "");
    await loadConversations();
  } catch (error) {
    setStatus("sidebar-status", error.message);
  }
}

async function loadConversations() {
  try {
    state.conversations = await api("/api/conversations");
    const list = $("conversation-list");
    list.replaceChildren();
    for (const conversation of state.conversations) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = conversation.id === state.activeId ? "is-selected" : "";
      button.textContent = conversation.peer_name;
      const meta = document.createElement("span");
      meta.className = "conversation-meta";
      meta.textContent = "End-to-end encrypted";
      button.appendChild(meta);
      button.addEventListener("click", () => selectConversation(conversation));
      item.appendChild(button);
      list.appendChild(item);
    }
    if (state.activeId === null && state.conversations.length > 0) {
      await selectConversation(state.conversations[0]);
    }
  } catch (error) {
    setStatus("sidebar-status", error.message);
  }
}

async function selectConversation(conversation) {
  state.activeId = conversation.id;
  $("chat-title").textContent = conversation.peer_name;
  $("chat-subtitle").textContent = "Only you and " + conversation.peer_name + " can read these messages.";
  if (!state.keys.has(conversation.id)) {
    if (!conversation.peer_public_key || !conversation.key) {
      setStatus("chat-status", "This conversation is missing its encryption keys.");
      return;
    }
    state.keys.set(
      conversation.id,
      await unwrapKeyFor(conversation.peer_public_key, conversation.key),
    );
  }
  state.lastId.set(conversation.id, 0);
  await loadMessages();
  await loadConversations();
}

async function loadMessages() {
  if (!state.activeId || !state.keys.has(state.activeId)) return;
  const id = state.activeId;
  const after = state.lastId.get(id) || 0;
  try {
    const rows = await api(`/api/messages?conversation_id=${id}&after=${after}`);
    const container = $("messages");
    for (const row of rows) {
      const plaintext = await decryptText(row.ciphertext, row.iv, state.keys.get(id));
      const wrapper = document.createElement("div");
      wrapper.className = "message" + (row.sender_id === state.me.id ? " mine" : "");
      const meta = document.createElement("span");
      meta.className = "message-meta";
      meta.textContent = new Date(row.created_at * 1000).toLocaleString();
      const body = document.createElement("span");
      body.className = "message-text";
      body.textContent = plaintext;
      wrapper.append(meta, body);
      container.appendChild(wrapper);
      state.lastId.set(id, row.id);
      state.lastId.set(id, Math.max(state.lastId.get(id), row.id));
    }
    container.scrollTop = container.scrollHeight;
    if (rows.length) {
      const active = state.conversations.find((c) => c.id === id);
      if (active) {
        const preview = await decryptText(rows[rows.length - 1].ciphertext, rows[rows.length - 1].iv, state.keys.get(id));
        $("conversation-list").querySelectorAll("button").forEach((button) => {
          if (button.textContent.startsWith(active.peer_name)) {
            const meta = button.querySelector(".conversation-meta");
            if (meta) meta.textContent = preview.slice(0, 40);
          }
        });
      }
    }
  } catch (error) {
    setStatus("chat-status", error.message);
  }
}

async function sendMessage(event) {
  event.preventDefault();
  if (!state.activeId) return;
  const input = $("message-input");
  const text = input.value;
  if (!text) return;
  try {
    const payload = await encryptText(text, state.keys.get(state.activeId));
    await api("/api/messages", {
      method: "POST",
      body: JSON.stringify({ conversation_id: state.activeId, ...payload }),
    });
    input.value = "";
    setStatus("chat-status", "");
    await loadMessages();
  } catch (error) {
    setStatus("chat-status", error.message);
  }
}

async function signOut() {
  try { await api("/api/auth/logout", { method: "POST" }); } catch (_) { /* ignore */ }
  state.me = null;
  state.privateKey = null;
  state.conversations = [];
  state.activeId = null;
  state.keys.clear();
  state.lastId.clear();
  selectTab("login");
  showLanding();
}

async function boot() {
  $("tab-login").addEventListener("click", () => selectTab("login"));
  $("tab-register").addEventListener("click", () => selectTab("register"));
  $("login-form").addEventListener("submit", login);
  $("register-form").addEventListener("submit", register);
  $("unlock-form").addEventListener("submit", unlock);
  $("start-chat").addEventListener("submit", startChat);
  $("message-form").addEventListener("submit", sendMessage);
  $("sign-out").addEventListener("click", signOut);

  try {
    state.me = await api("/api/auth/me");
    showUnlock();
  } catch (_) {
    showLanding();
  }
  state.poll = setInterval(() => { if (state.activeId) loadMessages(); }, 5000);
}

document.addEventListener("DOMContentLoaded", boot);
