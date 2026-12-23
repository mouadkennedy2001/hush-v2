"use strict";

// VEIL browser client. All plaintext encryption/decryption happens here.
// The server sees only ciphertext, IVs and wrapped keys.
// The vault passphrase is NEVER sent to the server.

const enc = new TextEncoder();
const dec = new TextDecoder();
const INFO = enc.encode("veil conversation key v1");
const VAULT_INFO = enc.encode("veil vault key v1");
const PBKDF2_ROUNDS = 310000;

const state = {
  me: null,
  privateKey: null,
  conversations: [],
  groups: [],
  activeId: null,
  activeType: null, // "dm" | "group"
  keys: new Map(),
  lastId: new Map(),
  fingerprints: new Map(),
  poll: null,
  polling: false,
  pollAbort: null,
  config: { supabase_url: "", supabase_anon_key: "" },
  lang: "en",
  dict: {},
  emoji: [],
  pending: [],
  call: null,
  deferredInstall: null,
  recoveryCode: null,
};
const statusKeys = new Map();

const $ = (id) => document.getElementById(id);

/* ------------------------------------------------------------------ utils */

function b64url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function fromB64url(text) {
  const base64 = String(text).replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

async function api(path, options = {}) {
  const init = { credentials: "same-origin", ...options };
  init.headers = { ...(options.headers || {}) };
  if (options.body && typeof options.body !== "string") {
    init.body = JSON.stringify(options.body);
    init.headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, init);
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch (_) { data = { message: text }; }
  if (!response.ok) {
    throw new Error(data.message || t("status.requestFailed", { status: response.status }));
  }
  return data;
}

function flatDict(obj, prefix = "", out = {}) {
  for (const [key, value] of Object.entries(obj || {})) {
    const full = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object") flatDict(value, full, out);
    else if (typeof value === "string") out[full] = value;
  }
  return out;
}

function dictKeyFor(message) {
  if (!message) return null;
  const flat = flatDict(state.dict);
  for (const [key, value] of Object.entries(flat)) if (value === message) return key;
  return null;
}

function setStatus(id, message, kind = "info") {
  const el = $(id);
  if (!el) return;
  el.textContent = message || "";
  statusKeys.set(id, dictKeyFor(message));
  el.classList.toggle("is-error", kind === "error");
  el.classList.toggle("is-info", kind !== "error");
}

function t(key, vars) {
  const parts = key.split(".");
  let value = state.dict;
  for (const part of parts) value = value && value[part];
  if (typeof value !== "string") value = key;
  if (vars) for (const [k, v] of Object.entries(vars)) value = value.replace(`{${k}}`, String(v));
  return value;
}

async function setLanguage(lang) {
  state.lang = lang === "ar" ? "ar" : "en";
  try {
    const response = await fetch(`/lang/${state.lang}.json`);
    state.dict = await response.json();
  } catch (_) {
    state.dict = {};
  }
  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
  applyI18n();
  for (const [id, key] of statusKeys) {
    if (!key) continue;
    const el = $(id);
    if (el && !el.closest("[hidden]")) el.textContent = t(key);
  }
  try { localStorage.setItem("veil.lang", state.lang); } catch (_) { /* ignore */ }
  const toggle = $("language-toggle");
  if (toggle) {
    toggle.textContent = t("nav.language");
    toggle.setAttribute("aria-label", state.lang === "ar" ? "Switch to English" : "التبديل إلى العربية");
  }
  if (state.me) refreshConversationLabels();
}

function applyI18n() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const value = t(el.getAttribute("data-i18n"));
    if (value && !el.children.length) el.textContent = value;
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.placeholder = t(el.getAttribute("data-i18n-placeholder"));
  });
  document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
    el.setAttribute("aria-label", t(el.getAttribute("data-i18n-aria")));
  });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    el.setAttribute("title", t(el.getAttribute("data-i18n-title")));
  });
  document.title = t("meta.title");
  const description = document.querySelector('meta[name="description"]');
  if (description) description.content = t("meta.description");
}

function formatTime(seconds) {
  try { return new Date(seconds * 1000).toLocaleString(state.lang === "ar" ? "ar" : "en"); }
  catch (_) { return String(seconds); }
}

/* ---------------------------------------------------------------- crypto */

async function derivePasswordKey(passphrase, salt, info) {
  const base = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ROUNDS, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapPrivateKey(privateKey, passphrase) {
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await derivePasswordKey(passphrase, salt, VAULT_INFO);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: VAULT_INFO }, key, pkcs8,
  );
  return JSON.stringify({ s: b64url(salt), i: b64url(iv), d: b64url(ciphertext), v: 2 });
}

async function unwrapPrivateKey(bundle, passphrase, errorKey = "auth.wrongVault") {
  let parts;
  try { parts = JSON.parse(bundle); } catch (_) { throw new Error(t("status.missingKeys")); }
  if (!parts || !parts.s || !parts.i || !parts.d || parts.v !== 2) {
    throw new Error(t("status.missingKeys"));
  }
  const key = await derivePasswordKey(passphrase, fromB64url(parts.s), VAULT_INFO);
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(parts.i), additionalData: VAULT_INFO },
    key,
    fromB64url(parts.d),
  );
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

async function generateIdentity() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"],
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { privateKey: pair.privateKey, publicJwk: JSON.stringify(publicJwk) };
}

async function publicKeyFromJwk(jwk) {
  const parsed = typeof jwk === "string" ? JSON.parse(jwk) : jwk;
  if (!parsed || parsed.kty !== "EC" || parsed.crv !== "P-256" || !parsed.x || !parsed.y) {
    throw new Error(t("status.missingKeys"));
  }
  return crypto.subtle.importKey("jwk", parsed, { name: "ECDH", namedCurve: "P-256" }, false, []);
}

async function fingerprintOf(jwk) {
  const key = await publicKeyFromJwk(jwk);
  const raw = await crypto.subtle.exportKey("raw", key);
  const digest = await crypto.subtle.digest("SHA-256", raw);
  return b64url(digest).slice(0, 12);
}

async function deriveWrapKey(peerJwk, salt, aad) {
  const peerKey = await publicKeyFromJwk(peerJwk);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, state.privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: aad ? enc.encode(aad) : INFO },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapKeyFor(peerJwk, rawKey, aad) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapKey = await deriveWrapKey(peerJwk, salt, aad);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(aad) }, wrapKey, rawKey,
  );
  return JSON.stringify({ s: b64url(salt), i: b64url(iv), d: b64url(ciphertext) });
}

async function unwrapKeyFor(peerJwk, bundle, aad) {
  let parts;
  try { parts = JSON.parse(bundle); } catch (_) { throw new Error(t("status.missingKeys")); }
  const wrapKey = await deriveWrapKey(peerJwk, fromB64url(parts.s), aad);
  const raw = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(parts.i), additionalData: enc.encode(aad) },
    wrapKey,
    fromB64url(parts.d),
  );
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

function aadFor(type, id) {
  return enc.encode(`veil:${type}:${id}`);
}

async function encryptText(text, key, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad }, key, enc.encode(text),
  );
  return { ciphertext: b64url(ciphertext), iv: b64url(iv) };
}

async function decryptText(ciphertext, iv, key, aad) {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(iv), additionalData: aad },
    key,
    fromB64url(ciphertext),
  );
  return dec.decode(plaintext);
}

/* ------------------------------------------------------------ i18n views */

function showLanding() {
  $("landing").hidden = false;
  $("app").hidden = true;
  $("unlock").hidden = true;
  $("call-overlay").hidden = true;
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

function selectTab(which) {
  const login = which === "login";
  $("login-form").hidden = !login;
  $("register-form").hidden = login;
  $("tab-login").classList.toggle("is-selected", login);
  $("tab-register").classList.toggle("is-selected", !login);
  $("tab-login").setAttribute("aria-selected", String(login));
  $("tab-register").setAttribute("aria-selected", String(!login));
}

function resetConversationView() {
  stopPolling();
  $("messages").replaceChildren();
  $("conversation-list").replaceChildren();
  $("group-list").replaceChildren();
  $("member-tools").hidden = true;
  $("chat-title").textContent = t("chat.select");
  $("chat-subtitle").textContent = t("chat.subtitle");
  $("chat-title").removeAttribute("data-conversation-id");
  $("chat-title").removeAttribute("data-group-id");
  setStatus("chat-status", "");
}

/* ------------------------------------------------------------- recovery */

function downloadJson(name, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function createRecoveryBackup(privateKey, email) {
  const recoveryCode = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const wrapped = await wrapPrivateKey(privateKey, recoveryCode);
  const backup = {
    type: "veil-recovery",
    v: 1,
    email,
    public_key: state.me?.public_key || null,
    wrapped_private_key: wrapped,
    created_at: new Date().toISOString(),
  };
  return { recoveryCode, backup };
}

function showRecoveryCode(code) {
  state.recoveryCode = code;
  const el = $("recovery-code");
  if (!el) return;
  el.hidden = !code;
  el.textContent = code || "";
}

async function exportRecoveryBackup() {
  if (!state.privateKey || !state.me) {
    setStatus("sidebar-status", t("recovery.unlockFirst"), "error");
    return;
  }
  const { recoveryCode, backup } = await createRecoveryBackup(state.privateKey, state.me.email);
  showRecoveryCode(recoveryCode);
  downloadJson(`veil-recovery-${state.me.email}.json`, backup);
  setStatus("sidebar-status", t("recovery.exported"));
}

async function copyRecoveryCode() {
  const code = state.recoveryCode || $("recovery-code")?.textContent?.trim();
  if (!code) { setStatus("sidebar-status", t("recovery.none"), "error"); return; }
  try {
    await navigator.clipboard.writeText(code);
    setStatus("sidebar-status", t("recovery.copied"));
  } catch (_) {
    setStatus("sidebar-status", t("recovery.copyFailed"), "error");
  }
}

async function importRecoveryBackup(file) {
  const text = await file.text();
  let backup;
  try { backup = JSON.parse(text); } catch (_) { throw new Error(t("recovery.invalid")); }
  if (!backup || backup.type !== "veil-recovery" || !backup.wrapped_private_key) {
    throw new Error(t("recovery.invalid"));
  }
  const code = prompt(t("recovery.enterCode"));
  if (!code) return;
  const privateKey = await unwrapPrivateKey(backup.wrapped_private_key, code.trim(), "recovery.wrongCode");
  const newPass = prompt(t("recovery.newVault"));
  if (!newPass || newPass.length < 12) throw new Error(t("auth.vaultTooShort"));
  const wrapped = await wrapPrivateKey(privateKey, newPass);
  await api("/api/auth/wrapped-key", { method: "POST", body: { wrapped_private_key: wrapped } });
  state.privateKey = privateKey;
  if (state.me) state.me.wrapped_private_key = wrapped;
  setStatus("unlock-status", t("recovery.restored"));
  showApp();
  await loadConversations();
  await loadGroups();
  await flushPending();
  startPolling();
}

/* --------------------------------------------------------------- auth UI */

async function register(event) {
  event.preventDefault();
  setStatus("auth-status", t("status.creating"));
  try {
    const password = $("register-password").value;
    const vault = $("register-vault").value;
    if (password === vault) throw new Error(t("auth.samePassword"));
    const identity = await generateIdentity();
    const wrapped = await wrapPrivateKey(identity.privateKey, vault);
    state.me = await api("/api/auth/register", {
      method: "POST",
      body: {
        email: $("register-email").value.trim(),
        password,
        display_name: $("register-name").value.trim(),
        public_key: identity.publicJwk,
        wrapped_private_key: wrapped,
      },
    });
    state.privateKey = identity.privateKey;
    setStatus("auth-status", "");
    showApp();
    await loadConversations();
    await loadGroups();
    startPolling();
  } catch (error) {
    setStatus("auth-status", error.message, "error");
  }
}

async function login(event) {
  event.preventDefault();
  setStatus("auth-status", t("status.signingIn"));
  try {
    state.me = await api("/api/auth/login", {
      method: "POST",
      body: { email: $("login-email").value.trim(), password: $("login-password").value },
    });
    $("login-password").value = "";
    showUnlock();
    setStatus("auth-status", "");
  } catch (error) {
    setStatus("auth-status", error.message, "error");
  }
}

async function requestMagicLink() {
  const email = $("login-email").value.trim();
  if (!email) { setStatus("auth-status", t("auth.emailRequired"), "error"); return; }
  setStatus("auth-status", t("status.sendingMagic"));
  try {
    await api("/api/auth/magic/request", { method: "POST", body: { email } });
    setStatus("auth-status", t("status.magicSent"));
  } catch (error) {
    setStatus("auth-status", error.message, "error");
  }
}

async function unlock(event) {
  event.preventDefault();
  setStatus("unlock-status", t("status.unlocking"));
  try {
    state.privateKey = await unwrapPrivateKey(state.me.wrapped_private_key, $("unlock-vault").value);
    $("unlock-vault").value = "";
    setStatus("unlock-status", "");
    showApp();
    await loadConversations();
    await loadGroups();
    await flushPending();
    startPolling();
  } catch (error) {
    setStatus("unlock-status", error.message, "error");
  }
}

async function signOut() {
  try { await api("/api/auth/logout", { method: "POST" }); } catch (_) { /* ignore */ }
  state.me = null;
  state.privateKey = null;
  state.conversations = [];
  state.groups = [];
  state.activeId = null;
  state.activeType = null;
  state.keys.clear();
  state.lastId.clear();
  state.fingerprints.clear();
  state.pending = [];
  showRecoveryCode("");
  resetConversationView();
  $("my-email").textContent = "";
  $("peer-email").value = "";
  $("group-name").value = "";
  $("message-input").value = "";
  setStatus("sidebar-status", "");
  setStatus("auth-status", "");
  setStatus("unlock-status", "");
  selectTab("login");
  showLanding();
}

/* ------------------------------------------------------------ contacts */

async function startChat(event) {
  event.preventDefault();
  setStatus("sidebar-status", t("status.finding"));
  try {
    const email = $("peer-email").value.trim();
    const peer = await api(`/api/users/find?email=${encodeURIComponent(email)}`);
    const aad = `veil:dm:${Math.min(state.me.id, peer.id)}:${Math.max(state.me.id, peer.id)}`;
    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    const mine = await wrapKeyFor(state.me.public_key, rawKey, aad);
    const theirs = await wrapKeyFor(peer.public_key, rawKey, aad);
    const mineId = state.me.id;
    const keyForA = mineId < peer.id ? mine : theirs;
    const keyForB = mineId < peer.id ? theirs : mine;
    const conversation = await api("/api/conversations", {
      method: "POST",
      body: { peer_id: peer.id, key_for_a: keyForA, key_for_b: keyForB },
    });
    $("peer-email").value = "";
    setStatus("sidebar-status", "");
    await loadConversations();
    await selectConversation(conversation);
  } catch (error) {
    setStatus("sidebar-status", error.message, "error");
  }
}

async function refreshConversationLabels() {
  for (const conversation of state.conversations) {
    const button = document.querySelector(`[data-conversation-id="${conversation.id}"]`);
    if (!button) continue;
    const meta = button.querySelector(".conversation-meta");
    if (meta && !meta.dataset.preview) meta.textContent = t("chat.encrypted");
  }
  for (const group of state.groups) {
    const button = document.querySelector(`[data-group-id="${group.id}"]`);
    if (!button) continue;
    const meta = button.querySelector(".conversation-meta");
    if (meta && !meta.dataset.preview) meta.textContent = t("chat.encrypted");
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
      button.dataset.conversationId = String(conversation.id);
      button.className = state.activeType === "dm" && conversation.id === state.activeId ? "is-selected" : "";
      button.textContent = conversation.peer_name;
      const fp = await fingerprintOf(conversation.peer_public_key).catch(() => "");
      state.fingerprints.set(`dm:${conversation.id}`, fp);
      const meta = document.createElement("span");
      meta.className = "conversation-meta";
      meta.textContent = t("chat.encrypted");
      const fpEl = document.createElement("span");
      fpEl.className = "fingerprint";
      fpEl.textContent = fp;
      button.append(meta, fpEl);
      button.addEventListener("click", () => selectConversation(conversation));
      item.appendChild(button);
      list.appendChild(item);
    }
    refreshConversationLabels();
  } catch (error) {
    setStatus("sidebar-status", error.message, "error");
  }
}

async function selectConversation(conversation) {
  stopPolling();
  state.activeId = conversation.id;
  state.activeType = "dm";
  $("messages").replaceChildren();
  $("chat-title").textContent = conversation.peer_name;
  $("chat-title").dataset.conversationId = String(conversation.id);
  delete $("chat-title").dataset.groupId;
  $("chat-subtitle").textContent = t("chat.subtitle");
  $("member-tools").hidden = true;
  setStatus("chat-status", "");
  try {
    const fp = await fingerprintOf(conversation.peer_public_key);
    const previous = state.fingerprints.get(`dm:${conversation.id}`);
    if (previous && previous !== fp) setStatus("chat-status", t("status.fingerprintChanged"), "error");
    state.fingerprints.set(`dm:${conversation.id}`, fp);
    if (!state.keys.has(`dm:${conversation.id}`)) {
      if (!conversation.peer_public_key || !conversation.key) {
        setStatus("chat-status", t("status.missingKeys"), "error");
        return;
      }
      const aad = `veil:dm:${Math.min(state.me.id, conversation.peer_id)}:${Math.max(state.me.id, conversation.peer_id)}`;
      state.keys.set(
        `dm:${conversation.id}`,
        await unwrapKeyFor(conversation.peer_public_key, conversation.key, aad),
      );
    }
    state.lastId.set(`dm:${conversation.id}`, 0);
    await loadMessages();
    await loadConversations();
    startPolling();
  } catch (error) {
    setStatus("chat-status", error.message, "error");
  }
}

/* --------------------------------------------------------------- groups */

async function createGroup(event) {
  event.preventDefault();
  const name = $("group-name").value.trim();
  if (!name) return;
  setStatus("sidebar-status", t("status.creating"));
  try {
    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    const aad = "pending";
    const mine = await wrapKeyFor(state.me.public_key, rawKey, aad);
    const group = await api("/api/groups", {
      method: "POST",
      body: { name, wrapped_key: mine },
    });
    $("group-name").value = "";
    state.keys.set(`group:${group.id}`, await unwrapKeyFor(state.me.public_key, mine, aad));
    setStatus("sidebar-status", t("group.created"));
    await loadGroups();
    await selectGroup(group);
  } catch (error) {
    setStatus("sidebar-status", error.message, "error");
  }
}

async function loadGroups() {
  try {
    state.groups = await api("/api/groups");
    const list = $("group-list");
    list.replaceChildren();
    for (const group of state.groups) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.groupId = String(group.id);
      button.className = state.activeType === "group" && group.id === state.activeId ? "is-selected" : "";
      button.textContent = group.name;
      const meta = document.createElement("span");
      meta.className = "conversation-meta";
      meta.textContent = t("chat.encrypted");
      button.appendChild(meta);
      button.addEventListener("click", () => selectGroup(group));
      item.appendChild(button);
      list.appendChild(item);
    }
  } catch (error) {
    setStatus("sidebar-status", error.message, "error");
  }
}

async function selectGroup(group) {
  stopPolling();
  state.activeId = group.id;
  state.activeType = "group";
  $("messages").replaceChildren();
  $("chat-title").textContent = group.name;
  $("chat-title").dataset.groupId = String(group.id);
  delete $("chat-title").dataset.conversationId;
  $("chat-subtitle").textContent = t("chat.groupSubtitle");
  $("member-tools").hidden = false;
  setStatus("chat-status", "");
  try {
    if (!state.keys.has(`group:${group.id}`)) {
      const bundle = await api(`/api/groups/${group.id}/key`);
      if (!bundle.wrapped_key) { setStatus("chat-status", t("status.missingKeys"), "error"); return; }
      state.keys.set(
        `group:${group.id}`,
        await unwrapKeyFor(state.me.public_key, bundle.wrapped_key, "pending"),
      );
    }
    state.lastId.set(`group:${group.id}`, 0);
    await loadMessages();
    await loadGroups();
    startPolling();
  } catch (error) {
    setStatus("chat-status", error.message, "error");
  }
}

async function addGroupMember() {
  if (state.activeType !== "group") return;
  const email = $("member-email").value.trim();
  if (!email) return;
  setStatus("chat-status", t("status.finding"));
  try {
    const peer = await api(`/api/users/find?email=${encodeURIComponent(email)}`);
    const groupKey = state.keys.get(`group:${state.activeId}`);
    const raw = await crypto.subtle.exportKey("raw", groupKey);
    const wrapped = await wrapKeyFor(peer.public_key, raw, "pending");
    await api(`/api/groups/${state.activeId}/members`, {
      method: "POST", body: { user_id: peer.id, wrapped_key: wrapped },
    });
    $("member-email").value = "";
    setStatus("chat-status", "");
  } catch (error) {
    setStatus("chat-status", error.message, "error");
  }
}

/* ------------------------------------------------------------- messages */

function messageKey() {
  return `${state.activeType}:${state.activeId}`;
}

function currentAad() {
  if (state.activeType === "group") return aadFor("group", state.activeId);
  const conversation = state.conversations.find((c) => c.id === state.activeId);
  const other = conversation ? conversation.peer_id : 0;
  return enc.encode(`veil:dm:${Math.min(state.me.id, other)}:${Math.max(state.me.id, other)}`);
}

function appendMessage(row, plaintext, key) {
  const container = $("messages");
  const wrapper = document.createElement("div");
  wrapper.className = "message" + (row.sender_id === state.me.id ? " mine" : "");
  const meta = document.createElement("span");
  meta.className = "message-meta";
  meta.textContent = formatTime(row.created_at);
  const body = document.createElement("span");
  body.className = "message-text";
  try {
    const payload = JSON.parse(plaintext);
    if (payload && payload.t === "file") {
      const link = document.createElement("a");
      link.className = "message-file";
      link.href = "#";
      link.textContent = `📎 ${payload.name}`;
      link.addEventListener("click", (e) => { e.preventDefault(); downloadFile(payload, key); });
      body.appendChild(link);
    } else {
      body.textContent = plaintext;
    }
  } catch (_) {
    body.textContent = plaintext;
  }
  wrapper.append(meta, body);
  container.appendChild(wrapper);
}

async function loadMessages() {
  if (!state.activeId || !state.activeType || !state.keys.has(messageKey())) return;
  if (state.polling) return;
  state.polling = true;
  if (state.pollAbort) state.pollAbort.abort();
  const type = state.activeType;
  const id = state.activeId;
  state.pollAbort = new AbortController();
  const key = messageKey();
  const after = state.lastId.get(key) || 0;
  try {
    const path = type === "group"
      ? `/api/groups/${id}/messages?after=${after}`
      : `/api/messages?conversation_id=${id}&after=${after}`;
    const rows = await api(path, { signal: state.pollAbort.signal });
    if (state.activeType !== type || state.activeId !== id) return;
    const container = $("messages");
    for (const row of rows) {
      let plaintext = t("status.decryptFailed");
      try {
        plaintext = await decryptText(row.ciphertext, row.iv, state.keys.get(key), currentAad());
      } catch (_) { /* keep placeholder */ }
      appendMessage(row, plaintext, state.keys.get(key));
      state.lastId.set(key, Math.max(state.lastId.get(key) || 0, row.id));
    }
    container.scrollTop = container.scrollHeight;
    if (rows.length) {
      const last = rows[rows.length - 1];
      let preview = t("status.decryptFailed");
      try { preview = await decryptText(last.ciphertext, last.iv, state.keys.get(key), currentAad()); } catch (_) { /* ignore */ }
      const selector = type === "group" ? `[data-group-id="${id}"]` : `[data-conversation-id="${id}"]`;
      const button = document.querySelector(selector);
      const meta = button && button.querySelector(".conversation-meta");
      if (meta) {
        meta.textContent = preview.replace(/\s+/g, " ").slice(0, 40);
        meta.dataset.preview = "1";
      }
    }
  } catch (error) {
    if (error.name !== "AbortError" && state.activeType === type && state.activeId === id) {
      setStatus("chat-status", error.message, "error");
    }
  } finally {
    state.polling = false;
  }
}

async function sendMessage(event) {
  event.preventDefault();
  if (!state.activeId || !state.activeType || !state.keys.has(messageKey())) return;
  const input = $("message-input");
  const text = input.value.trim();
  if (!text) return;
  try {
    const payload = await encryptText(text, state.keys.get(messageKey()), currentAad());
    const body = state.activeType === "group"
      ? { group_id: state.activeId, ...payload }
      : { conversation_id: state.activeId, ...payload };
    const path = state.activeType === "group" ? "/api/groups/messages" : "/api/messages";
    await api(path, { method: "POST", body });
    input.value = "";
    setStatus("chat-status", "");
    await loadMessages();
  } catch (error) {
    setStatus("chat-status", error.message, "error");
  }
}

function startPolling() {
  stopPolling();
  state.poll = setInterval(() => { if (state.activeId && !document.hidden) loadMessages(); }, 4000);
  document.addEventListener("visibilitychange", onVisibility);
}

function stopPolling() {
  if (state.poll) { clearInterval(state.poll); state.poll = null; }
  document.removeEventListener("visibilitychange", onVisibility);
  if (state.pollAbort) { state.pollAbort.abort(); state.pollAbort = null; }
}

function onVisibility() {
  if (!document.hidden) {
    loadMessages();
    flushPending();
  }
}

/* ------------------------------------------------------ offline queue */

function queueMessage(body) {
  state.pending.push({ path: body.group_id ? "/api/groups/messages" : "/api/messages", body });
  try { localStorage.setItem("veil.pending", JSON.stringify(state.pending)); } catch (_) { /* ignore */ }
  setStatus("chat-status", t("status.offline"));
}

async function flushPending() {
  if (!navigator.onLine || !state.privateKey) return;
  try {
    const stored = JSON.parse(localStorage.getItem("veil.pending") || "[]");
    if (!stored.length) return;
    state.pending = stored;
    for (const item of state.pending) {
      await api(item.path, { method: "POST", body: item.body });
    }
    state.pending = [];
    localStorage.removeItem("veil.pending");
    setStatus("chat-status", t("status.online"));
    await loadMessages();
  } catch (_) { /* retry later */ }
}

/* -------------------------------------------------------------- emoji */

const EMOJI = [
  "😀","😃","😄","😁","😅","😂","🙂","🙃","😉","😊","😇","🥰","😍","🤩","😘","😋",
  "😜","🤪","🤨","🧐","🤓","😎","🥳","😏","😒","😞","😔","😟","😕","🙁","😣","😖",
  "😫","😩","🥺","😢","😭","😤","😠","😡","🤯","😳","🥵","🥶","😱","😨","😰","🤗",
  "🤔","🤭","🤫","🤥","😶","😐","😑","😬","🙄","😯","😦","😧","🥱","😴","🤤","😪",
  "👍","👎","👌","🤌","🤏","✌️","🤞","🤟","🤘","🤙","👈","👉","👆","👇","☝️","👋",
  "🤚","🖐","🖖","👏","🙌","👐","🤲","🙏","💪","🦾","👀","🧠","❤️","🧡","💛","💚",
  "💙","💜","🖤","🤍","💔","❣️","💕","💞","💯","🔥","✨","🎉","🎊","🚀","🌙","⭐",
  "☀️","🌈","🌸","🌺","🍀","🍎","☕","🍵","🎵","🎧","📷","🎬","💻","📱","🔒","🔑",
];

function buildEmojiGrid(filter = "") {
  const grid = $("emoji-grid");
  grid.replaceChildren();
  const query = filter.trim().toLowerCase();
  for (const emoji of EMOJI) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = emoji;
    button.setAttribute("aria-label", emoji);
    button.addEventListener("click", () => {
      const input = $("message-input");
      input.value += emoji;
      input.focus();
      $("emoji-panel").hidden = true;
    });
    if (!query || emoji.includes(query)) grid.appendChild(button);
  }
}

/* --------------------------------------------------------------- files */

async function uploadFile(file) {
  const cfg = state.config;
  if (!cfg.supabase_url || !cfg.supabase_anon_key) throw new Error(t("status.storageUnconfigured"));
  const key = state.keys.get(messageKey());
  const aad = currentAad();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const buffer = await file.arrayBuffer();
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad }, key, buffer,
  );
  const path = `${state.me.id}/${crypto.randomUUID()}`;
  const response = await fetch(
    `${cfg.supabase_url}/storage/v1/object/veil-files/${path}`,
    {
      method: "POST",
      headers: {
        apikey: cfg.supabase_anon_key,
        Authorization: `Bearer ${cfg.supabase_anon_key}`,
        "Content-Type": "application/octet-stream",
        "x-upsert": "false",
      },
      body: cipher,
    },
  );
  if (!response.ok) throw new Error(t("status.uploadFailed", { status: response.status }));
  const envelope = JSON.stringify({
    t: "file", name: file.name, size: file.size, path, iv: b64url(iv),
  });
  const payload = await encryptText(envelope, key, aad);
  const body = state.activeType === "group"
    ? { group_id: state.activeId, ...payload }
    : { conversation_id: state.activeId, ...payload };
  await api(state.activeType === "group" ? "/api/groups/messages" : "/api/messages", {
    method: "POST", body,
  });
  await loadMessages();
}

async function downloadFile(payload, key) {
  const cfg = state.config;
  const response = await fetch(
    `${cfg.supabase_url}/storage/v1/object/veil-files/${payload.path}`,
    { headers: { apikey: cfg.supabase_anon_key, Authorization: `Bearer ${cfg.supabase_anon_key}` } },
  );
  if (!response.ok) throw new Error(t("status.downloadFailed", { status: response.status }));
  const cipher = await response.arrayBuffer();
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(payload.iv), additionalData: currentAad() },
    key, cipher,
  );
  const url = URL.createObjectURL(new Blob([plain]));
  const link = document.createElement("a");
  link.href = url;
  link.download = payload.name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ----------------------------------------------------------- WebRTC */

async function startCall(kind) {
  if (!state.activeId || state.activeType !== "dm") {
    setStatus("chat-status", t("media.directOnly"), "error");
    return;
  }
  if (!navigator.mediaDevices || !window.RTCPeerConnection) {
    setStatus("chat-status", t("media.noSupport"), "error");
    return;
  }
  const conversation = state.conversations.find((c) => c.id === state.activeId);
  if (!conversation) return;
  const withVideo = kind === "camera" || kind === "screen";
  try {
    let stream;
    if (kind === "screen") {
      stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: true });
    } else {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: withVideo });
    }
    const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
    for (const track of stream.getTracks()) pc.addTrack(track, stream);
    const localVideo = $("local-video");
    localVideo.srcObject = stream;
    localVideo.autoplay = true;
    $("call-overlay").hidden = false;
    setStatus("call-status", t("media.connecting"));

    pc.onicecandidate = async (event) => {
      if (event.candidate) await signal(conversation, "ice", { candidate: event.candidate });
    };
    pc.ontrack = (event) => {
      const remote = $("remote-video");
      remote.srcObject = event.streams[0];
      remote.autoplay = true;
    };
    state.call = { pc, stream, conversation, withVideo, ended: false, seen: 0, timer: null };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await signal(conversation, "offer", { sdp: offer.sdp });
    pollSignals(conversation);
  } catch (error) {
    setStatus("chat-status", error.message, "error");
  }
}

async function signal(conversation, kind, data) {
  await api("/api/calls/signal", {
    method: "POST",
    body: { conversation_id: conversation.id, to_user_id: conversation.peer_id, kind, data },
  });
}

async function pollSignals(conversation) {
  const call = state.call;
  if (!call || call.ended) return;
  try {
    const rows = await api(`/api/calls/signal?conversation_id=${conversation.id}`);
    for (const row of rows) {
      if (row.from_user_id === state.me.id) continue;
      if (call.seen >= row.id) continue;
      call.seen = row.id;
      const data = JSON.parse(row.data);
      if (row.kind === "offer") {
        await call.pc.setRemoteDescription({ type: "offer", sdp: data.sdp });
        const answer = await call.pc.createAnswer();
        await call.pc.setLocalDescription(answer);
        await signal(conversation, "answer", { sdp: answer.sdp });
        setStatus("call-status", "");
      } else if (row.kind === "answer" && call.pc.signalingState === "have-local-offer") {
        await call.pc.setRemoteDescription({ type: "answer", sdp: data.sdp });
        setStatus("call-status", "");
      } else if (row.kind === "ice" && data.candidate) {
        try { await call.pc.addIceCandidate(data.candidate); } catch (_) { /* ignore */ }
      } else if (row.kind === "hangup") {
        endCall();
      }
    }
  } catch (_) { /* keep polling */ }
  if (state.call && !state.call.ended && state.call === call) {
    call.timer = setTimeout(() => pollSignals(conversation), 800);
  }
}

function endCall() {
  if (!state.call) return;
  state.call.ended = true;
  clearTimeout(state.call.timer);
  for (const track of state.call.stream.getTracks()) track.stop();
  state.call.pc.close();
  $("local-video").srcObject = null;
  $("remote-video").srcObject = null;
  $("call-overlay").hidden = true;
  state.call = null;
}

/* -------------------------------------------------------------- boot */

async function boot() {
  const savedLang = (() => { try { return localStorage.getItem("veil.lang"); } catch (_) { return null; } })();
  await setLanguage(savedLang || "en");
  buildEmojiGrid();

  $("tab-login").addEventListener("click", () => selectTab("login"));
  $("tab-register").addEventListener("click", () => selectTab("register"));
  $("login-form").addEventListener("submit", login);
  $("register-form").addEventListener("submit", register);
  $("unlock-form").addEventListener("submit", unlock);
  $("start-chat").addEventListener("submit", startChat);
  $("start-group").addEventListener("submit", createGroup);
  $("message-form").addEventListener("submit", sendMessage);
  $("sign-out").addEventListener("click", signOut);
  $("language-toggle").addEventListener("click", () => setLanguage(state.lang === "en" ? "ar" : "en"));
  $("magic-link-btn").addEventListener("click", requestMagicLink);
  $("member-add").addEventListener("click", addGroupMember);
  $("export-recovery-btn").addEventListener("click", () => exportRecoveryBackup().catch((e) => setStatus("sidebar-status", e.message, "error")));
  $("copy-recovery-btn").addEventListener("click", copyRecoveryCode);
  $("import-recovery-btn").addEventListener("click", () => $("import-recovery-input").click());
  $("import-recovery-input").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (file) importRecoveryBackup(file).catch((err) => setStatus("unlock-status", err.message, "error"));
    e.target.value = "";
  });

  $("emoji-btn").addEventListener("click", () => {
    const panel = $("emoji-panel");
    panel.hidden = !panel.hidden;
    if (!panel.hidden) buildEmojiGrid();
  });
  $("emoji-search").addEventListener("input", (e) => buildEmojiGrid(e.target.value));
  $("attach-btn").addEventListener("click", () => $("attach-input").click());
  $("attach-input").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (file) uploadFile(file).catch((error) => setStatus("chat-status", error.message, "error"));
    e.target.value = "";
  });
  $("voice-btn").addEventListener("click", () => startCall("voice"));
  $("camera-btn").addEventListener("click", () => startCall("camera"));
  $("screen-btn").addEventListener("click", () => startCall("screen"));
  $("mute-btn").addEventListener("click", () => {
    if (!state.call) return;
    const audio = state.call.stream.getAudioTracks()[0];
    if (!audio) return;
    audio.enabled = !audio.enabled;
    $("mute-btn").textContent = audio.enabled ? t("media.mute") : t("media.unmute");
  });
  $("cam-toggle-btn").addEventListener("click", () => {
    if (!state.call) return;
    const video = state.call.stream.getVideoTracks()[0];
    if (!video) return;
    video.enabled = !video.enabled;
    $("cam-toggle-btn").textContent = video.enabled ? t("media.cameraOn") : t("media.cameraOff");
  });
  $("hangup-btn").addEventListener("click", endCall);

  window.addEventListener("online", () => flushPending());
  window.addEventListener("offline", () => setStatus("chat-status", t("status.offline")));

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    state.deferredInstall = e;
    $("install-app").hidden = false;
  });
  $("install-app").addEventListener("click", async () => {
    if (!state.deferredInstall) return;
    state.deferredInstall.prompt();
    try { await state.deferredInstall.userChoice; } catch (_) { /* ignore */ }
    state.deferredInstall = null;
    $("install-app").hidden = true;
  });
  window.addEventListener("appinstalled", () => { $("install-app").hidden = true; state.deferredInstall = null; });

  try {
    state.config = await api("/api/config");
  } catch (_) { /* keep defaults */ }

  const params = new URLSearchParams(location.search);
  if (params.get("magic") === "ok") {
    setStatus("auth-status", t("status.magicSent"));
  }

  try {
    state.me = await api("/api/auth/me");
    showUnlock();
  } catch (_) {
    showLanding();
  }
}

document.addEventListener("DOMContentLoaded", () => {
  boot();
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
});

