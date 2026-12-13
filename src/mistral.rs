//! Mistral Vibe OAuth (OIDC Device Code, RFC 8628) — provider `mistral-oauth`.
//! Wire protocol mengikuti spesifikasi terverifikasi:
//! - public client, tanpa client secret, tanpa PKCE
//! - inference memakai id_token sebagai Bearer + header tenant org/workspace

use crate::db::Db;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub const ISSUER: &str = "https://auth.mistral.ai";
// Client ID resmi mistral-vibe (mistralai/mistral-vibe _oidc_config.py).
// Catatan: UUID ini 8-4-4-4-12; versi tanpa hyphen di segmen ke-4 ("829a8cca609c76d4")
// ditolak server dengan invalid_client (terverifikasi live).
pub const CLIENT_ID: &str = "829da7e7-628f-4795-829a-8cca609c76d4";
pub const SCOPE: &str = "openid offline_access email profile";
pub const DEVICE_AUTH_URL: &str = "https://auth.mistral.ai/oauth2/device/auth";
pub const TOKEN_URL: &str = "https://auth.mistral.ai/oauth2/token";
pub const WORKSPACES_URL: &str = "https://api.mistral.ai/v1/users/me/workspaces?limit=1&offset=0";
pub const MODELS_URL: &str = "https://api.mistral.ai/v1/models";
pub const CHAT_URL: &str = "https://api.mistral.ai/v1/chat/completions";
pub const AUTHORIZATION_URL: &str = "https://auth.mistral.ai/oauth2/auth";
pub const AUDIENCE: &str = "https://api.mistral.ai";
/// Redirect loopback resmi registasi CLI (sama seperti mistral-vibe _oidc_config).
pub const REDIRECT_URI: &str = "http://127.0.0.1:8766/callback";
pub const CALLBACK_PORT: u16 = 8766;
pub const PROVIDER_ID: &str = "mistral-oauth";
/// Versi Vibe client yang bentuk request-nya kita tiru (header/metadata seat attribution).
pub const VIBE_VERSION: &str = "3.2.2";

/// x-affinity / metadata.session_id: satu UUID stabil per proses (seperti host session id).
fn affinity() -> &'static str {
    static AFF: OnceLock<String> = OnceLock::new();
    AFF.get_or_init(|| uuid::Uuid::new_v4().to_string())
}
const ENC_PREFIX: &str = "enc:v1:";
const REFRESH_BUFFER_MS: i64 = 5 * 60 * 1000;

// ---------- form payloads (dipakai juga oleh unit test) ----------

pub fn device_code_form() -> Vec<(String, String)> {
    vec![
        ("client_id".into(), CLIENT_ID.into()),
        ("scope".into(), SCOPE.into()),
    ]
}

pub fn poll_form(device_code: &str) -> Vec<(String, String)> {
    vec![
        ("grant_type".into(), "urn:ietf:params:oauth:grant-type:device_code".into()),
        ("device_code".into(), device_code.to_string()),
        ("client_id".into(), CLIENT_ID.into()),
    ]
}

pub fn refresh_form(refresh_token: &str) -> Vec<(String, String)> {
    vec![
        ("grant_type".into(), "refresh_token".into()),
        ("refresh_token".into(), refresh_token.to_string()),
        ("client_id".into(), CLIENT_ID.into()),
        ("scope".into(), SCOPE.into()),
    ]
}

// ---------- token mapping ----------

#[derive(Debug, Clone, Default)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    pub id_token: Option<String>,
    pub expires_in: i64,
    pub token_type: String,
}

pub fn parse_tokens(v: &Value) -> Tokens {
    Tokens {
        access_token: v["access_token"].as_str().unwrap_or("").to_string(),
        refresh_token: v["refresh_token"].as_str().unwrap_or("").to_string(),
        id_token: v["id_token"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()),
        expires_in: v["expires_in"].as_i64().unwrap_or(3600),
        token_type: v["token_type"].as_str().unwrap_or("Bearer").to_string(),
    }
}

/// Decode payload JWT tanpa verifikasi (hanya untuk claim best-effort: aud/email/exp).
fn jwt_claims(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap_or("");
    let mut s = part.replace('-', "+").replace('_', "/");
    while s.len() % 4 != 0 { s.push('='); }
    match B64.decode(s) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(json!({})),
        Err(_) => json!({}),
    }
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// mapTokens: bentuk data kredensial tersimpan dari token response + tenant.
/// id_token baru disimpan bila ada; bila tidak ada, idToken dikosongkan
/// supaya header builder fallback ke access_token.
pub fn map_tokens(t: &Tokens, org_id: &str, ws_id: &str, now: i64) -> Value {
    let (aud, email) = match &t.id_token {
        Some(idt) => {
            let c = jwt_claims(idt);
            let aud = match &c["aud"] {
                Value::String(s) => s.clone(),
                Value::Array(a) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","),
                _ => String::new(),
            };
            (aud, c["email"].as_str().unwrap_or("").to_string())
        }
        None => (String::new(), String::new()),
    };
    let mut psd = json!({
        "organizationId": org_id,
        "workspaceId": ws_id,
        "issuer": ISSUER,
        "audience": aud,
        "clientId": CLIENT_ID,
        "authKind": "vibe-oauth",
    });
    if !email.is_empty() { psd["email"] = json!(email); }
    json!({
        "accessToken": t.access_token,
        "refreshToken": t.refresh_token,
        "idToken": t.id_token.clone().unwrap_or_default(),
        "expiresAt": now + t.expires_in.max(60) * 1000,
        "tokenType": t.token_type,
        "providerSpecificData": psd,
    })
}

/// Terapkan hasil refresh ke data lama: token baru menang, tenant lama dipertahankan,
/// id_token baru bila ada (bila tidak ada -> kosong = fallback access token).
pub fn apply_refresh(old: &Value, t: &Tokens, now: i64) -> Value {
    let psd_old = old["providerSpecificData"].clone();
    let mut out = map_tokens(t, "", "", now);
    // map_tokens mengisi psd tenant kosong; timpa dengan tenant lama
    if let Some(o) = psd_old.get("organizationId").and_then(|v| v.as_str()) { out["providerSpecificData"]["organizationId"] = json!(o); }
    if let Some(w) = psd_old.get("workspaceId").and_then(|v| v.as_str()) { out["providerSpecificData"]["workspaceId"] = json!(w); }
    if let Some(e) = psd_old.get("email").and_then(|v| v.as_str()) { out["providerSpecificData"]["email"] = json!(e); }
    if t.refresh_token.is_empty() {
        if let Some(rt) = old["refreshToken"].as_str() { out["refreshToken"] = json!(rt); }
    }
    out
}

pub fn bearer(data: &Value) -> String {
    let idt = data["idToken"].as_str().unwrap_or("");
    if !idt.is_empty() { return idt.to_string(); }
    data["accessToken"].as_str().unwrap_or("").to_string()
}

/// Header inference Mistral: Authorization id_token + tenant dari kredensial tersimpan.
pub fn build_headers(data: &Value) -> Vec<(String, String)> {
    let mut out = vec![
        ("authorization".to_string(), format!("Bearer {}", bearer(data))),
        ("user-agent".to_string(), format!("mistral-client-python/Mistral-Vibe/{VIBE_VERSION}")),
        ("x-affinity".to_string(), affinity().to_string()),
    ];
    for (hdr, key) in [
        ("x-external-organization-id", "organizationId"),
        ("x-external-workspace-id", "workspaceId"),
    ] {
        if let Some(v) = data["providerSpecificData"][key].as_str() {
            if !v.is_empty() { out.push((hdr.to_string(), v.to_string())); }
        }
    }
    out
}

/// Body strict untuk Mistral: buang thinking/reasoning/client_metadata top-level.
pub fn strip_strict_fields(body: &mut Value) {
    if let Some(o) = body.as_object_mut() {
        o.remove("thinking");
        o.remove("reasoning");
        o.remove("client_metadata");
    }
}

fn os_version() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
}

fn arch_name() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "amd64".into(),
        "aarch64" => "arm64".into(),
        other => other.to_string(),
    }
}

/// Bentuk body persis kontrak Vibe client (selain field dari pemanggil):
/// allowlist aman, metadata seat-attribution, tanpa thinking/reasoning/client_metadata.
/// - buang top-level: thinking, reasoning, client_metadata, stream_options, store, prompt_cache_key
/// - buang messages[].reasoning_content (skema strict Mistral menolaknya)
/// - metadata: gabung dengan metadata pemanggil, field turn ditimpa
/// - temperature default 1; top_p=1 bila temperature==0 dan top_p belum ada
pub fn shape_mistral_body(body: &mut Value) {
    strip_strict_fields(body);
    if let Some(o) = body.as_object_mut() {
        o.remove("stream_options");
        o.remove("store");
        o.remove("prompt_cache_key");
    }
    if let Some(msgs) = body["messages"].as_array_mut() {
        for m in msgs.iter_mut() {
            if let Some(o) = m.as_object_mut() { o.remove("reasoning_content"); }
        }
    }
    let last_role = body["messages"].as_array().and_then(|a| a.last()).and_then(|m| m["role"].as_str()).unwrap_or("user").to_string();
    let mut meta = body["metadata"].as_object().cloned().unwrap_or_default();
    let set = |meta: &mut serde_json::Map<String, Value>, k: &str, v: Value| { meta.insert(k.to_string(), v); };
    set(&mut meta, "agent_entrypoint", json!("cli"));
    set(&mut meta, "agent_version", json!(VIBE_VERSION));
    set(&mut meta, "client_name", json!("vibe_client"));
    set(&mut meta, "client_version", json!(VIBE_VERSION));
    set(&mut meta, "os", json!(std::env::consts::OS));
    set(&mut meta, "arch", json!(arch_name()));
    let osv = os_version();
    if !osv.is_empty() { set(&mut meta, "os_version", json!(osv)); }
    set(&mut meta, "version", json!(VIBE_VERSION));
    set(&mut meta, "terminal_emulator", json!(std::env::var("TERM_PROGRAM").unwrap_or_else(|_| "unknown".into())));
    set(&mut meta, "session_id", json!(affinity()));
    set(&mut meta, "call_type", json!(if last_role == "user" { "main_call" } else { "secondary_call" }));
    set(&mut meta, "call_source", json!("vibe_code"));
    set(&mut meta, "host_kind", json!("local"));
    set(&mut meta, "message_id", json!(format!("user-turn-{}", uuid::Uuid::new_v4().simple())));
    body["metadata"] = Value::Object(meta);
    if body["temperature"].is_null() { body["temperature"] = json!(1); }
    if body["temperature"].as_f64() == Some(0.0) && body["top_p"].is_null() { body["top_p"] = json!(1); }
}

/// Normalisasi respons OpenAI Mistral: delta/message content bertipe list
/// (thinking/text parts) -> string teks; thinking dipindah ke reasoning_content.
pub fn normalize_openai_response(v: &mut Value) {
    if let Some(choices) = v["choices"].as_array_mut() {
        for ch in choices.iter_mut() {
            if let Some(msg) = ch["message"].as_object_mut() {
                let (text, thinking) = flatten_parts(&msg.get("content").cloned().unwrap_or(Value::Null));
                msg.insert("content".into(), json!(text));
                if !thinking.is_empty() { msg.insert("reasoning_content".into(), json!(thinking)); }
            }
        }
    }
}

fn flatten_parts(content: &Value) -> (String, String) {
    match content {
        Value::String(s) => (s.clone(), String::new()),
        Value::Array(parts) => {
            let mut text = String::new();
            let mut thinking = String::new();
            for p in parts {
                match p["type"].as_str().unwrap_or("") {
                    "thinking" => {
                        if let Some(arr) = p["thinking"].as_array() {
                            for f in arr { thinking.push_str(f["text"].as_str().unwrap_or("")); }
                        } else if let Some(s) = p["thinking"].as_str() { thinking.push_str(s); }
                    }
                    _ => {
                        if let Some(s) = p["text"].as_str() { text.push_str(s); }
                    }
                }
            }
            (text, thinking)
        }
        _ => (String::new(), String::new()),
    }
}

/// Transform satu chunk streaming Mistral (delta.content list) ke bentuk OpenAI string.
pub fn transform_stream_chunk(chunk: &Value) -> Value {
    let mut out = chunk.clone();
    if let Some(choices) = out["choices"].as_array_mut() {
        for ch in choices.iter_mut() {
            if let Some(delta) = ch["delta"].as_object_mut() {
                let cur = delta.get("content").cloned().unwrap_or(Value::Null);
                if cur.is_array() {
                    let (text, thinking) = flatten_parts(&cur);
                    delta.insert("content".into(), json!(text));
                    if !thinking.is_empty() { delta.insert("reasoning_content".into(), json!(thinking)); }
                }
            }
        }
    }
    out
}

/// Potong string maks `max` byte tanpa memotong karakter UTF-8 di tengah.
pub fn trunc(s: &str, max: usize) -> &str {
    if s.len() <= max { return s; }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) { end -= 1; }
    &s[..end]
}

pub fn mask_token(t: &str) -> String {
    let chars: Vec<char> = t.chars().collect();
    if chars.len() <= 8 { return "****".into(); }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

pub fn is_expiring_soon(data: &Value, now: i64) -> bool {
    match data["expiresAt"].as_i64() {
        Some(exp) => exp <= now + REFRESH_BUFFER_MS,
        None => true,
    }
}

// ---------- error mapping ----------

#[derive(Debug)]
pub enum PollOutcome {
    Pending(String),
    Success(Tokens),
    Fatal(String),
}

pub fn classify_oauth_error(err: &str) -> PollOutcome {
    match err {
        "authorization_pending" => PollOutcome::Pending("authorization_pending".into()),
        "slow_down" => PollOutcome::Pending("slow_down".into()),
        "expired_token" | "access_denied" | "invalid_grant" => PollOutcome::Fatal(err.to_string()),
        other => PollOutcome::Fatal(other.to_string()),
    }
}

// ---------- enkripsi at-rest (AES-256-GCM, kunci dari env / file lokal) ----------

fn derive_key(passphrase: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(passphrase.as_bytes());
    h.finalize().into()
}

fn credential_passphrase() -> String {
    if let Ok(v) = std::env::var("PRO_CREDENTIAL_KEY") { if !v.is_empty() { return v; } }
    if let Ok(v) = std::env::var("CREDENTIAL_KEY") { if !v.is_empty() { return v; } }
    let dir = std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into());
    let path = format!("{dir}/.credential_key");
    if let Ok(s) = std::fs::read_to_string(&path) {
        if !s.trim().is_empty() { return s.trim().to_string(); }
    }
    let gen = format!("{}-{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(&path, &gen);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    gen
}

fn encrypt_str(plain: &str, key: &[u8; 32]) -> String {
    let cipher = Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(key));
    let uuid_bytes = uuid::Uuid::new_v4().into_bytes();
    let nonce_bytes: [u8; 12] = uuid_bytes[..12].try_into().unwrap_or([0u8; 12]);
    let nonce = Nonce::from_slice(&nonce_bytes);
    match cipher.encrypt(nonce, plain.as_bytes()) {
        Ok(ct) => {
            let mut buf = nonce_bytes.to_vec();
            buf.extend_from_slice(&ct);
            format!("{ENC_PREFIX}{}", B64.encode(buf))
        }
        Err(_) => plain.to_string(),
    }
}

fn decrypt_str(stored: &str, key: &[u8; 32]) -> String {
    let Some(b64) = stored.strip_prefix(ENC_PREFIX) else { return stored.to_string() };
    let Ok(raw) = B64.decode(b64) else { return String::new() };
    if raw.len() < 12 { return String::new(); }
    let cipher = Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(key));
    match cipher.decrypt(Nonce::from_slice(&raw[..12]), &raw[12..]) {
        Ok(pt) => String::from_utf8_lossy(&pt).to_string(),
        Err(_) => String::new(),
    }
}

const SECRET_FIELDS: [&str; 4] = ["accessToken", "refreshToken", "idToken", "apiKey"];

fn is_secret_key(k: &str) -> bool {
    SECRET_FIELDS.contains(&k)
        || k.ends_with("Token")
        || k.to_lowercase().contains("secret")
        || k == "token"
}

fn encrypt_walk(v: &mut Value, key: &[u8; 32]) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                let is_secret = is_secret_key(k);
                encrypt_walk(val, key);
                if is_secret {
                    if let Some(s) = val.as_str().map(|s| s.to_string()) {
                        if !s.is_empty() && !s.starts_with(ENC_PREFIX) {
                            *val = json!(encrypt_str(&s, key));
                        }
                    }
                }
            }
        }
        Value::Array(arr) => for item in arr.iter_mut() { encrypt_walk(item, key); },
        _ => {}
    }
}

fn decrypt_walk(v: &mut Value, key: &[u8; 32]) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                let is_secret = is_secret_key(k);
                decrypt_walk(val, key);
                if is_secret {
                    if let Some(s) = val.as_str().map(|s| s.to_string()) {
                        if s.starts_with(ENC_PREFIX) {
                            *val = json!(decrypt_str(&s, key));
                        }
                    }
                }
            }
        }
        Value::Array(arr) => for item in arr.iter_mut() { decrypt_walk(item, key); },
        _ => {}
    }
}

pub fn encrypt_fields_with(data: &Value, key: &[u8; 32]) -> Value {
    let mut out = data.clone();
    encrypt_walk(&mut out, key);
    out
}

pub fn decrypt_fields_with(data: &Value, key: &[u8; 32]) -> Value {
    let mut out = data.clone();
    decrypt_walk(&mut out, key);
    out
}

pub fn encrypt_data(data: &Value) -> Value { encrypt_fields_with(data, &derive_key(&credential_passphrase())) }
pub fn decrypt_data(data: &Value) -> Value { decrypt_fields_with(data, &derive_key(&credential_passphrase())) }

fn mask_walk(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                let secret = is_secret_key(k);
                mask_walk(val);
                if secret {
                    if let Some(s) = val.as_str().map(|s| s.to_string()) {
                        if !s.is_empty() && !s.starts_with(ENC_PREFIX) {
                            *val = json!(mask_token(&s));
                        } else if s.starts_with(ENC_PREFIX) {
                            *val = json!(mask_token(&s));
                        }
                    }
                }
            }
        }
        Value::Array(arr) => for item in arr.iter_mut() { mask_walk(item); },
        _ => {}
    }
}

/// Versi data aman-tampil: token di-mask (4+4) secara rekursif (termasuk psd bersarang),
/// tidak pernah mengembalikan mentah.
pub fn mask_data(data_plain: &Value) -> Value {
    let mut out = data_plain.clone();
    mask_walk(&mut out);
    out
}

// ---------- Authorization Code + PKCE (flow utama, seperti Vibe CLI resmi) ----------

#[derive(Debug, Clone)]
pub struct PkceSession {
    pub verifier: String,
    pub nonce: String,
    pub created_ms: i64,
}

pub fn pkce_challenge(verifier: &str) -> String {
    let mut h = Sha256::new();
    h.update(verifier.as_bytes());
    B64URL.encode(h.finalize())
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn build_authorization_url(challenge: &str, state: &str, nonce: &str) -> String {
    let params: [(&str, &str); 9] = [
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", SCOPE),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", state),
        ("nonce", nonce),
        ("audience", AUDIENCE),
    ];
    let qs = params.iter().map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v))).collect::<Vec<_>>().join("&");
    format!("{AUTHORIZATION_URL}?{qs}")
}

pub fn exchange_form(code: &str, verifier: &str) -> Vec<(String, String)> {
    vec![
        ("grant_type".into(), "authorization_code".into()),
        ("code".into(), code.to_string()),
        ("redirect_uri".into(), REDIRECT_URI.into()),
        ("client_id".into(), CLIENT_ID.into()),
        ("code_verifier".into(), verifier.to_string()),
    ]
}

/// Validasi klaim id_token best-effort (nonce/iss/aud). Signature verification
/// penuh via JWKS belum dilakukan (konsisten dengan device flow saat ini).
pub fn validate_id_token(tokens: &Tokens, expected_nonce: &str) -> Result<Value, String> {
    let Some(idt) = &tokens.id_token else { return Err("id_token missing in token response".into()) };
    let c = jwt_claims(idt);
    if let Some(n) = c["nonce"].as_str() {
        if n != expected_nonce { return Err("id_token nonce mismatch".into()); }
    }
    if let Some(iss) = c["iss"].as_str() {
        if iss != ISSUER { return Err("id_token issuer mismatch".into()); }
    }
    match &c["aud"] {
        Value::String(s) if s != CLIENT_ID => return Err("id_token audience mismatch".into()),
        Value::Array(a) if !a.iter().any(|x| x.as_str() == Some(CLIENT_ID)) => return Err("id_token audience mismatch".into()),
        _ => {}
    }
    Ok(c)
}

pub async fn exchange_code_http(client: &reqwest::Client, code: &str, verifier: &str) -> Result<Tokens, String> {
    let resp = client
        .post(TOKEN_URL)
        .form(&exchange_form(code, verifier))
        .send()
        .await
        .map_err(|e| format!("code exchange failed: {e}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| format!("code exchange bad JSON: {e}"))?;
    if let Some(err) = v["error"].as_str() {
        return Err(err.to_string());
    }
    if !status.is_success() {
        return Err(format!("code exchange HTTP {status}"));
    }
    Ok(parse_tokens(&v))
}

// ---------- HTTP ----------

pub async fn request_device_code(client: &reqwest::Client) -> Result<Value, String> {
    let resp = client
        .post(DEVICE_AUTH_URL)
        .form(&device_code_form())
        .send()
        .await
        .map_err(|e| format!("device code request failed: {e}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| format!("device code bad JSON: {e}"))?;
    if !status.is_success() {
        return Err(v["error"].as_str().map(|s| s.to_string()).unwrap_or_else(|| format!("HTTP {status}")));
    }
    if v["device_code"].as_str().unwrap_or("").is_empty() {
        return Err("device code response missing device_code".into());
    }
    Ok(v)
}

pub async fn poll_token(client: &reqwest::Client, device_code: &str) -> PollOutcome {
    let resp = match client.post(TOKEN_URL).form(&poll_form(device_code)).send().await {
        Ok(r) => r,
        Err(e) => return PollOutcome::Fatal(format!("token poll failed: {e}")),
    };
    let status = resp.status();
    let v: Value = match resp.json().await { Ok(v) => v, Err(e) => return PollOutcome::Fatal(format!("token poll bad JSON: {e}")) };
    if let Some(err) = v["error"].as_str() {
        return classify_oauth_error(err);
    }
    if !status.is_success() {
        return PollOutcome::Fatal(format!("token poll HTTP {status}"));
    }
    PollOutcome::Success(parse_tokens(&v))
}

pub async fn refresh_tokens_http(client: &reqwest::Client, refresh_token: &str) -> Result<Tokens, String> {
    let resp = client
        .post(TOKEN_URL)
        .form(&refresh_form(refresh_token))
        .send()
        .await
        .map_err(|e| format!("refresh failed: {e}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| format!("refresh bad JSON: {e}"))?;
    if let Some(err) = v["error"].as_str() {
        // invalid_grant ditandai pemanggil sebagai fatal (perlu re-login), tanpa retry loop
        return Err(err.to_string());
    }
    if !status.is_success() {
        return Err(format!("refresh HTTP {status}"));
    }
    Ok(parse_tokens(&v))
}

/// Tenant discovery best-effort: kegagalan -> (kosong, kosong), login tetap lanjut.
pub async fn discover_tenant(client: &reqwest::Client, tokens: &Tokens) -> (String, String) {
    let bearer_tok = tokens.id_token.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| tokens.access_token.clone());
    if bearer_tok.is_empty() { return (String::new(), String::new()); }
    let resp = match client.get(WORKSPACES_URL).bearer_auth(&bearer_tok).send().await {
        Ok(r) => r,
        Err(_) => return (String::new(), String::new()),
    };
    if !resp.status().is_success() { return (String::new(), String::new()); }
    let v: Value = match resp.json().await { Ok(v) => v, Err(_) => return (String::new(), String::new()) };
    let ws = v["workspaces"].as_array().and_then(|a| a.first()).cloned().unwrap_or(json!({}));
    (
        ws["organization_id"].as_str().unwrap_or("").to_string(),
        ws["id"].as_str().unwrap_or("").to_string(),
    )
}

// ---------- refresh terdedup + persist ----------

fn refresh_locks() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_for(refresh_token: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut m = refresh_locks().lock().unwrap_or_else(|e| e.into_inner());
    m.entry(refresh_token.to_string()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
}

fn persist(db: &Db, conn_plain: &Value) -> Value {
    let mut stored = conn_plain.clone();
    stored["data"] = encrypt_data(&conn_plain["data"]);
    if let Ok(v) = db.upsert_connection(conn_plain["id"].as_str().unwrap_or(""), &stored) {
        // kembalikan bentuk plaintext untuk pemakaian executor saat ini
        let mut plain = v;
        let dec = decrypt_data(&plain["data"]);
        plain["data"] = dec;
        plain
    } else {
        conn_plain.clone()
    }
}

/// Pastikan token Mistral segar. Mengembalikan koneksi (data plaintext) terbaru.
/// - Belum expired & tidak force -> kembalikan apa adanya.
/// - Expired (<5m buffer) atau force (setelah 401) -> refresh sekali, terdedup per refresh_token.
/// - invalid_grant -> tandai requiresRelogin di DB, error fatal (tanpa retry loop).
pub async fn ensure_fresh(db: &Db, client: &reqwest::Client, conn: &Value, force: bool) -> Result<Value, String> {
    let plain = {
        let mut c = conn.clone();
        c["data"] = decrypt_data(&c["data"]);
        c
    };
    if plain["data"]["requiresRelogin"].as_bool().unwrap_or(false) {
        return Err("mistral-oauth: koneksi perlu re-login (refresh ditolak)".into());
    }
    if !force && !is_expiring_soon(&plain["data"], now_ms()) {
        return Ok(plain);
    }
    let rt = plain["data"]["refreshToken"].as_str().unwrap_or("").to_string();
    if rt.is_empty() {
        return Err("mistral-oauth: refreshToken kosong, perlu re-login".into());
    }
    let lock = lock_for(&rt);
    let _guard = lock.lock().await;
    // setelah dapat lock, muat ulang dari DB: mungkin sudah di-refresh task lain
    let fresh_id = plain["id"].as_str().unwrap_or("").to_string();
    if let Some(stored) = db.get_connection(&fresh_id) {
        let mut c = stored;
        c["data"] = decrypt_data(&c["data"]);
        if !force && !is_expiring_soon(&c["data"], now_ms()) {
            return Ok(c);
        }
        let rt2 = c["data"]["refreshToken"].as_str().unwrap_or("").to_string();
        let tokens = match refresh_tokens_http(client, &rt2).await {
            Ok(t) => t,
            Err(e) => {
                if e == "invalid_grant" {
                    c["data"]["requiresRelogin"] = json!(true);
                    persist(db, &c);
                    return Err("mistral-oauth: invalid_grant — koneksi ditandai perlu re-login".into());
                }
                return Err(format!("mistral-oauth refresh: {e}"));
            }
        };
        let new_data = apply_refresh(&c["data"], &tokens, now_ms());
        c["data"] = new_data;
        return Ok(persist(db, &c));
    }
    // tidak ditemukan di DB (koneksi sintetis): refresh dari snapshot
    let tokens = refresh_tokens_http(client, &rt).await.map_err(|e| format!("mistral-oauth refresh: {e}"))?;
    let mut c = plain;
    c["data"] = apply_refresh(&c["data"], &tokens, now_ms());
    Ok(c)
}

pub fn requires_relogin(conn: &Value) -> bool {
    decrypt_data(&conn["data"])["requiresRelogin"].as_bool().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tokens() -> Tokens {
        Tokens {
            access_token: "at-123456789".into(),
            refresh_token: "rt-123456789".into(),
            id_token: Some("eyJhbGciOiJub25lIn0.eyJhdWQiOiJtYSIsImVtYWlsIjoiYUBiLmMiLCJleHAiOjk5OTk5OTk5OTl9.sig".into()),
            expires_in: 3600,
            token_type: "Bearer".into(),
        }
    }

    #[test]
    fn form_payloads_match_spec() {
        let dc = device_code_form();
        assert_eq!(dc, vec![
            ("client_id".into(), "829da7e7-628f-4795-829a-8cca609c76d4".into()),
            ("scope".into(), "openid offline_access email profile".into()),
        ]);
        let pf = poll_form("DC1");
        assert!(pf.iter().any(|(k, v)| k == "grant_type" && v == "urn:ietf:params:oauth:grant-type:device_code"));
        assert!(pf.iter().any(|(k, v)| k == "device_code" && v == "DC1"));
        let rf = refresh_form("RT1");
        assert!(rf.iter().any(|(k, v)| k == "grant_type" && v == "refresh_token"));
        assert!(rf.iter().any(|(k, v)| k == "refresh_token" && v == "RT1"));
        assert!(rf.iter().any(|(k, v)| k == "scope" && v.starts_with("openid")));
    }

    #[test]
    fn map_tokens_stores_id_token_and_tenant() {
        let t = sample_tokens();
        let now = 1_700_000_000_000i64;
        let d = map_tokens(&t, "org-1", "ws-1", now);
        assert_eq!(d["idToken"], t.id_token.clone().unwrap());
        assert_eq!(d["accessToken"], "at-123456789");
        assert_eq!(d["providerSpecificData"]["organizationId"], "org-1");
        assert_eq!(d["providerSpecificData"]["workspaceId"], "ws-1");
        assert_eq!(d["providerSpecificData"]["authKind"], "vibe-oauth");
        assert_eq!(d["providerSpecificData"]["issuer"], ISSUER);
        assert_eq!(d["providerSpecificData"]["audience"], "ma");
        assert_eq!(d["expiresAt"], now + 3600 * 1000);
    }

    #[test]
    fn header_builder_prefers_id_token_and_tenant() {
        let t = sample_tokens();
        let d = map_tokens(&t, "org-1", "ws-1", now_ms());
        let h = build_headers(&d);
        assert!(h.iter().any(|(k, v)| k == "authorization" && v == &format!("Bearer {}", t.id_token.clone().unwrap())));
        assert!(h.iter().any(|(k, v)| k == "x-external-organization-id" && v == "org-1"));
        assert!(h.iter().any(|(k, v)| k == "x-external-workspace-id" && v == "ws-1"));
        // id_token kosong -> fallback access_token
        let mut d2 = d.clone();
        d2["idToken"] = json!("");
        let h2 = build_headers(&d2);
        assert!(h2.iter().any(|(k, v)| k == "authorization" && v == "Bearer at-123456789"));
        // tenant kosong -> header tenant tidak dikirim
        let d3 = map_tokens(&t, "", "", now_ms());
        let h3 = build_headers(&d3);
        assert!(!h3.iter().any(|(k, _)| k.starts_with("x-external")));
    }

    #[test]
    fn refresh_stores_new_id_token_keeps_tenant() {
        let old_t = sample_tokens();
        let old = map_tokens(&old_t, "org-9", "ws-9", now_ms());
        let mut nt = sample_tokens();
        nt.id_token = Some("eyJhbGciOiJub25lIn0.eyJhdWQiOiJtYSJ9.newsig".into());
        nt.access_token = "at-new-token-1".into();
        let out = apply_refresh(&old, &nt, now_ms());
        assert_eq!(out["idToken"], "eyJhbGciOiJub25lIn0.eyJhdWQiOiJtYSJ9.newsig");
        assert_eq!(out["accessToken"], "at-new-token-1");
        assert_eq!(out["providerSpecificData"]["organizationId"], "org-9");
        assert_eq!(out["providerSpecificData"]["workspaceId"], "ws-9");
        // refresh tanpa id_token baru -> dikosongkan (fallback access token)
        let mut nt2 = sample_tokens();
        nt2.id_token = None;
        let out2 = apply_refresh(&old, &nt2, now_ms());
        assert_eq!(out2["idToken"], "");
    }

    #[test]
    fn error_mapping_pending_vs_fatal() {
        assert!(matches!(classify_oauth_error("authorization_pending"), PollOutcome::Pending(_)));
        assert!(matches!(classify_oauth_error("slow_down"), PollOutcome::Pending(_)));
        assert!(matches!(classify_oauth_error("expired_token"), PollOutcome::Fatal(_)));
        assert!(matches!(classify_oauth_error("access_denied"), PollOutcome::Fatal(_)));
        assert!(matches!(classify_oauth_error("invalid_grant"), PollOutcome::Fatal(_)));
        assert!(matches!(classify_oauth_error("server_error"), PollOutcome::Fatal(_)));
    }

    #[test]
    fn strict_body_and_masking() {
        let mut b = json!({"model":"x","thinking":{"type":"enabled"},"reasoning":{},"client_metadata":{"a":1},"reasoning_effort":"high","messages":[]});
        strip_strict_fields(&mut b);
        assert!(b.get("thinking").is_none() && b.get("reasoning").is_none() && b.get("client_metadata").is_none());
        assert_eq!(b["reasoning_effort"], "high");
        assert_eq!(mask_token("abcdefgh12345678"), "abcd…5678");
        assert_eq!(mask_token("short"), "****");
    }

    #[test]
    fn shape_body_seat_and_strict() {
        let mut b = json!({
            "model":"mistral-large-latest",
            "thinking":{"type":"enabled"}, "client_metadata":{"x":1}, "stream_options":{"include_usage":true},
            "store":false, "prompt_cache_key":"k",
            "messages":[{"role":"user","content":"hi","reasoning_content":"old"}],
            "temperature":0
        });
        shape_mistral_body(&mut b);
        assert!(b.get("thinking").is_none() && b.get("client_metadata").is_none());
        assert!(b.get("stream_options").is_none() && b.get("store").is_none() && b.get("prompt_cache_key").is_none());
        assert!(b["messages"][0].get("reasoning_content").is_none());
        assert_eq!(b["metadata"]["client_name"], "vibe_client");
        assert_eq!(b["metadata"]["call_source"], "vibe_code");
        assert_eq!(b["metadata"]["call_type"], "main_call");
        assert!(b["metadata"]["message_id"].as_str().unwrap().starts_with("user-turn-"));
        assert_eq!(b["top_p"], 1);
        // header seat attribution ikut build_headers
        let t = sample_tokens();
        let d = map_tokens(&t, "o", "w", now_ms());
        let h = build_headers(&d);
        assert!(h.iter().any(|(k, v)| k == "user-agent" && v.contains("Mistral-Vibe/")));
        assert!(h.iter().any(|(k, _)| k == "x-affinity"));
    }

    #[test]
    fn normalize_typed_parts() {
        let mut resp = json!({"choices":[{"message":{"role":"assistant","content":[
            {"type":"thinking","thinking":[{"type":"text","text":"hmm "}],"closed":true},
            {"type":"text","text":"hello"}
        ]}}]});
        normalize_openai_response(&mut resp);
        assert_eq!(resp["choices"][0]["message"]["content"], "hello");
        assert_eq!(resp["choices"][0]["message"]["reasoning_content"], "hmm ");
        let chunk = json!({"choices":[{"delta":{"content":[{"type":"text","text":"hi"}]},"finish_reason":null}]});
        let out = transform_stream_chunk(&chunk);
        assert_eq!(out["choices"][0]["delta"]["content"], "hi");
    }

    #[test]
    fn pkce_rfc7636_vector_and_auth_url() {
        // RFC 7636 Appendix B
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let url = build_authorization_url("CHALLENGE", "STATE", "NONCE");
        assert!(url.starts_with("https://auth.mistral.ai/oauth2/auth?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("code_challenge=CHALLENGE"));
        assert!(url.contains("state=STATE") && url.contains("nonce=NONCE"));
        assert!(url.contains("audience=https%3A%2F%2Fapi.mistral.ai"));
        assert!(url.contains("scope=openid%20offline_access%20email%20profile"));
    }

    #[test]
    fn exchange_form_and_nonce_validation() {
        let f = exchange_form("CODE1", "VERIFIER1");
        assert!(f.iter().any(|(k, v)| k == "grant_type" && v == "authorization_code"));
        assert!(f.iter().any(|(k, v)| k == "code" && v == "CODE1"));
        assert!(f.iter().any(|(k, v)| k == "code_verifier" && v == "VERIFIER1"));
        assert!(f.iter().any(|(k, v)| k == "redirect_uri" && v == REDIRECT_URI));
        // JWT payload: {"iss":"https://auth.mistral.ai","aud":"<client>","nonce":"N1","sub":"s1"}
        let payload = B64URL.encode(format!(r#"{{"iss":"https://auth.mistral.ai","aud":"{CLIENT_ID}","nonce":"N1","sub":"s1"}}"#));
        let mut t = sample_tokens();
        t.id_token = Some(format!("eyJhbGciOiJub25lIn0.{payload}.sig"));
        assert!(validate_id_token(&t, "N1").is_ok());
        assert!(validate_id_token(&t, "WRONG").is_err());
    }

    #[test]
    fn encryption_roundtrip() {
        let key = derive_key("unit-test-passphrase");
        let t = sample_tokens();
        let plain = map_tokens(&t, "org-1", "ws-1", now_ms());
        let enc = encrypt_fields_with(&plain, &key);
        assert!(enc["accessToken"].as_str().unwrap().starts_with(ENC_PREFIX));
        assert!(enc["idToken"].as_str().unwrap().starts_with(ENC_PREFIX));
        assert_eq!(enc["providerSpecificData"]["organizationId"], "org-1"); // tenant tetap plaintext (bukan rahasia)
        let dec = decrypt_fields_with(&enc, &key);
        assert_eq!(dec["accessToken"], "at-123456789");
        assert_eq!(dec["idToken"], t.id_token.clone().unwrap());
        let masked = mask_data(&dec);
        assert_eq!(masked["accessToken"], "at-1…6789");
    }
}
