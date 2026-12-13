use crate::chat::AppState;
use crate::db::{new_id, now_iso};
use crate::registry;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

type H = Hmac<Sha256>;

fn secret() -> String {
    std::env::var("JWT_SECRET").unwrap_or_else(|_| "9router-rust-change-me".into())
}

pub fn sign(payload: &str) -> String {
    let mut mac = H::new_from_slice(secret().as_bytes()).expect("hmac key");
    mac.update(payload.as_bytes());
    hex(&mac.finalize().into_bytes())
}

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

pub fn make_token() -> String {
    let exp = (chrono::Utc::now().timestamp() + 7 * 86400).to_string();
    let sig = sign(&exp);
    format!("{exp}.{sig}")
}

pub fn check_token(tok: &str) -> bool {
    if std::env::var("DASHBOARD_NO_AUTH").map(|v| v == "1").unwrap_or(false) { return true; }
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 2 { return false; }
    let exp: i64 = parts[0].parse().unwrap_or(0);
    if exp < chrono::Utc::now().timestamp() { return false; }
    sign(parts[0]) == parts[1]
}

pub fn authed(headers: &HeaderMap) -> bool {
    if std::env::var("DASHBOARD_NO_AUTH").map(|v| v == "1").unwrap_or(false) { return true; }
    let tok = headers.get("authorization").and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ")).map(|s| s.trim().to_string())
        .or_else(|| headers.get("x-dashboard-token").and_then(|v| v.to_str().ok()).map(|s| s.to_string()))
        .unwrap_or_default();
    check_token(&tok)
}

fn deny() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized: login dulu"}))).into_response()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    // perbandingan konstan-waktu sederhana (termasuk perbedaan panjang)
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

pub async fn login(State(s): State<AppState>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let pw = body["password"].as_str().unwrap_or("");
    let expected = std::env::var("INITIAL_PASSWORD").unwrap_or_else(|_| "123456".into());
    let ip = crate::chat::client_ip(&headers, Some(peer.ip().to_string())).unwrap_or_else(|| "unknown".into());
    let now = crate::mistral::now_ms();
    const WINDOW_MS: i64 = 300_000;
    const MAX_FAILS: usize = 20;
    {
        let mut map = s.login_attempts.lock().unwrap_or_else(|e| e.into_inner());
        let q = map.entry(ip.clone()).or_default();
        while q.front().map(|x| now - *x > WINDOW_MS).unwrap_or(false) { q.pop_front(); }
        if q.len() >= MAX_FAILS {
            return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "Terlalu banyak percobaan login — coba lagi dalam beberapa menit"}))).into_response();
        }
    }
    if ct_eq(pw.as_bytes(), expected.as_bytes()) && !pw.is_empty() {
        s.login_attempts.lock().unwrap_or_else(|e| e.into_inner()).remove(&ip);
        (StatusCode::OK, Json(json!({"token": make_token()}))).into_response()
    } else {
        s.login_attempts.lock().unwrap_or_else(|e| e.into_inner()).entry(ip).or_default().push_back(now);
        (StatusCode::UNAUTHORIZED, Json(json!({"error": "password salah"}))).into_response()
    }
}

pub async fn list_providers(headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"providers": registry::all_providers()}))).into_response()
}

pub async fn list_connections(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let mut conns = s.db.list_connections(None);
    for c in &mut conns {
        // kredensial tidak pernah dikembalikan mentah ke dashboard (mask 4+4)
        let plain = crate::mistral::decrypt_data(&c["data"]);
        c["data"] = crate::mistral::mask_data(&plain);
    }
    (StatusCode::OK, Json(json!({"connections": conns}))).into_response()
}

fn masked_conn(s: &AppState, id: &str) -> Value {
    match s.db.get_connection(id) {
        Some(mut c) => {
            let plain = crate::mistral::decrypt_data(&c["data"]);
            c["data"] = crate::mistral::mask_data(&plain);
            c
        }
        None => json!({}),
    }
}

/// Buat/update koneksi mistral-oauth dari token segar (dipakai device poll & auth-code).
/// Dedupe per organisasi: koneksi dengan org yang sama diperbarui, bukan diduplikasi.
async fn create_mistral_connection(s: &AppState, tokens: crate::mistral::Tokens, name: Option<String>) -> Result<Value, String> {
    // tenant discovery best-effort: gagal -> kosong, login tetap sukses
    let (org, ws) = crate::mistral::discover_tenant(&s.client, &tokens).await;
    let data_plain = crate::mistral::map_tokens(&tokens, &org, &ws, crate::mistral::now_ms());
    let email = data_plain["providerSpecificData"]["email"].as_str().unwrap_or("").to_string();
    let name = name.filter(|x| !x.is_empty())
        .unwrap_or_else(|| if !email.is_empty() { email.clone() } else { "Mistral Vibe".to_string() });
    let mut id = new_id();
    for existing in s.db.list_connections(Some(crate::mistral::PROVIDER_ID)) {
        let psd = existing["data"]["providerSpecificData"].clone();
        if !org.is_empty() && psd["organizationId"].as_str() == Some(org.as_str()) {
            id = existing["id"].as_str().unwrap_or("").to_string();
            break;
        }
    }
    let conn = json!({
        "provider": crate::mistral::PROVIDER_ID,
        "authType": "oauth",
        "name": name,
        "email": if email.is_empty() { Value::Null } else { json!(email) },
        "priority": 0,
        "isActive": 1,
        "data": crate::mistral::encrypt_data(&data_plain),
    });
    s.db.upsert_connection(&id, &conn).map_err(|e| e.to_string())?;
    Ok(masked_conn(s, &id))
}

async fn exchange_and_connect(s: &AppState, code: &str, state: &str, name: Option<String>) -> Result<Value, String> {
    let session = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(state)
        .ok_or_else(|| "state PKCE tidak dikenal / sudah dipakai / kedaluwarsa — klik Connect lagi".to_string())?;
    if crate::mistral::now_ms() - session.created_ms > 10 * 60 * 1000 {
        return Err("sesi PKCE kedaluwarsa (10 menit) — klik Connect lagi".into());
    }
    let tokens = crate::mistral::exchange_code_http(&s.client, code, &session.verifier).await?;
    crate::mistral::validate_id_token(&tokens, &session.nonce)?;
    create_mistral_connection(s, tokens, name).await
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16) { out.push(n); i += 3; continue; }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// GET /api/oauth/mistral/auth-url — mulai OIDC Authorization Code + PKCE (flow utama).
pub async fn mistral_auth_url(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let verifier = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let state = uuid::Uuid::new_v4().simple().to_string();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    {
        let mut map = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::mistral::now_ms();
        map.retain(|_, v| now - v.created_ms <= 10 * 60 * 1000);
        map.insert(state.clone(), crate::mistral::PkceSession { verifier: verifier.clone(), nonce: nonce.clone(), created_ms: now });
    }
    let challenge = crate::mistral::pkce_challenge(&verifier);
    let url = crate::mistral::build_authorization_url(&challenge, &state, &nonce);
    (StatusCode::OK, Json(json!({
        "url": url, "authorization_url": url,
        "redirect_uri": crate::mistral::REDIRECT_URI,
        "expires_in": 600,
    }))).into_response()
}

/// GET callback (listener 8766 / route dashboard): terima code+state, tukar token, tampilkan halaman hasil.
pub async fn mistral_callback(State(s): State<AppState>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    let html = |ok: bool, msg: &str| {
        let color = if ok { "#3fb950" } else { "#f85149" };
        axum::response::Html(format!("<!doctype html><meta charset=utf-8><title>Mistral OIDC</title><body style='font-family:system-ui;background:#101418;color:#e6edf3;padding:40px'><h2 style='color:{color}'>{msg}</h2><p>Silakan kembali ke dashboard 9router di tab semula.</p></body>"))
    };
    if let Some(err) = q.get("error") {
        return (StatusCode::BAD_REQUEST, html(false, &format!("Login Mistral gagal: {err}"))).into_response();
    }
    let (Some(code), Some(state)) = (q.get("code"), q.get("state")) else {
        return (StatusCode::BAD_REQUEST, html(false, "Parameter code/state hilang pada callback.")).into_response();
    };
    match exchange_and_connect(&s, code, state, None).await {
        Ok(_) => (StatusCode::OK, html(true, "Mistral Vibe terhubung (OIDC).")).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, html(false, &format!("Gagal menyelesaikan login: {e}"))).into_response(),
    }
}

/// POST /api/oauth/mistral/exchange {callbackUrl|code, state?, name?}
/// Fallback tanpa tunnel: user menempel URL callback penuh dari address bar browser.
pub async fn mistral_exchange_paste(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let mut code = body["code"].as_str().unwrap_or("").to_string();
    let mut state = body["state"].as_str().unwrap_or("").to_string();
    if let Some(url) = body["callbackUrl"].as_str().or_else(|| body["callback_url"].as_str()) {
        if let Some(qs) = url.split('?').nth(1) {
            for pair in qs.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k { "code" => code = pct_decode(v), "state" => state = pct_decode(v), _ => {} }
                }
            }
        }
    }
    if code.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"code kosong (tempel URL callback penuh)"}))).into_response();
    }
    if state.is_empty() {
        let sessions = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.len() == 1 {
            state = sessions.keys().next().cloned().unwrap_or_default();
        } else {
            return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"state tidak ada di callbackUrl dan sesi PKCE tidak unik"}))).into_response();
        }
    }
    let name = body["name"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string());
    match exchange_and_connect(&s, &code, &state, name).await {
        Ok(conn) => (StatusCode::OK, Json(json!({"status":"ok","connection": conn}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response(),
    }
}

/// GET /api/oauth/mistral/device-code — mulai OIDC Device Code flow (RFC 8628).
pub async fn mistral_device_code(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    match crate::mistral::request_device_code(&s.client).await {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({"error": e}))).into_response(),
    }
}

/// POST /api/oauth/mistral/poll {deviceCode, name?}
/// pending (authorization_pending/slow_down) -> 202; fatal -> 400; sukses -> koneksi dibuat.
pub async fn mistral_poll(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let device_code = body["deviceCode"].as_str().or_else(|| body["device_code"].as_str()).unwrap_or("").to_string();
    if device_code.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"deviceCode wajib"}))).into_response();
    }
    match crate::mistral::poll_token(&s.client, &device_code).await {
        crate::mistral::PollOutcome::Pending(why) => {
            (StatusCode::ACCEPTED, Json(json!({"status":"pending","error":why}))).into_response()
        }
        crate::mistral::PollOutcome::Fatal(e) => {
            (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":e}))).into_response()
        }
        crate::mistral::PollOutcome::Success(tokens) => {
            let name = body["name"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string());
            match create_mistral_connection(&s, tokens, name).await {
                Ok(conn) => (StatusCode::OK, Json(json!({"status":"ok","connection": conn}))).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"status":"fatal","error": e}))).into_response(),
            }
        }
    }
}

/// POST /api/connections/{id}/mistral/refresh — paksa refresh sekarang (atau tandai perlu re-login).
pub async fn mistral_refresh_conn(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let conn = match s.db.get_connection(&id) {
        Some(c) => c,
        None => return (StatusCode::NOT_FOUND, Json(json!({"error":"koneksi tidak ditemukan"}))).into_response(),
    };
    if conn["provider"] != crate::mistral::PROVIDER_ID {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":"bukan koneksi mistral-oauth"}))).into_response();
    }
    match crate::mistral::ensure_fresh(&s.db, &s.client, &conn, true).await {
        Ok(_) => (StatusCode::OK, Json(json!({"status":"ok","connection": masked_conn(&s, &id)}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response(),
    }
}

pub async fn create_connection(State(s): State<AppState>, headers: HeaderMap, Json(mut body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    if body["provider"].as_str().unwrap_or("").is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":"provider wajib"}))).into_response();
    }
    let id = body["id"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string()).unwrap_or_else(new_id);
    body["id"] = json!(id);
    if body["data"].is_null() { body["data"] = json!({}); }
    body["data"] = crate::mistral::encrypt_data(&body["data"]);
    match s.db.upsert_connection(&id, &body) {
        Ok(v) => (StatusCode::OK, Json(json!({"connection": v}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn delete_connection(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let _ = s.db.delete_connection(&id);
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

pub async fn list_nodes(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let mut nodes = s.db.list_nodes();
    for n in &mut nodes {
        let plain = crate::mistral::decrypt_data(&n["data"]);
        n["data"] = crate::mistral::mask_data(&plain);
    }
    (StatusCode::OK, Json(json!({"nodes": nodes}))).into_response()
}

pub async fn create_node(State(s): State<AppState>, headers: HeaderMap, Json(mut body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    // id node adalah prefix provider (mis. "jerouter") — buat slug dari nama bila kosong
    let raw = body["id"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string())
        .or_else(|| body["name"].as_str().map(|n| {
            n.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).collect::<String>().trim_matches('-').to_string()
        })).unwrap_or_else(new_id);
    body["id"] = json!(raw);
    if body["type"].is_null() { body["type"] = json!("custom"); }
    if body["data"].is_object() { body["data"] = crate::mistral::encrypt_data(&body["data"]); }
    match s.db.upsert_node(&raw, &body) {
        Ok(v) => (StatusCode::OK, Json(json!({"node": v}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn delete_node(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let _ = s.db.delete_node(&id);
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

pub async fn list_combos(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"combos": s.db.list_combos()}))).into_response()
}

pub async fn create_combo(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    if body["name"].as_str().unwrap_or("").is_empty() || body["models"].as_array().map(|a| a.is_empty()).unwrap_or(true) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":"name dan models wajib"}))).into_response();
    }
    match s.db.upsert_combo(&body) {
        Ok(v) => (StatusCode::OK, Json(json!({"combo": v}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn delete_combo(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let _ = s.db.delete_combo(&id);
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

pub async fn list_api_keys(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"apiKeys": s.db.list_api_keys()}))).into_response()
}

pub async fn create_api_key(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let name = body["name"].as_str().unwrap_or("default");
    match s.db.create_api_key(name) {
        Ok(mut v) => {
            // limits/quota awal bila dikirim
            if !body["limits"].is_null() || !body["quota"].is_null() {
                let upd = json!({"limits": body["limits"].to_string(), "quota": body["quota"].to_string()});
                if let Ok(Some(nv)) = s.db.update_api_key(v["id"].as_str().unwrap_or(""), &upd) { v = nv; }
            }
            (StatusCode::OK, Json(json!({"apiKey": v}))).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn update_api_key(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    // limits/quota bisa object -> simpan sebagai string JSON
    let mut b = body.clone();
    if b["limits"].is_object() { b["limits"] = json!(b["limits"].to_string()); }
    if b["quota"].is_object() { b["quota"] = json!(b["quota"].to_string()); }
    match s.db.update_api_key(&id, &b) {
        Ok(Some(v)) => (StatusCode::OK, Json(json!({"apiKey": v}))).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({"error":"tidak ditemukan"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn delete_api_key(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let _ = s.db.delete_api_key(&id);
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

pub async fn list_injections(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"injections": s.db.list_injections()}))).into_response()
}

pub async fn create_injection(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    match s.db.upsert_injection(&body) {
        Ok(v) => (StatusCode::OK, Json(json!({"injection": v, "createdAt": now_iso()}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn delete_injection(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let _ = s.db.delete_injection(&id);
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

pub async fn get_settings(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"settings": s.db.get_settings()}))).into_response()
}

pub async fn put_settings(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let v = if body["settings"].is_object() { body["settings"].clone() } else { body };
    let _ = s.db.put_settings(&v);
    s.combo_rr.lock().unwrap_or_else(|e| e.into_inner()).clear();
    s.combo_sticky.lock().unwrap_or_else(|e| e.into_inner()).clear();
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

pub async fn usage(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let mut out = s.db.usage_summary();
    out["recent"] = json!(s.db.recent_usage(50));
    out["byProvider"] = json!(s.db.usage_by_provider());
    out["byIp"] = json!(s.db.usage_by_ip());
    (StatusCode::OK, Json(out)).into_response()
}

pub async fn test_connection(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let provider = body["provider"].as_str().unwrap_or("").to_string();
    if provider == crate::codex::PROVIDER_ID {
        // Test Codex: GET /backend-api/codex/models dengan Bearer access_token (+account header)
        let conn = body["connectionId"].as_str()
            .and_then(|id| s.db.get_connection(id))
            .or_else(|| s.db.active_connections(&provider).into_iter().next());
        let conn = match conn {
            Some(c) => c,
            None => return (StatusCode::BAD_REQUEST, Json(json!({"ok":false,"error":"tidak ada koneksi codex aktif"}))).into_response(),
        };
        let conn = match crate::codex::ensure_fresh(&s.db, &s.client, &conn, false).await {
            Ok(c) => c,
            Err(e) => return (StatusCode::OK, Json(json!({"ok":false,"error":e}))).into_response(),
        };
        let mut rb = s.client.get("https://chatgpt.com/backend-api/codex/models?client_version=0.167.1");
        for (k, v) in crate::codex::codex_headers(&conn, "", false) {
            if k != "content-type" { rb = rb.header(k, v); }
        }
        return match rb.send().await {
            Ok(r) => {
                let st = r.status().as_u16();
                let txt = r.text().await.unwrap_or_default();
                (StatusCode::OK, Json(json!({"ok": st < 400, "status": st, "body": crate::mistral::trunc(&txt, 1000).to_string()}))).into_response()
            }
            Err(e) => (StatusCode::OK, Json(json!({"ok":false,"error":e.to_string()}))).into_response(),
        };
    }
    if provider == crate::anthropic::PROVIDER_ID {
        // Test Anthropic OAuth: GET profile dengan Bearer + header oauth
        let conn = body["connectionId"].as_str()
            .and_then(|id| s.db.get_connection(id))
            .or_else(|| s.db.active_connections(&provider).into_iter().next());
        let conn = match conn {
            Some(c) => c,
            None => return (StatusCode::BAD_REQUEST, Json(json!({"ok":false,"error":"tidak ada koneksi claude aktif"}))).into_response(),
        };
        let conn = match crate::anthropic::ensure_fresh(&s.db, &s.client, &conn, false).await {
            Ok(c) => c,
            Err(e) => return (StatusCode::OK, Json(json!({"ok":false,"error":e}))).into_response(),
        };
        let plain = crate::mistral::decrypt_data(&conn["data"]);
        let mut rb = s.client.get(crate::anthropic::PROFILE_URL)
            .bearer_auth(plain["accessToken"].as_str().unwrap_or(""));
        for (k, v) in crate::anthropic::oauth_headers() { rb = rb.header(k, v); }
        return match rb.send().await {
            Ok(r) => {
                let st = r.status().as_u16();
                let txt = r.text().await.unwrap_or_default();
                (StatusCode::OK, Json(json!({"ok": st < 400, "status": st, "body": crate::mistral::trunc(&txt, 1000).to_string()}))).into_response()
            }
            Err(e) => (StatusCode::OK, Json(json!({"ok":false,"error":e.to_string()}))).into_response(),
        };
    }
    if provider == crate::mimo::PROVIDER_ID {
        // MiMo free: bootstrap JWT adalah sinyal konektivitasnya
        return match crate::mimo::ensure_jwt(&s.client).await {
            Ok(jwt) => (StatusCode::OK, Json(json!({"ok": true, "status": 200, "body": format!("bootstrap jwt ok (len {})", jwt.len())}))).into_response(),
            Err(e) => (StatusCode::OK, Json(json!({"ok": false, "error": e}))).into_response(),
        };
    }
    if provider == crate::devin::PROVIDER_ID {
        // Devin: binary `devin` terpasang + bisa jalan --version
        let bin = crate::devin::resolve_bin();
        return match tokio::process::Command::new(&bin).arg("--version").output().await {
            Ok(out) => {
                let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let v = if v.is_empty() { String::from_utf8_lossy(&out.stderr).trim().to_string() } else { v };
                (StatusCode::OK, Json(json!({"ok": out.status.success(), "status": out.status.code(), "body": v}))).into_response()
            }
            Err(e) => (StatusCode::OK, Json(json!({"ok": false, "error": format!("binary devin tidak ditemukan ({bin}): {e}. Install: curl -fsSL https://cli.devin.ai/install.sh | bash lalu `devin auth login`")}))).into_response(),
        };
    }
    if provider == crate::opencode::PROVIDER_ID {
        // Free lane: katalog inference models dengan Bearer public
        return match s.client.get("https://opencode.ai/inference/v1/models").bearer_auth("public").send().await {
            Ok(r) => {
                let st = r.status().as_u16();
                let txt = r.text().await.unwrap_or_default();
                (StatusCode::OK, Json(json!({"ok": st < 400, "status": st, "body": crate::mistral::trunc(&txt, 1000).to_string()}))).into_response()
            }
            Err(e) => (StatusCode::OK, Json(json!({"ok":false,"error":e.to_string()}))).into_response(),
        };
    }
    if provider == crate::mistral::PROVIDER_ID {
        // Test Mistral: GET https://api.mistral.ai/v1/models dengan Bearer id_token (+refresh bila perlu)
        let conn = body["connectionId"].as_str()
            .and_then(|id| s.db.get_connection(id))
            .or_else(|| s.db.active_connections(&provider).into_iter().next());
        let conn = match conn {
            Some(c) => c,
            None => return (StatusCode::BAD_REQUEST, Json(json!({"ok":false,"error":"tidak ada koneksi mistral-oauth aktif"}))).into_response(),
        };
        let conn = match crate::mistral::ensure_fresh(&s.db, &s.client, &conn, false).await {
            Ok(c) => c,
            Err(e) => return (StatusCode::OK, Json(json!({"ok":false,"error":e}))).into_response(),
        };
        let plain = crate::mistral::decrypt_data(&conn["data"]);
        let mut rb = s.client.get(crate::mistral::MODELS_URL);
        for (k, v) in crate::mistral::build_headers(&plain) { rb = rb.header(k, v); }
        return match rb.send().await {
            Ok(r) => {
                let st = r.status().as_u16();
                let txt = r.text().await.unwrap_or_default();
                (StatusCode::OK, Json(json!({"ok": st < 400, "status": st, "body": crate::mistral::trunc(&txt, 1000).to_string()}))).into_response()
            }
            Err(e) => (StatusCode::OK, Json(json!({"ok":false,"error":e.to_string()}))).into_response(),
        };
    }
    let base_override = body["baseUrl"].as_str().unwrap_or("").to_string();
    let key = body["connectionId"].as_str()
        .and_then(|id| s.db.get_connection(id))
        .map(|c| { let d = crate::mistral::decrypt_data(&c["data"]); d["apiKey"].as_str().or_else(|| d["accessToken"].as_str()).unwrap_or("").to_string() })
        .filter(|k| !k.is_empty())
        .or_else(|| s.db.active_connections(&provider).into_iter().next()
            .map(|c| { let d = crate::mistral::decrypt_data(&c["data"]); d["apiKey"].as_str().or_else(|| d["accessToken"].as_str()).unwrap_or("").to_string() })
            .filter(|k| !k.is_empty()))
        .unwrap_or_else(|| body["data"]["apiKey"].as_str().or_else(|| body["apiKey"].as_str()).unwrap_or("").to_string());
    let base = if !base_override.is_empty() { base_override.clone() }
        else if let Some(n) = s.db.get_node(&provider) { n["data"]["baseUrl"].as_str().unwrap_or("").to_string() }
        else { registry::find_provider(&provider).and_then(|p| p["baseUrl"].as_str().map(|x| x.to_string())).unwrap_or_default() };
    if base.is_empty() { return (StatusCode::BAD_REQUEST, Json(json!({"ok":false,"error":"baseUrl kosong"}))).into_response(); }
    let fmt = registry::detect_format(&base, &provider);
    let url = registry::models_url(&base, &fmt);
    let mut rb = s.client.get(&url);
    if fmt == "claude" { rb = rb.header("x-api-key", &key).header("anthropic-version", "2023-06-01"); }
    else if fmt == "gemini" { if !key.is_empty() { rb = rb.header("x-goog-api-key", &key); } }
    else if !key.is_empty() { rb = rb.bearer_auth(&key); }
    match rb.send().await {
        Ok(r) => {
            let st = r.status().as_u16();
            let txt = r.text().await.unwrap_or_default();
            (StatusCode::OK, Json(json!({"ok": st < 400, "status": st, "body": crate::mistral::trunc(&txt, 1000).to_string()}))).into_response()
        }
        Err(e) => (StatusCode::OK, Json(json!({"ok":false,"error":e.to_string()}))).into_response(),
    }
}


/// GET /api/models — katalog model (auth dashboard), cermin /v1/models tanpa API key klien.
pub async fn list_models_dashboard(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let models = crate::chat::collect_models(&s).await;
    (StatusCode::OK, Json(json!({"models": models}))).into_response()
}

/// POST /api/test-chat — playground: jalankan satu chat completion sebagai dashboard.
pub async fn test_chat(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    if body["model"].as_str().unwrap_or("").is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "model wajib dipilih"}}))).into_response();
    }
    if body["messages"].as_array().map(|a| a.is_empty()).unwrap_or(true) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "messages kosong"}}))).into_response();
    }
    crate::chat::run_test_chat(s, body).await
}

/// GET /api/model-overrides
pub async fn list_model_overrides(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"overrides": s.db.list_model_overrides()}))).into_response()
}

/// PUT /api/model-overrides {model, contextWindow?, maxOutput?, capabilities?}
pub async fn put_model_override(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let model = body["model"].as_str().unwrap_or("").trim().to_string();
    if model.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "model wajib"}))).into_response();
    }
    let mut data = json!({});
    if let Some(v) = body["contextWindow"].as_i64().filter(|x| *x > 0) { data["contextWindow"] = json!(v); }
    if let Some(v) = body["maxOutput"].as_i64().filter(|x| *x > 0) { data["maxOutput"] = json!(v); }
    if let Some(c) = body.get("capabilities") { data["capabilities"] = c.clone(); }
    match s.db.upsert_model_override(&model, &data) {
        Ok(_) => (StatusCode::OK, Json(json!({"ok": true, "model": model, "data": data}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

/// DELETE /api/model-overrides?model=<id>
pub async fn delete_model_override(State(s): State<AppState>, headers: HeaderMap, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    if !authed(&headers) { return deny(); }
    let model = q.get("model").map(|x| x.as_str()).unwrap_or("");
    if model.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "param model wajib"}))).into_response();
    }
    let _ = s.db.delete_model_override(model);
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

/// GET /api/backup — ekspor penuh (pemilik dashboard saja; memuat kredensial tersimpan).
pub async fn export_backup(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(s.db.export_backup())).into_response()
}

/// POST /api/backup/import — impor backup (upsert; API key hanya ditambah bila belum ada).
pub async fn import_backup(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let data = if body.get("backup").map(|v| v.is_object()).unwrap_or(false) { body["backup"].clone() } else { body.clone() };
    match s.db.import_backup(&data) {
        Ok(counts) => (StatusCode::OK, Json(json!({"ok": true, "imported": counts}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

/// GET /api/prompt-templates — template bawaan (mekanisme port dari upstream;
/// isi template jailbreak upstream TIDAK disalin — diganti template netral).
pub async fn prompt_templates(headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let templates = json!([
        {"id":"tpl-coding-assistant","name":"Asisten Coding Singkat","mode":"system","position":"prepend","builtin":true,
         "content":"Kamu asisten coding yang praktis. Jawab ringkas dan langsung ke solusi, berikan kode lengkap yang bisa dijalankan, jelaskan poin penting dalam bullet singkat, tanpa basa-basi."},
        {"id":"tpl-explainer","name":"Penjelasan Sederhana","mode":"system","position":"prepend","builtin":true,
         "content":"Jelaskan dengan bahasa sederhana dan contoh sehari-hari. Pecah penjelasan jadi langkah kecil. Hindari jargon tanpa penjelasan."},
        {"id":"tpl-translator","name":"Penerjemah Setia","mode":"system","position":"prepend","builtin":true,
         "content":"Terjemahkan teks pengguna secara setia dan natural. Pertahankan format, nama, dan istilah teknis. Hanya kembalikan hasil terjemahan."},
        {"id":"tpl-summarizer","name":"Perangkum Artikel","mode":"system","position":"append","builtin":true,
         "content":"Ringkas teks menjadi poin-poin penting dalam Bahasa Indonesia. Dahulukan fakta utama, angka, dan kesimpulan. Maksimal 10 bullet."},
        {"id":"tpl-chat-starter","name":"Pembuka Percakapan Ramah","mode":"chat","position":"prepend","builtin":true,
         "turns":[{"role":"user","content":"Halo, aku lagi belajar."},{"role":"assistant","content":"Halo juga! Senang membantu. Kamu mau belajar apa hari ini?"}]},
    ]);
    (StatusCode::OK, Json(json!({"templates": templates}))).into_response()
}


/// GET /api/proxy-pools
pub async fn list_pools(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"pools": s.db.list_pools()}))).into_response()
}

/// POST /api/proxy-pools {name?, url, isActive?}
pub async fn create_pool(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    if body["url"].as_str().unwrap_or("").is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "url proxy wajib"}))).into_response();
    }
    match s.db.upsert_pool(&body) {
        Ok(v) => (StatusCode::OK, Json(json!({"pool": v}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

/// DELETE /api/proxy-pools/{id}
pub async fn delete_pool(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let _ = s.db.delete_pool(&id);
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

/// POST /api/proxy-pools/{id}/test — GET https://example.com lewat proxy tsb.
pub async fn test_pool(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let pool = match s.db.get_pool(&id) {
        Some(p) => p,
        None => return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "error": "pool tidak ditemukan"}))).into_response(),
    };
    let url = pool["url"].as_str().unwrap_or("").to_string();
    let client = match reqwest::Proxy::all(&url).ok().map(|px| reqwest::Client::builder().proxy(px).timeout(std::time::Duration::from_secs(30)).build()) {
        Some(Ok(c)) => c,
        _ => return (StatusCode::OK, Json(json!({"ok": false, "error": "URL proxy tidak valid"}))).into_response(),
    };
    match client.get("https://example.com").send().await {
        Ok(r) => (StatusCode::OK, Json(json!({"ok": r.status().is_success(), "status": r.status().as_u16()}))).into_response(),
        Err(e) => (StatusCode::OK, Json(json!({"ok": false, "error": e.to_string()}))).into_response(),
    }
}

/// GET /api/spam-ranking — IP pemanggil tersering dari usageHistory.
pub async fn spam_ranking(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let settings = s.db.get_settings();
    (StatusCode::OK, Json(json!({"ranking": s.db.usage_by_ip(), "blockedIps": settings["blockedIps"].as_array().cloned().unwrap_or_default()}))).into_response()
}

/// POST /api/blocked-ips {ip, blocked: bool} — blokir/buka IP di endpoint /v1 (login dashboard tidak terpengaruh).
pub async fn set_blocked_ip(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let ip = body["ip"].as_str().unwrap_or("").trim().to_string();
    if ip.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "ip wajib"}))).into_response();
    }
    let blocked = body["blocked"].as_bool().unwrap_or(true);
    let mut settings = s.db.get_settings();
    let mut list: Vec<Value> = settings["blockedIps"].as_array().cloned().unwrap_or_default();
    list.retain(|v| v.as_str() != Some(ip.as_str()));
    if blocked { list.push(json!(ip)); }
    settings["blockedIps"] = json!(list);
    match s.db.put_settings(&settings) {
        Ok(_) => (StatusCode::OK, Json(json!({"ok": true, "blockedIps": list}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

// ---------- OpenAI Codex OAuth (authorization_code + PKCE, port 1455) ----------

async fn create_codex_connection(s: &AppState, tokens: crate::codex::Tokens, name: Option<String>) -> Result<Value, String> {
    let (data_plain, email) = crate::codex::map_tokens(&tokens, crate::mistral::now_ms());
    let account_id = data_plain["providerSpecificData"]["chatgptAccountId"].as_str().unwrap_or("").to_string();
    let name = name.filter(|x| !x.is_empty())
        .unwrap_or_else(|| if !email.is_empty() { email.clone() } else { "OpenAI Codex".to_string() });
    let mut id = new_id();
    for existing in s.db.list_connections(Some(crate::codex::PROVIDER_ID)) {
        let plain = crate::mistral::decrypt_data(&existing["data"]);
        let same_account = !account_id.is_empty() && plain["providerSpecificData"]["chatgptAccountId"].as_str() == Some(account_id.as_str());
        let same_email = !email.is_empty() && existing["email"].as_str() == Some(email.as_str());
        if same_account || same_email {
            id = existing["id"].as_str().unwrap_or("").to_string();
            break;
        }
    }
    let conn = json!({
        "provider": crate::codex::PROVIDER_ID,
        "authType": "oauth",
        "name": name,
        "email": if email.is_empty() { Value::Null } else { json!(email) },
        "priority": 0,
        "isActive": 1,
        "data": crate::mistral::encrypt_data(&data_plain),
    });
    s.db.upsert_connection(&id, &conn).map_err(|e| e.to_string())?;
    Ok(masked_conn(s, &id))
}

async fn exchange_and_connect_codex(s: &AppState, code: &str, state: &str, name: Option<String>) -> Result<Value, String> {
    let session = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(state)
        .ok_or_else(|| "state PKCE tidak dikenal / sudah dipakai / kedaluwarsa — klik Connect lagi".to_string())?;
    if crate::mistral::now_ms() - session.created_ms > 10 * 60 * 1000 {
        return Err("sesi PKCE kedaluwarsa (10 menit) — klik Connect lagi".into());
    }
    let tokens = crate::codex::exchange_code_http(&s.client, code, &session.verifier).await?;
    create_codex_connection(s, tokens, name).await
}

/// GET /api/oauth/codex/auth-url — mulai OIDC Codex (auth-code + PKCE).
pub async fn codex_auth_url(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let verifier = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let state = uuid::Uuid::new_v4().simple().to_string();
    {
        let mut map = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::mistral::now_ms();
        map.retain(|_, v| now - v.created_ms <= 10 * 60 * 1000);
        map.insert(state.clone(), crate::mistral::PkceSession { verifier: verifier.clone(), nonce: state.clone(), created_ms: now });
    }
    let challenge = crate::mistral::pkce_challenge(&verifier);
    let url = crate::codex::build_authorization_url(&state, &challenge);
    (StatusCode::OK, Json(json!({
        "url": url, "authorization_url": url,
        "redirect_uri": crate::codex::REDIRECT_URI,
        "expires_in": 600,
    }))).into_response()
}

/// GET callback Codex (listener 1455 /auth/callback): tukar code, tampilkan halaman hasil.
pub async fn codex_callback(State(s): State<AppState>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    let html = |ok: bool, msg: &str| {
        let color = if ok { "#3fb950" } else { "#f85149" };
        axum::response::Html(format!("<!doctype html><meta charset=utf-8><title>Codex OIDC</title><body style='font-family:system-ui;background:#101418;color:#e6edf3;padding:40px'><h2 style='color:{color}'>{msg}</h2><p>Silakan kembali ke dashboard 9router di tab semula.</p></body>"))
    };
    if let Some(err) = q.get("error") {
        return (StatusCode::BAD_REQUEST, html(false, &format!("Login Codex gagal: {err}"))).into_response();
    }
    let (Some(code), Some(state)) = (q.get("code"), q.get("state")) else {
        return (StatusCode::BAD_REQUEST, html(false, "Parameter code/state hilang pada callback.")).into_response();
    };
    match exchange_and_connect_codex(&s, code, state, None).await {
        Ok(_) => (StatusCode::OK, html(true, "OpenAI Codex terhubung (OIDC).")).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, html(false, &format!("Gagal menyelesaikan login: {e}"))).into_response(),
    }
}

/// POST /api/oauth/codex/exchange {callbackUrl|code, state?, name?} — fallback paste-callback (tanpa tunnel).
pub async fn codex_exchange_paste(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let mut code = body["code"].as_str().unwrap_or("").to_string();
    let mut state = body["state"].as_str().unwrap_or("").to_string();
    if let Some(url) = body["callbackUrl"].as_str().or_else(|| body["callback_url"].as_str()) {
        if let Some(qs) = url.split('?').nth(1) {
            for pair in qs.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k { "code" => code = pct_decode(v), "state" => state = pct_decode(v), _ => {} }
                }
            }
        }
    }
    if code.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"code kosong (tempel URL callback penuh)"}))).into_response();
    }
    if state.is_empty() {
        let sessions = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.len() == 1 {
            state = sessions.keys().next().cloned().unwrap_or_default();
        } else {
            return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"state tidak ada di callbackUrl"}))).into_response();
        }
    }
    let name = body["name"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string());
    match exchange_and_connect_codex(&s, &code, &state, name).await {
        Ok(conn) => (StatusCode::OK, Json(json!({"status":"ok","connection": conn}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response(),
    }
}

/// POST /api/connections/{id}/codex/refresh — paksa refresh token Codex sekarang.
pub async fn codex_refresh_conn(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let conn = match s.db.get_connection(&id) {
        Some(c) => c,
        None => return (StatusCode::NOT_FOUND, Json(json!({"error":"koneksi tidak ditemukan"}))).into_response(),
    };
    if conn["provider"] != crate::codex::PROVIDER_ID {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":"bukan koneksi codex"}))).into_response();
    }
    match crate::codex::ensure_fresh(&s.db, &s.client, &conn, true).await {
        Ok(_) => (StatusCode::OK, Json(json!({"status":"ok","connection": masked_conn(&s, &id)}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response(),
    }
}

// ---------- Anthropic (Claude) OAuth (authorization_code + PKCE, port 8080) ----------

async fn create_anthropic_connection(s: &AppState, tokens: crate::anthropic::Tokens, name: Option<String>) -> Result<Value, String> {
    let data_plain = crate::anthropic::map_tokens(&tokens, crate::mistral::now_ms());
    // best-effort profil untuk nama/email tampilan
    let email = crate::anthropic::fetch_profile_email(&s.client, &tokens.access_token).await;
    let name = name.filter(|x| !x.is_empty())
        .unwrap_or_else(|| if !email.is_empty() { email.clone() } else { "Claude (OAuth)".to_string() });
    let mut id = new_id();
    if !email.is_empty() {
        for existing in s.db.list_connections(Some(crate::anthropic::PROVIDER_ID)) {
            if existing["email"].as_str() == Some(email.as_str()) {
                id = existing["id"].as_str().unwrap_or("").to_string();
                break;
            }
        }
    }
    let conn = json!({
        "provider": crate::anthropic::PROVIDER_ID,
        "authType": "oauth",
        "name": name,
        "email": if email.is_empty() { Value::Null } else { json!(email) },
        "priority": 0,
        "isActive": 1,
        "data": crate::mistral::encrypt_data(&data_plain),
    });
    s.db.upsert_connection(&id, &conn).map_err(|e| e.to_string())?;
    Ok(masked_conn(s, &id))
}

async fn exchange_and_connect_anthropic(s: &AppState, code: &str, state: &str, name: Option<String>) -> Result<Value, String> {
    let session = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(state)
        .ok_or_else(|| "state PKCE tidak dikenal / sudah dipakai / kedaluwarsa — klik Connect lagi".to_string())?;
    if crate::mistral::now_ms() - session.created_ms > 10 * 60 * 1000 {
        return Err("sesi PKCE kedaluwarsa (10 menit) — klik Connect lagi".into());
    }
    let tokens = crate::anthropic::exchange_code_http(&s.client, code, state, &session.verifier).await?;
    create_anthropic_connection(s, tokens, name).await
}

/// GET /api/oauth/anthropic/auth-url — mulai OIDC Anthropic (auth-code + PKCE).
pub async fn anthropic_auth_url(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let verifier = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let state = uuid::Uuid::new_v4().simple().to_string();
    {
        let mut map = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::mistral::now_ms();
        map.retain(|_, v| now - v.created_ms <= 10 * 60 * 1000);
        map.insert(state.clone(), crate::mistral::PkceSession { verifier: verifier.clone(), nonce: state.clone(), created_ms: now });
    }
    let challenge = crate::mistral::pkce_challenge(&verifier);
    let url = crate::anthropic::build_authorization_url(&state, &challenge);
    (StatusCode::OK, Json(json!({
        "url": url, "authorization_url": url,
        "redirect_uri": crate::anthropic::REDIRECT_URI,
        "expires_in": 600,
    }))).into_response()
}

/// GET callback Anthropic (listener 8080 /callback): tukar code, tampilkan halaman hasil.
pub async fn anthropic_callback(State(s): State<AppState>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    let html = |ok: bool, msg: &str| {
        let color = if ok { "#3fb950" } else { "#f85149" };
        axum::response::Html(format!("<!doctype html><meta charset=utf-8><title>Claude OIDC</title><body style='font-family:system-ui;background:#101418;color:#e6edf3;padding:40px'><h2 style='color:{color}'>{msg}</h2><p>Silakan kembali ke dashboard 9router di tab semula.</p></body>"))
    };
    if let Some(err) = q.get("error") {
        return (StatusCode::BAD_REQUEST, html(false, &format!("Login Claude gagal: {err}"))).into_response();
    }
    let (Some(code), Some(state)) = (q.get("code"), q.get("state")) else {
        return (StatusCode::BAD_REQUEST, html(false, "Parameter code/state hilang pada callback.")).into_response();
    };
    match exchange_and_connect_anthropic(&s, code, state, None).await {
        Ok(_) => (StatusCode::OK, html(true, "Claude (Anthropic) terhubung (OIDC).")).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, html(false, &format!("Gagal menyelesaikan login: {e}"))).into_response(),
    }
}

/// POST /api/oauth/anthropic/exchange {callbackUrl|code, state?, name?} — fallback paste-callback (tanpa tunnel).
pub async fn anthropic_exchange_paste(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let mut code = body["code"].as_str().unwrap_or("").to_string();
    let mut state = body["state"].as_str().unwrap_or("").to_string();
    if let Some(url) = body["callbackUrl"].as_str().or_else(|| body["callback_url"].as_str()) {
        if let Some(qs) = url.split('?').nth(1) {
            for pair in qs.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k { "code" => code = pct_decode(v), "state" => state = pct_decode(v), _ => {} }
                }
            }
        }
    }
    if code.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"code kosong (tempel URL callback penuh)"}))).into_response();
    }
    if state.is_empty() {
        let sessions = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.len() == 1 {
            state = sessions.keys().next().cloned().unwrap_or_default();
        } else {
            return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"state tidak ada di callbackUrl"}))).into_response();
        }
    }
    let name = body["name"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string());
    match exchange_and_connect_anthropic(&s, &code, &state, name).await {
        Ok(conn) => (StatusCode::OK, Json(json!({"status":"ok","connection": conn}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response(),
    }
}

/// POST /api/connections/{id}/anthropic/refresh — paksa refresh token Claude sekarang.
pub async fn anthropic_refresh_conn(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let conn = match s.db.get_connection(&id) {
        Some(c) => c,
        None => return (StatusCode::NOT_FOUND, Json(json!({"error":"koneksi tidak ditemukan"}))).into_response(),
    };
    if conn["provider"] != crate::anthropic::PROVIDER_ID {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":"bukan koneksi claude"}))).into_response();
    }
    match crate::anthropic::ensure_fresh(&s.db, &s.client, &conn, true).await {
        Ok(_) => (StatusCode::OK, Json(json!({"status":"ok","connection": masked_conn(&s, &id)}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response(),
    }
}

// ---------- ZAI GLM OAuth (ZCode CLI polling flow, tanpa callback) ----------

/// GET /api/oauth/glm/device-code — mulai flow polling ZCode (init dengan poll token acak).
pub async fn glm_device_code(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let poll_token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let resp = s.client.post(crate::glm::CLI_INIT_URL)
        .bearer_auth(&poll_token)
        .header("Content-Type", "application/json")
        .json(&crate::glm::init_body())
        .send().await;
    let resp = match resp {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_GATEWAY, Json(json!({"error": format!("ZCode init failed: {e}")}))).into_response(),
    };
    let init_status = resp.status();
    if !init_status.is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": format!("ZCode init HTTP {}: {}", init_status, crate::mistral::trunc(&txt, 200))}))).into_response();
    }
    let payload: Value = match resp.json().await { Ok(v) => v, Err(_) => return (StatusCode::BAD_GATEWAY, Json(json!({"error":"ZCode init bad JSON"}))).into_response() };
    let data = &payload["data"];
    let flow_id = data["flow_id"].as_str().unwrap_or("").to_string();
    let authorize_url = data["authorize_url"].as_str().unwrap_or("").to_string();
    if flow_id.is_empty() || authorize_url.is_empty() {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": payload["msg"].as_str().unwrap_or("ZCode init returned no data")}))).into_response();
    }
    {
        let mut map = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::mistral::now_ms();
        map.retain(|_, v| now - v.created_ms <= 10 * 60 * 1000);
        map.insert(flow_id.clone(), crate::mistral::PkceSession { verifier: poll_token, nonce: "zai".to_string(), created_ms: now });
    }
    let expires_in = crate::glm::relative_expires_in(&data["expires_at"], crate::mistral::now_ms());
    let interval = data["poll_interval_sec"].as_i64().filter(|v| *v > 0).unwrap_or(3);
    (StatusCode::OK, Json(json!({
        "device_code": flow_id,
        "verification_uri": authorize_url,
        "verification_uri_complete": authorize_url,
        "expires_in": expires_in,
        "interval": interval,
    }))).into_response()
}

/// POST /api/oauth/glm/poll {deviceCode, name?} — pending -> 202, ready -> koneksi dibuat, fatal -> 400.
pub async fn glm_poll(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let device_code = body["deviceCode"].as_str().unwrap_or("").to_string();
    if device_code.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"deviceCode wajib"}))).into_response();
    }
    let poll_token = {
        let map = s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&device_code).map(|sess| sess.verifier.clone())
    };
    let poll_token = match poll_token {
        Some(t) => t,
        None => return (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error":"sesi polling tidak ditemukan / kedaluwarsa — klik Connect lagi"}))).into_response(),
    };
    match crate::glm::poll_once(&s.client, &poll_token, &device_code).await {
        crate::glm::PollOutcome::Pending => {
            (StatusCode::ACCEPTED, Json(json!({"status":"pending"}))).into_response()
        }
        crate::glm::PollOutcome::Fatal(e) => {
            s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&device_code);
            (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response()
        }
        crate::glm::PollOutcome::Partial { zai_token, jwt_token, business_token, zai_refresh, user, error } => {
            s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&device_code);
            // Mint gagal: simpan koneksi parsial berisi token mentah agar bisa
            // diselesaikan (remint) tanpa authorize ulang.
            let (mut data_plain, email) = crate::glm::map_tokens(&zai_token, &jwt_token, &business_token, &zai_refresh, &user);
            data_plain["providerSpecificData"]["zaiAccessToken"] = json!(zai_token);
            data_plain["requiresMint"] = json!(true);
            let name = body["name"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string())
                .unwrap_or_else(|| if !email.is_empty() { email.clone() } else { "ZAI GLM".to_string() });
            let id = new_id();
            let conn = json!({
                "provider": crate::glm::PROVIDER_ID,
                "authType": "oauth",
                "name": name,
                "email": if email.is_empty() { Value::Null } else { json!(email) },
                "priority": 0,
                "isActive": 1,
                "data": crate::mistral::encrypt_data(&data_plain),
            });
            match s.db.upsert_connection(&id, &conn) {
                Ok(_) => (StatusCode::OK, Json(json!({"status":"partial","error":error,"connection": masked_conn(&s, &id)}))).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"status":"fatal","error": e.to_string()}))).into_response(),
            }
        }
        crate::glm::PollOutcome::Ready { plan_key, pat_expires_at, pat_api_key_id, pat_org, pat_proj, business_token, jwt_token, zai_refresh, zai_token, user } => {
            s.pkce_sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&device_code);
            let (mut data_plain, email) = crate::glm::map_tokens(&plan_key, &jwt_token, &business_token, &zai_refresh, &user);
            data_plain["providerSpecificData"]["zaiAccessToken"] = json!(zai_token);
            if let Some(exp) = pat_expires_at { data_plain["expiresAt"] = json!(exp); }
            if !pat_api_key_id.is_empty() { data_plain["providerSpecificData"]["patApiKeyId"] = json!(pat_api_key_id); }
            if !pat_org.is_empty() { data_plain["providerSpecificData"]["patOrganizationId"] = json!(pat_org); }
            if !pat_proj.is_empty() { data_plain["providerSpecificData"]["patProjectId"] = json!(pat_proj); }
            let user_id = data_plain["providerSpecificData"]["userId"].as_str().unwrap_or("").to_string();
            let name = body["name"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string())
                .or_else(|| user["name"].as_str().map(|x| x.to_string()))
                .unwrap_or_else(|| if !email.is_empty() { email.clone() } else { "ZAI GLM".to_string() });
            let mut id = new_id();
            for existing in s.db.list_connections(Some(crate::glm::PROVIDER_ID)) {
                let plain = crate::mistral::decrypt_data(&existing["data"]);
                let same_user = !user_id.is_empty() && plain["providerSpecificData"]["userId"].as_str() == Some(user_id.as_str());
                let same_email = !email.is_empty() && existing["email"].as_str() == Some(email.as_str());
                if same_user || same_email {
                    id = existing["id"].as_str().unwrap_or("").to_string();
                    break;
                }
            }
            let conn = json!({
                "provider": crate::glm::PROVIDER_ID,
                "authType": "oauth",
                "name": name,
                "email": if email.is_empty() { Value::Null } else { json!(email) },
                "priority": 0,
                "isActive": 1,
                "data": crate::mistral::encrypt_data(&data_plain),
            });
            match s.db.upsert_connection(&id, &conn) {
                Ok(_) => (StatusCode::OK, Json(json!({"status":"ok","connection": masked_conn(&s, &id)}))).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"status":"fatal","error": e.to_string()}))).into_response(),
            }
        }
    }
}


/// POST /api/connections/{id}/glm/remint — selesaikan mint coding-plan key dari token mentah tersimpan.
pub async fn glm_remint(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authed(&headers) { return deny(); }
    let conn = match s.db.get_connection(&id) {
        Some(c) => c,
        None => return (StatusCode::NOT_FOUND, Json(json!({"error":"koneksi tidak ditemukan"}))).into_response(),
    };
    if conn["provider"] != crate::glm::PROVIDER_ID {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":"bukan koneksi glm"}))).into_response();
    }
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    let zai_token = plain["providerSpecificData"]["zaiAccessToken"].as_str().unwrap_or("").to_string();
    let business = plain["providerSpecificData"]["zaiBusinessToken"].as_str().unwrap_or("").to_string();
    let minted_res: Result<crate::glm::Minted, String> = if !business.is_empty() {
        let pat_id = plain["providerSpecificData"]["patApiKeyId"].as_str().unwrap_or("").to_string();
        let org = plain["providerSpecificData"]["patOrganizationId"].as_str().unwrap_or("").to_string();
        let proj = plain["providerSpecificData"]["patProjectId"].as_str().unwrap_or("").to_string();
        if !pat_id.is_empty() && !org.is_empty() && !proj.is_empty() {
            crate::glm::issue_pat(&s.client, &business, &org, &proj, &pat_id).await
        } else {
            crate::glm::resolve_coding_plan_key(&s.client, &zai_token).await.map(|(m, _b)| m)
        }
    } else if !zai_token.is_empty() {
        crate::glm::resolve_coding_plan_key(&s.client, &zai_token).await.map(|(m, _b)| m)
    } else {
        Err("token ZAI mentah tidak ditemukan — connect ulang".to_string())
    };
    match minted_res {
        Ok(minted) => {
            let mut stored = conn.clone();
            let mut data = plain.clone();
            data["accessToken"] = json!(minted.token);
            if let Some(exp) = minted.expires_at_ms { data["expiresAt"] = json!(exp); }
            if !minted.api_key_id.is_empty() { data["providerSpecificData"]["patApiKeyId"] = json!(minted.api_key_id); }
            if !minted.organization_id.is_empty() { data["providerSpecificData"]["patOrganizationId"] = json!(minted.organization_id); }
            if !minted.project_id.is_empty() { data["providerSpecificData"]["patProjectId"] = json!(minted.project_id); }
            if let Some(o) = data.as_object_mut() { o.remove("requiresMint"); }
            stored["data"] = crate::mistral::encrypt_data(&data);
            match s.db.upsert_connection(&id, &stored) {
                Ok(_) => (StatusCode::OK, Json(json!({"status":"ok","connection": masked_conn(&s, &id)}))).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
            }
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"status":"fatal","error": e}))).into_response(),
    }
}
