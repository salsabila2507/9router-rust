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

pub async fn login(Json(body): Json<Value>) -> Response {
    let pw = body["password"].as_str().unwrap_or("");
    let expected = std::env::var("INITIAL_PASSWORD").unwrap_or_else(|_| "123456".into());
    let mut mac = H::new_from_slice(secret().as_bytes()).unwrap();
    mac.update(b"verify"); let _ = mac;
    // perbandingan wajar (bukan constant-time penuh, cukup untuk dashboard lokal)
    if pw == expected && !pw.is_empty() {
        (StatusCode::OK, Json(json!({"token": make_token()}))).into_response()
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({"error": "password salah"}))).into_response()
    }
}

pub async fn list_providers(headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"providers": registry::all_providers()}))).into_response()
}

pub async fn list_connections(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    (StatusCode::OK, Json(json!({"connections": s.db.list_connections(None)}))).into_response()
}

pub async fn create_connection(State(s): State<AppState>, headers: HeaderMap, Json(mut body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    if body["provider"].as_str().unwrap_or("").is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":"provider wajib"}))).into_response();
    }
    let id = body["id"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string()).unwrap_or_else(new_id);
    body["id"] = json!(id);
    if body["data"].is_null() { body["data"] = json!({}); }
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
    (StatusCode::OK, Json(json!({"nodes": s.db.list_nodes()}))).into_response()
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
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

pub async fn usage(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !authed(&headers) { return deny(); }
    let mut out = s.db.usage_summary();
    out["recent"] = json!(s.db.recent_usage(50));
    (StatusCode::OK, Json(out)).into_response()
}

pub async fn test_connection(State(s): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&headers) { return deny(); }
    let provider = body["provider"].as_str().unwrap_or("").to_string();
    let base_override = body["baseUrl"].as_str().unwrap_or("").to_string();
    let key = body["data"]["apiKey"].as_str().or_else(|| body["apiKey"].as_str()).unwrap_or("").to_string();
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
            (StatusCode::OK, Json(json!({"ok": st < 400, "status": st, "body": txt[..txt.len().min(1000)].to_string()}))).into_response()
        }
        Err(e) => (StatusCode::OK, Json(json!({"ok":false,"error":e.to_string()}))).into_response(),
    }
}
