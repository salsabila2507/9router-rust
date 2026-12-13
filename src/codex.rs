//! OpenAI Codex provider — port dari upstream:
//! - OAuth: authorization_code + PKCE (port tetap 1455, callback /auth/callback),
//!   refresh JSON dengan lead 10 menit + max refresh age 8 hari (registry oauth block)
//! - Executor: Responses API di https://chatgpt.com/backend-api/codex/responses,
//!   forceStream, transformRequest (instructions default, developer role, strip
//!   server ids, flat function tools, reasoning effort mapping, allowlist),
//!   lite models via input-prefix, SSE peek untuk error kapasitas/overload.

use crate::db::Db;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

pub const PROVIDER_ID: &str = "codex";
pub const CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const AUTHORIZE_URL: &str = "https://auth.openai.com/oauth/authorize";
pub const TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
pub const SCOPE: &str = "openid profile email offline_access";
pub const REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
pub const CALLBACK_PORT: u16 = 1455;
pub const CLI_VERSION: &str = "0.167.1";
pub const REFRESH_LEAD_MS: i64 = 600_000;
pub const MAX_REFRESH_AGE_MS: i64 = 691_200_000;
pub const RESPONSES_URL: &str = "https://chatgpt.com/backend-api/codex/responses";
pub const USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";

const DEFAULT_INSTRUCTIONS: &str = include_str!("codex_instructions.txt");

/// Model Lite (responsesLite=true di registry upstream) — tools+instructions
/// dibawa sebagai input prefix additional_tools, bukan field top-level.
const LITE_MODELS: [&str; 4] = ["gpt-6.1-sol", "gpt-6.1-terra", "gpt-6-sol", "gpt-6-luna"];

pub fn upstream_model_id(model: &str) -> String {
    // "[1m]" extended-context rows memetakan ke base model (upstreamModelId)
    model.strip_suffix("[1m]").map(|s| s.to_string()).unwrap_or_else(|| model.to_string())
}

pub fn is_lite_model(upstream: &str) -> bool {
    LITE_MODELS.contains(&upstream)
}

// ---------- OAuth ----------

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

pub fn build_authorization_url(state: &str, challenge: &str) -> String {
    let params: [(&str, &str); 11] = [
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", SCOPE),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("id_token_add_organizations", "true"),
        ("codex_cli_simplified_flow", "true"),
        ("originator", "codex_cli_rs"),
        ("state", state),
        ("prompt", "consent"),
    ];
    // prompt sengaja tidak dikirim upstream; hapus dari daftar di bawah:
    let params = &params[..10];
    let qs = params.iter().map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v))).collect::<Vec<_>>().join("&");
    format!("{AUTHORIZE_URL}?{qs}")
}

pub fn exchange_form(code: &str, verifier: &str) -> Vec<(String, String)> {
    vec![
        ("grant_type".into(), "authorization_code".into()),
        ("client_id".into(), CLIENT_ID.into()),
        ("code".into(), code.to_string()),
        ("redirect_uri".into(), REDIRECT_URI.into()),
        ("code_verifier".into(), verifier.to_string()),
    ]
}

pub fn jwt_claims(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap_or("");
    let mut s = part.replace('-', "+").replace('_', "/");
    while s.len() % 4 != 0 { s.push('='); }
    match B64.decode(s) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(json!({})),
        Err(_) => json!({}),
    }
}

pub fn extract_account_info(id_token: &str) -> (String, String, String) {
    // (email, chatgptAccountId, chatgptPlanType) — providerHelpers.extractCodexAccountInfo
    let c = jwt_claims(id_token);
    let auth = &c["https://api.openai.com/auth"];
    (
        c["email"].as_str().unwrap_or("").to_string(),
        auth["chatgpt_account_id"].as_str().or_else(|| c["account_id"].as_str()).unwrap_or("").to_string(),
        auth["chatgpt_plan_type"].as_str().or_else(|| c["plan_type"].as_str()).unwrap_or("").to_string(),
    )
}

#[derive(Debug, Clone, Default)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    pub id_token: Option<String>,
    pub expires_in: i64,
}

pub fn parse_tokens(v: &Value) -> Tokens {
    Tokens {
        access_token: v["access_token"].as_str().unwrap_or("").to_string(),
        refresh_token: v["refresh_token"].as_str().unwrap_or("").to_string(),
        id_token: v["id_token"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()),
        expires_in: v["expires_in"].as_i64().unwrap_or(3600),
    }
}

/// mapTokens upstream: access/refresh/id token + expiresIn + lastRefreshAt,
/// email dari id_token (fallback access_token), psd {chatgptAccountId, chatgptPlanType}.
pub fn map_tokens(t: &Tokens, now_ms: i64) -> (Value, String) {
    let (mut email, account_id, plan) = match &t.id_token {
        Some(idt) => extract_account_info(idt),
        None => (String::new(), String::new(), String::new()),
    };
    if email.is_empty() && !t.access_token.is_empty() {
        email = jwt_claims(&t.access_token)["email"].as_str().unwrap_or("").to_string();
    }
    let mut psd = json!({});
    if !account_id.is_empty() { psd["chatgptAccountId"] = json!(account_id); }
    if !plan.is_empty() { psd["chatgptPlanType"] = json!(plan); }
    let now_iso = chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_default();
    let data = json!({
        "accessToken": t.access_token,
        "refreshToken": t.refresh_token,
        "idToken": t.id_token.clone().unwrap_or_default(),
        "expiresAt": now_ms + t.expires_in.max(60) * 1000,
        "tokenType": "bearer",
        "lastRefreshAt": now_iso,
        "providerSpecificData": psd,
    });
    (data, email)
}

pub fn classify_permanent_error(code: &str, desc: &str) -> bool {
    // classifyOAuthRefreshError upstream: marker permanen -> re-auth wajib
    let combined = format!("{code} {desc}").to_lowercase();
    ["refresh_token_expired", "refresh_token_reused", "refresh_token_invalidated", "invalid_grant"]
        .iter().any(|m| combined.contains(m))
}

pub async fn exchange_code_http(client: &reqwest::Client, code: &str, verifier: &str) -> Result<Tokens, String> {
    let resp = client
        .post(TOKEN_URL)
        .header("Accept", "application/json")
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

/// Refresh upstream memakai JSON body (refreshCodexToken), bukan form.
pub async fn refresh_http(client: &reqwest::Client, refresh_token: &str) -> Result<Tokens, String> {
    let resp = client
        .post(TOKEN_URL)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .json(&json!({
            "client_id": CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }))
        .send()
        .await
        .map_err(|e| format!("refresh failed: {e}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| format!("refresh bad JSON: {e}"))?;
    if !status.is_success() {
        let code = v["error"].as_str().or_else(|| v["error"]["code"].as_str()).unwrap_or("").to_string();
        let desc = v["error_description"].as_str().or_else(|| v["error"]["message"].as_str()).unwrap_or("").to_string();
        if classify_permanent_error(&code, &desc) {
            return Err("unrecoverable_refresh_error".into());
        }
        return Err(format!("refresh HTTP {status}: {code} {desc}").trim().to_string());
    }
    Ok(parse_tokens(&v))
}

fn refresh_locks() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn parse_time_ms(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() { return Some(if n < 1_000_000_000_000 { n * 1000 } else { n }); }
    if let Some(s) = v.as_str() {
        if let Ok(n) = s.parse::<i64>() { return Some(if n < 1_000_000_000_000 { n * 1000 } else { n }); }
        return chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis());
    }
    None
}

/// shouldRefreshCredentials upstream: expiresAt dalam lead (10m) ATAU
/// umur refresh melebihi maxRefreshAgeMs (8 hari sejak lastRefreshAt).
pub fn should_refresh(data: &Value) -> bool {
    let now = crate::mistral::now_ms();
    if let Some(exp) = parse_time_ms(&data["expiresAt"]) {
        if exp - now < REFRESH_LEAD_MS { return true; }
    }
    if !data["refreshToken"].as_str().unwrap_or("").is_empty() {
        if let Some(last) = parse_time_ms(&data["lastRefreshAt"]) {
            if now - last > MAX_REFRESH_AGE_MS { return true; }
        }
    }
    false
}

fn persist(db: &Db, conn_plain: &Value) -> Value {
    let mut stored = conn_plain.clone();
    stored["data"] = crate::mistral::encrypt_data(&conn_plain["data"]);
    if let Ok(v) = db.upsert_connection(conn_plain["id"].as_str().unwrap_or(""), &stored) {
        let mut plain = v;
        let dec = crate::mistral::decrypt_data(&plain["data"]);
        plain["data"] = dec;
        plain
    } else {
        conn_plain.clone()
    }
}

/// Pastikan token Codex segar (dedup per refresh_token seperti dedupRefresh upstream).
pub async fn ensure_fresh(db: &Db, client: &reqwest::Client, conn: &Value, force: bool) -> Result<Value, String> {
    let plain = {
        let mut c = conn.clone();
        c["data"] = crate::mistral::decrypt_data(&c["data"]);
        c
    };
    if plain["data"]["requiresRelogin"].as_bool().unwrap_or(false) {
        return Err("codex: koneksi perlu re-login (refresh ditolak permanen)".into());
    }
    if !force && !should_refresh(&plain["data"]) {
        return Ok(plain);
    }
    let rt = plain["data"]["refreshToken"].as_str().unwrap_or("").to_string();
    if rt.is_empty() {
        return Err("codex: refreshToken kosong, perlu re-login".into());
    }
    let lock = {
        let mut map = refresh_locks().lock().unwrap_or_else(|e| e.into_inner());
        map.entry(rt.clone()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
    };
    let _guard = lock.lock().await;
    // muat ulang: task lain mungkin sudah me-refresh
    let fresh_id = plain["id"].as_str().unwrap_or("").to_string();
    let current = match db.get_connection(&fresh_id) {
        Some(stored) => {
            let mut c = stored;
            c["data"] = crate::mistral::decrypt_data(&c["data"]);
            c
        }
        None => plain.clone(),
    };
    if !force && !should_refresh(&current["data"]) {
        return Ok(current);
    }
    let rt2 = current["data"]["refreshToken"].as_str().unwrap_or("").to_string();
    let tokens = match refresh_http(client, &rt2).await {
        Ok(t) => t,
        Err(e) => {
            if e == "unrecoverable_refresh_error" {
                let mut c = current.clone();
                c["data"]["requiresRelogin"] = json!(true);
                persist(db, &c);
                return Err("codex: unrecoverable_refresh_error — koneksi ditandai perlu re-login".into());
            }
            return Err(format!("codex refresh: {e}"));
        }
    };
    // merge seperti mergeRefreshedCredentials: token baru menang, refresh lama
    // dipertahankan bila upstream tidak mengirim baru, psd digabung
    let (mut new_data, _email) = map_tokens(&tokens, crate::mistral::now_ms());
    if new_data["refreshToken"].as_str().unwrap_or("").is_empty() {
        new_data["refreshToken"] = current["data"]["refreshToken"].clone();
    }
    if new_data["idToken"].as_str().unwrap_or("").is_empty() {
        new_data["idToken"] = current["data"]["idToken"].clone();
    }
    let old_psd = current["data"]["providerSpecificData"].clone();
    if let (Some(o), Some(n)) = (old_psd.as_object(), new_data["providerSpecificData"].as_object_mut()) {
        for (k, v) in o { n.entry(k.clone()).or_insert(v.clone()); }
    }
    let mut c = current;
    c["data"] = new_data;
    Ok(persist(db, &c))
}

pub fn apply_refresh_to_data(old: &Value, t: &Tokens, now_ms: i64) -> Value {
    let (mut data, _) = map_tokens(t, now_ms);
    if data["refreshToken"].as_str().unwrap_or("").is_empty() {
        data["refreshToken"] = old["refreshToken"].clone();
    }
    if data["idToken"].as_str().unwrap_or("").is_empty() {
        data["idToken"] = old["idToken"].clone();
    }
    let old_psd = old["providerSpecificData"].clone();
    if let (Some(o), Some(n)) = (old_psd.as_object(), data["providerSpecificData"].as_object_mut()) {
        for (k, v) in o { n.entry(k.clone()).or_insert(v.clone()); }
    }
    data
}

// ---------- Request transform: OpenAI chat -> Responses (executor transformRequest) ----------

fn text_content(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts.iter().map(|p| {
            p["text"].as_str().unwrap_or("").to_string()
        }).collect::<Vec<_>>().join(""),
        _ => String::new(),
    }
}

fn normalize_tools(tools: &Value) -> (Vec<Value>, std::collections::HashSet<String>) {
    let mut out: Vec<Value> = vec![];
    let mut names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let Some(arr) = tools.as_array() else { return (out, names) };
    for tool in arr {
        let ty = tool["type"].as_str().unwrap_or("");
        if ty == "web_search" || ty == "web_search_preview" || ty == "file_search" || ty == "code_interpreter" {
            out.push(json!({"type": ty}));
            continue;
        }
        if ty != "function" && ty != "" && tool.get("function").is_none() && tool.get("name").is_none() {
            continue;
        }
        let fnobj = &tool["function"];
        let name = tool["name"].as_str().or_else(|| fnobj["name"].as_str()).unwrap_or("").trim();
        if name.is_empty() { continue; }
        let name = name.chars().take(128).collect::<String>();
        let desc = tool["description"].as_str().or_else(|| fnobj["description"].as_str()).unwrap_or("");
        let params = if tool["parameters"].is_object() { tool["parameters"].clone() }
            else if fnobj["parameters"].is_object() { fnobj["parameters"].clone() }
            else { json!({"type":"object","properties":{}}) };
        let mut nt = json!({"type":"function","name":name,"parameters":params});
        if !desc.is_empty() { nt["description"] = json!(desc); }
        let strict = tool["strict"].as_bool().or_else(|| fnobj["strict"].as_bool());
        if let Some(s) = strict { nt["strict"] = json!(s); }
        names.insert(name);
        out.push(nt);
    }
    (out, names)
}

pub fn openai_to_responses(req: &Value, upstream_model_raw: &str, session_id: &str) -> (Value, bool) {
    // suffix effort pada nama model: -none/-minimal/-low/-medium/-high/-xhigh
    let mut model = upstream_model_id(upstream_model_raw);
    let mut model_effort: Option<String> = None;
    for lvl in ["none", "minimal", "low", "medium", "high", "xhigh"] {
        let suf = format!("-{lvl}");
        if model.ends_with(&suf) && model.len() > suf.len() {
            model_effort = Some(lvl.to_string());
            model = model[..model.len() - suf.len()].to_string();
            break;
        }
    }
    let lite = is_lite_model(&model);
    let msgs = req["messages"].as_array().cloned().unwrap_or_default();
    let mut instructions = String::new();
    let mut input: Vec<Value> = vec![];
    let mut has_web_search = false;
    for m in &msgs {
        match m["role"].as_str().unwrap_or("") {
            "system" | "developer" => {
                let t = text_content(&m["content"]);
                if !t.is_empty() {
                    if !instructions.is_empty() { instructions.push('\n'); }
                    instructions.push_str(&t);
                }
            }
            "tool" => {
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": m["tool_call_id"].as_str().unwrap_or(""),
                    "output": text_content(&m["content"]),
                }));
            }
            "assistant" => {
                let mut content_parts: Vec<Value> = vec![];
                let t = text_content(&m["content"]);
                if !t.is_empty() { content_parts.push(json!({"type":"output_text","text":t})); }
                if !content_parts.is_empty() {
                    input.push(json!({"type":"message","role":"assistant","content":content_parts}));
                }
                if let Some(calls) = m["tool_calls"].as_array() {
                    for c in calls {
                        input.push(json!({
                            "type": "function_call",
                            "call_id": c["id"].as_str().unwrap_or(""),
                            "name": c["function"]["name"].as_str().unwrap_or(""),
                            "arguments": c["function"]["arguments"].as_str().unwrap_or("{}"),
                        }));
                    }
                }
            }
            _ => {
                let t = text_content(&m["content"]);
                // gambar: image_url parts diteruskan sebagai input_image (data URI apa adanya;
                // prefetch remote image seperti upstream tidak dilakukan — URL remote diteruskan)
                let mut parts: Vec<Value> = vec![];
                if let Some(arr) = m["content"].as_array() {
                    for p in arr {
                        let ty = p["type"].as_str().unwrap_or("");
                        if ty == "image_url" || ty == "input_image" {
                            let url = p["image_url"].as_str().or_else(|| p["image_url"]["url"].as_str())
                                .or_else(|| p["url"].as_str()).unwrap_or("");
                            if !url.is_empty() {
                                parts.push(json!({"type":"input_image","image_url":url,"detail":p["image_url"]["detail"].as_str().unwrap_or("auto")}));
                            }
                        }
                    }
                }
                if !t.is_empty() { parts.insert(0, json!({"type":"input_text","text":t})); }
                if parts.is_empty() { parts.push(json!({"type":"input_text","text":"..."})); }
                input.push(json!({"type":"message","role":"user","content":parts}));
            }
        }
    }
    if input.is_empty() {
        input.push(json!({"type":"message","role":"user","content":[{"type":"input_text","text":"..."}]}));
    }
    let (tools, tool_names) = normalize_tools(&req["tools"]);
    has_web_search = tools.iter().any(|t| t["type"] == "web_search");
    let responses_lite = lite && !has_web_search;

    // reasoning: explicit reasoning.effort > reasoning_effort > suffix > default (lite medium, reguler low)
    let explicit_effort = req["reasoning"]["effort"].as_str().map(|s| s.to_string())
        .or_else(|| req["reasoning_effort"].as_str().map(|s| s.to_string()))
        .or_else(|| model_effort.clone());
    let mut effort = explicit_effort.unwrap_or_else(|| if responses_lite { "medium".into() } else { "low".into() });
    // normalizeReasoningEffort: lite none/minimal -> low; ultra->max (lite ada) / xhigh; max/ultra -> xhigh (reguler)
    let lite_levels = ["low", "medium", "high", "xhigh", "max"];
    if responses_lite && (effort == "none" || effort == "minimal") { effort = "low".into(); }
    if lite_levels.contains(&effort.as_str()) {
        // didukung lite
    } else if effort == "ultra" {
        effort = if responses_lite { "max".into() } else { "xhigh".into() };
    } else if effort == "max" && !responses_lite {
        effort = "xhigh".into();
    }
    let mut reasoning = json!({"effort": effort});
    if !responses_lite { reasoning["summary"] = json!("auto"); }
    if responses_lite { reasoning["context"] = json!("all_turns"); }

    let instructions_final = if instructions.trim().is_empty() && !responses_lite {
        DEFAULT_INSTRUCTIONS.to_string()
    } else { instructions.clone() };

    let mut body = json!({
        "model": model,
        "stream": true,
        "store": false,
    });
    if responses_lite {
        let mut prefix: Vec<Value> = vec![json!({"type":"additional_tools","role":"developer","tools":tools})];
        let ins = if instructions_final.trim().is_empty() { DEFAULT_INSTRUCTIONS.to_string() } else { instructions_final.clone() };
        prefix.push(json!({"type":"message","role":"developer","content":[{"type":"input_text","text":ins}]}));
        prefix.extend(input);
        body["input"] = json!(prefix);
        body["instructions"] = json!("");
        body["tools"] = Value::Null;
        body["tool_choice"] = req["tool_choice"].clone();
        if body["tool_choice"].is_null() { body["tool_choice"] = json!("auto"); }
        body["parallel_tool_calls"] = json!(false);
    } else {
        body["instructions"] = json!(instructions_final);
        body["input"] = json!(input);
        if !tools.is_empty() { body["tools"] = json!(tools); }
        if let Some(tc) = req["tool_choice"].as_object() {
            let ok = tc["type"] != "function" || tc["name"].as_str().map(|n| tool_names.contains(n)).unwrap_or(false);
            if ok { body["tool_choice"] = req["tool_choice"].clone(); }
        } else if !req["tool_choice"].is_null() {
            body["tool_choice"] = req["tool_choice"].clone();
        }
    }
    body["reasoning"] = reasoning;
    if effort != "none" {
        body["include"] = json!(["reasoning.encrypted_content"]);
    }
    if !session_id.is_empty() {
        body["prompt_cache_key"] = json!(session_id);
    }
    match req["service_tier"].as_str() {
        Some("fast") => body["service_tier"] = json!("priority"),
        Some("priority") => body["service_tier"] = json!("priority"),
        _ => {}
    }
    (body, responses_lite)
}

pub fn codex_headers(conn: &Value, session_id: &str, lite_without_search: bool) -> Vec<(String, String)> {
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    let mut out = vec![
        ("authorization".to_string(), format!("Bearer {}", plain["accessToken"].as_str().unwrap_or(""))),
        ("originator".to_string(), "codex_cli_rs".to_string()),
        ("User-Agent".to_string(), format!("codex_cli_rs/{CLI_VERSION}")),
        ("version".to_string(), CLI_VERSION.to_string()),
        ("session_id".to_string(), if session_id.is_empty() { conn["id"].as_str().unwrap_or("default").to_string() } else { session_id.to_string() }),
        // content-type diset sekali oleh wrapper .json() di build_request —
        // header dobel dengan nilai sama ditolak backend ("Unsupported content type").
    ];
    let psd = &plain["providerSpecificData"];
    let account_id = psd["workspaceId"].as_str().or_else(|| psd["chatgptAccountId"].as_str()).or_else(|| psd["accountId"].as_str()).unwrap_or("");
    if !account_id.is_empty() {
        out.push(("ChatGPT-Account-ID".to_string(), account_id.to_string()));
    }
    if lite_without_search {
        out.push(("x-openai-internal-codex-responses-lite".to_string(), "true".to_string()));
    }
    out
}

// ---------- Responses SSE -> OpenAI ----------

#[derive(Default)]
pub struct RespStreamState {
    pub chat_id: String,
    pub tool_index: HashMap<String, usize>,
    pub tool_count: usize,
    pub args_emitted: HashSet<usize>,
    pub finish_sent: bool,
    pub usage: Option<Value>,
    pub text_started: bool,
}

fn chunk_json(state: &RespStreamState, model: &str, delta: Value, finish: Option<&str>) -> Value {
    let mut choice = json!({"index":0,"delta":delta});
    if let Some(f) = finish { choice["finish_reason"] = json!(f); } else { choice["finish_reason"] = Value::Null; }
    json!({
        "id": if state.chat_id.is_empty() { "chatcmpl-codex".to_string() } else { state.chat_id.clone() },
        "object": "chat.completion.chunk",
        "created": 0,
        "model": model,
        "choices": [choice],
    })
}

pub fn resp_finish_reason(state: &RespStreamState) -> &'static str {
    if state.tool_count > 0 { "tool_calls" } else { "stop" }
}

pub fn responses_usage_to_openai(usage: &Value) -> Value {
    let inp = usage["input_tokens"].as_i64().or_else(|| usage["prompt_tokens"].as_i64()).unwrap_or(0);
    let out = usage["output_tokens"].as_i64().or_else(|| usage["completion_tokens"].as_i64()).unwrap_or(0);
    let mut u = json!({"prompt_tokens": inp, "completion_tokens": out, "total_tokens": inp + out});
    let cached = usage["input_tokens_details"]["cached_tokens"].as_i64().or_else(|| usage["prompt_tokens_details"]["cached_tokens"].as_i64());
    if let Some(c) = cached { u["prompt_tokens_details"] = json!({"cached_tokens": c}); }
    let reasoning = usage["output_tokens_details"]["reasoning_tokens"].as_i64().or_else(|| usage["completion_tokens_details"]["reasoning_tokens"].as_i64());
    if let Some(r) = reasoning {
        let prev = u["completion_tokens_details"].clone();
        let mut det = prev.as_object().cloned().unwrap_or_default();
        det.insert("reasoning_tokens".into(), json!(r));
        u["completion_tokens_details"] = Value::Object(det);
    }
    u
}

/// Satu event Responses -> chunk OpenAI (atau None bila event tidak menghasilkan output).
pub fn responses_event_to_chunk(ev: &Value, model: &str, state: &mut RespStreamState) -> Option<Value> {
    if state.chat_id.is_empty() {
        state.chat_id = format!("chatcmpl-{}", uuid::Uuid::new_v4().simple());
    }
    let ty = ev["type"].as_str().unwrap_or("");
    match ty {
        "response.output_text.delta" => {
            let d = ev["delta"].as_str().unwrap_or("");
            if d.is_empty() { return None; }
            state.text_started = true;
            Some(chunk_json(state, model, json!({"content": d}), None))
        }
        "response.reasoning_summary_text.delta" => {
            let d = ev["delta"].as_str().unwrap_or("");
            if d.is_empty() { return None; }
            state.text_started = true;
            Some(chunk_json(state, model, json!({"reasoning_content": d}), None))
        }
        "response.output_item.added" => {
            let item = &ev["item"];
            if item["type"] != "function_call" && item["type"] != "custom_tool_call" { return None; }
            let key = item["id"].as_str().map(|s| s.to_string())
                .unwrap_or_else(|| item["call_id"].as_str().unwrap_or("").to_string());
            let idx = if let Some(i) = state.tool_index.get(&key) { *i } else {
                let i = state.tool_count; state.tool_count += 1;
                if !key.is_empty() { state.tool_index.insert(key, i); }
                i
            };
            let call_id = item["call_id"].as_str().unwrap_or("").to_string();
            Some(chunk_json(state, model, json!({"tool_calls": [{
                "index": idx, "id": call_id, "type": "function",
                "function": {"name": item["name"].as_str().unwrap_or(""), "arguments": ""}
            }]}), None))
        }
        "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
            let d = ev["delta"].as_str().unwrap_or("");
            if d.is_empty() { return None; }
            let key = ev["item_id"].as_str().unwrap_or("");
            let idx = state.tool_index.get(key).copied().unwrap_or_else(|| state.tool_count.saturating_sub(1));
            state.args_emitted.insert(idx);
            Some(chunk_json(state, model, json!({"tool_calls": [{
                "index": idx, "function": {"arguments": d}
            }]}), None))
        }
        "response.output_item.done" => {
            let item = &ev["item"];
            if item["type"] != "function_call" && item["type"] != "custom_tool_call" { return None; }
            let key = item["id"].as_str().unwrap_or("");
            let idx = state.tool_index.get(key).copied().unwrap_or_else(|| state.tool_count.saturating_sub(1));
            if state.args_emitted.contains(&idx) { return None; }
            let args = item["arguments"].as_str().unwrap_or("");
            if args.is_empty() { return None; }
            state.args_emitted.insert(idx);
            Some(chunk_json(state, model, json!({"tool_calls": [{
                "index": idx, "function": {"arguments": args}
            }]}), None))
        }
        "response.completed" | "response.done" => {
            if let Some(u) = ev["response"]["usage"].as_object() {
                let _ = u;
                state.usage = Some(responses_usage_to_openai(&ev["response"]["usage"]));
            }
            if state.finish_sent { return None; }
            state.finish_sent = true;
            let fr = resp_finish_reason(state);
            let mut ch = chunk_json(state, model, json!({}), Some(fr));
            if let Some(u) = &state.usage { ch["usage"] = u.clone(); }
            Some(ch)
        }
        "error" | "response.failed" => {
            if state.finish_sent { return None; }
            state.finish_sent = true;
            let msg = ev["error"]["message"].as_str().or_else(|| ev["response"]["error"]["message"].as_str()).unwrap_or("upstream error");
            Some(chunk_json(state, model, json!({"content": format!("[Error] {msg}")}), Some("stop")))
        }
        _ => None,
    }
}

/// Rakit SSE Responses lengkap (client non-stream) -> chat completion JSON.
/// Err(message) bila stream berisi event error sebelum output apa pun.
pub fn assemble_responses_sse(text: &str, requested_model: &str) -> Result<Value, String> {
    let mut state = RespStreamState::default();
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut calls: Vec<Value> = vec![];
    let mut call_args: HashMap<usize, String> = HashMap::new();
    let mut err_msg: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        let Some(payload) = line.strip_prefix("data:") else { continue };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" { continue; }
        let Ok(ev) = serde_json::from_str::<Value>(payload) else { continue };
        let ty = ev["type"].as_str().unwrap_or("");
        match ty {
            "response.output_text.delta" => content.push_str(ev["delta"].as_str().unwrap_or("")),
            "response.reasoning_summary_text.delta" => reasoning.push_str(ev["delta"].as_str().unwrap_or("")),
            "response.output_item.added" => {
                let item = &ev["item"];
                if item["type"] == "function_call" || item["type"] == "custom_tool_call" {
                    let key = item["id"].as_str().unwrap_or("").to_string();
                    let idx = if let Some(i) = state.tool_index.get(&key) { *i } else {
                        let i = state.tool_count; state.tool_count += 1;
                        if !key.is_empty() { state.tool_index.insert(key.clone(), i); }
                        calls.push(json!({
                            "id": item["call_id"].as_str().unwrap_or(""), "type": "function",
                            "function": {"name": item["name"].as_str().unwrap_or(""), "arguments": ""}
                        }));
                        i
                    };
                    let _ = idx;
                }
            }
            "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
                let key = ev["item_id"].as_str().unwrap_or("");
                let idx = state.tool_index.get(key).copied().unwrap_or_else(|| state.tool_count.saturating_sub(1));
                *call_args.entry(idx).or_default() += ev["delta"].as_str().unwrap_or("");
            }
            "response.output_item.done" => {
                let item = &ev["item"];
                if (item["type"] == "function_call" || item["type"] == "custom_tool_call")
                    && item["arguments"].as_str().map(|s| !s.is_empty()).unwrap_or(false) {
                    let key = item["id"].as_str().unwrap_or("");
                    let idx = state.tool_index.get(key).copied().unwrap_or_else(|| state.tool_count.saturating_sub(1));
                    if !call_args.contains_key(&idx) {
                        call_args.insert(idx, item["arguments"].as_str().unwrap_or("").to_string());
                    }
                }
                if item["type"] == "message" {
                    if content.is_empty() {
                        if let Some(parts) = item["content"].as_array() {
                            for p in parts {
                                if p["type"] == "output_text" { content.push_str(p["text"].as_str().unwrap_or("")); }
                            }
                        }
                    }
                }
            }
            "response.completed" | "response.done" => {
                if let Some(u) = ev["response"]["usage"].as_object() {
                    let _ = u;
                    state.usage = Some(responses_usage_to_openai(&ev["response"]["usage"]));
                }
                // fallback: rakit dari response.output bila delta kosong
                if content.is_empty() {
                    if let Some(out_items) = ev["response"]["output"].as_array() {
                        for item in out_items {
                            if item["type"] == "message" {
                                if let Some(parts) = item["content"].as_array() {
                                    for p in parts {
                                        if p["type"] == "output_text" { content.push_str(p["text"].as_str().unwrap_or("")); }
                                    }
                                }
                            } else if item["type"] == "function_call" || item["type"] == "custom_tool_call" {
                                let idx = state.tool_count; state.tool_count += 1;
                                calls.push(json!({
                                    "id": item["call_id"].as_str().unwrap_or(""), "type": "function",
                                    "function": {"name": item["name"].as_str().unwrap_or(""), "arguments": item["arguments"].as_str().unwrap_or("")}
                                }));
                            } else if item["type"] == "reasoning" {
                                if let Some(summary) = item["summary"].as_array() {
                                    for s in summary { reasoning.push_str(s["text"].as_str().unwrap_or("")); }
                                }
                            }
                        }
                    }
                }
            }
            "error" | "response.failed" => {
                let m = ev["error"]["message"].as_str().or_else(|| ev["response"]["error"]["message"].as_str()).unwrap_or("upstream error");
                err_msg = Some(m.to_string());
            }
            _ => {}
        }
    }
    if content.is_empty() && calls.is_empty() {
        if let Some(e) = err_msg { return Err(e); }
    }
    for (idx, args) in &call_args {
        if let Some(c) = calls.get_mut(*idx) {
            c["function"]["arguments"] = json!(args);
        }
    }
    let mut msg = json!({"role": "assistant", "content": if content.is_empty() && !calls.is_empty() { Value::Null } else { json!(content) }});
    if !reasoning.is_empty() { msg["reasoning_content"] = json!(reasoning); }
    let finish = if !calls.is_empty() { "tool_calls" } else { "stop" };
    if !calls.is_empty() { msg["tool_calls"] = json!(calls); }
    let mut out = json!({
        "id": format!("chatcmpl-{}", uuid::Uuid::new_v4().simple()),
        "object": "chat.completion",
        "model": requested_model,
        "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
    });
    if let Some(u) = state.usage { out["usage"] = u; }
    Ok(out)
}

/// Deteksi error SSE Codex dari teks peek: Some((account_fallback, message))
pub fn peek_sse_error(text: &str) -> Option<(bool, String)> {
    let lower = text.to_lowercase();
    let acct = ["selected model is at capacity", "model_at_capacity"].iter().find(|p| lower.contains(**p));
    if let Some(_) = acct {
        return Some((true, "Selected model is at capacity. Please try a different model.".into()));
    }
    for p in ["server_is_overloaded", "service_unavailable_error"] {
        if lower.contains(p) {
            return Some((false, format!("codex SSE transient: {p}")));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt(payload: Value) -> String {
        let enc = |v: &Value| {
            let mut s = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_string(v).unwrap());
            s
        };
        format!("{}.{}.{}", enc(&json!({"alg":"none"})), enc(&payload), enc(&json!("sig")))
    }

    #[test]
    fn auth_url_and_exchange_form() {
        assert_eq!(crate::mistral::pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let url = build_authorization_url("ST", "CH");
        assert!(url.starts_with("https://auth.openai.com/oauth/authorize?"));
        assert!(url.contains("client_id=app_EMoamEEZ73f0CkXaXp7hrann"));
        assert!(url.contains("redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("id_token_add_organizations=true"));
        assert!(url.contains("codex_cli_simplified_flow=true"));
        assert!(url.contains("originator=codex_cli_rs"));
        assert!(url.contains("state=ST"));
        let f = exchange_form("CODE", "VER");
        assert!(f.iter().any(|(k, v)| k == "grant_type" && v == "authorization_code"));
        assert!(f.iter().any(|(k, v)| k == "code_verifier" && v == "VER"));
        assert!(f.iter().any(|(k, v)| k == "redirect_uri" && v == REDIRECT_URI));
    }

    #[test]
    fn map_tokens_extracts_account_info() {
        let idt = jwt(json!({
            "email": "a@b.c",
            "https://api.openai.com/auth": {"chatgpt_account_id": "acc-1", "chatgpt_plan_type": "plus"}
        }));
        let t = Tokens { access_token: "at".into(), refresh_token: "rt".into(), id_token: Some(idt), expires_in: 3600 };
        let (data, email) = map_tokens(&t, 1_700_000_000_000);
        assert_eq!(email, "a@b.c");
        assert_eq!(data["providerSpecificData"]["chatgptAccountId"], "acc-1");
        assert_eq!(data["providerSpecificData"]["chatgptPlanType"], "plus");
        assert_eq!(data["expiresAt"], json!(1_700_000_000_000i64 + 3600_000));
        assert!(classify_permanent_error("invalid_grant", ""));
        assert!(classify_permanent_error("", "refresh_token_reused"));
        assert!(!classify_permanent_error("temporarily_unavailable", ""));
    }

    #[test]
    fn request_transform_shapes_responses_body() {
        let req = json!({
            "model": "gpt-6-sol",
            "temperature": 0.5, "max_tokens": 100,
            "reasoning_effort": "high",
            "messages": [
                {"role":"system","content":"SYS"},
                {"role":"user","content":"hi"},
                {"role":"assistant","content":null,"tool_calls":[{"id":"fc_1","type":"function","function":{"name":"f","arguments":"{}"}}]},
                {"role":"tool","tool_call_id":"fc_1","content":"result"}
            ],
            "tools": [{"type":"function","function":{"name":"f","description":"d","parameters":{"type":"object"}}}]
        });
        let (body, lite) = openai_to_responses(&req, "gpt-6-sol", "sess-1");
        assert!(lite);
        assert_eq!(body["model"], "gpt-6-sol");
        assert_eq!(body["stream"], true);
        assert_eq!(body["store"], false);
        assert_eq!(body["prompt_cache_key"], "sess-1");
        assert_eq!(body["reasoning"]["effort"], "high");
        assert_eq!(body["reasoning"]["context"], "all_turns");
        assert!(body.get("temperature").is_none() && body.get("max_tokens").is_none());
        let input = body["input"].as_array().unwrap();
        assert_eq!(input[0]["type"], "additional_tools");
        assert_eq!(input[0]["tools"][0]["name"], "f");
        assert_eq!(input[1]["role"], "developer");
        assert!(input.iter().any(|i| i["type"] == "function_call"));
        assert!(input.iter().any(|i| i["type"] == "function_call_output"));

        // model reguler: instructions top-level, reasoning summary auto
        let (b2, lite2) = openai_to_responses(&req, "gpt-5.6-sol", "s2");
        assert!(!lite2);
        assert_eq!(b2["instructions"], "SYS");
        assert_eq!(b2["reasoning"]["summary"], "auto");
        assert_eq!(b2["include"][0], "reasoning.encrypted_content");
    }

    #[test]
    fn sse_assemble_and_translate() {
        let sse = concat!(
            "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Hel\"}\n\n",
            "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"lo\"}\n\n",
            "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":2}}}\n\n",
        );
        let out = assemble_responses_sse(sse, "gpt-6-sol").unwrap();
        assert_eq!(out["choices"][0]["message"]["content"], "Hello");
        assert_eq!(out["usage"]["prompt_tokens"], 3);
        // peek deteksi kapasitas
        let (acct, _) = peek_sse_error("data: {\"error\":{\"message\":\"Selected model is at capacity. Please try a different model.\"}}").unwrap();
        assert!(acct);
        assert!(peek_sse_error("data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}").is_none());
    }
}

/// Chunk penutup dari state streaming (dipakai saat upstream berakhir tanpa response.completed).
pub fn finish_chunk(state: &mut RespStreamState, model: &str) -> Value {
    if state.chat_id.is_empty() {
        state.chat_id = format!("chatcmpl-{}", uuid::Uuid::new_v4().simple());
    }
    state.finish_sent = true;
    let fr = resp_finish_reason(state);
    let mut ch = chunk_json(state, model, json!({}), Some(fr));
    if let Some(u) = &state.usage { ch["usage"] = u.clone(); }
    ch
}
