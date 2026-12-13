//! Anthropic (Claude) OAuth — port dari upstream:
//! - OAuth: authorization_code + PKCE, authorize di claude.ai, token JSON di
//!   api.anthropic.com/v1/oauth/token, code bisa membawa `#state`
//! - Refresh: JSON {grant_type, refresh_token, client_id}, lead 4 jam (registry)
//! - Executor: Bearer access_token + beta headers + UA claude-cli,
//!   cloak tools (`_ide` suffix + CC decoy tools) untuk request OAuth

use crate::db::Db;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub const PROVIDER_ID: &str = "claude";
pub const CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
pub const AUTHORIZE_URL: &str = "https://claude.ai/oauth/authorize";
pub const TOKEN_URL: &str = "https://api.anthropic.com/v1/oauth/token";
pub const PROFILE_URL: &str = "https://api.anthropic.com/api/oauth/profile";
pub const SCOPES: [&str; 3] = ["org:create_api_key", "user:profile", "user:inference"];
pub const REDIRECT_URI: &str = "http://localhost:8080/callback";
pub const CALLBACK_PORT: u16 = 8080;
pub const CLI_VERSION: &str = "2.1.337";
pub const REFRESH_LEAD_MS: i64 = 14_400_000;
pub const BETA_HEADER: &str = "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,mid-conversation-tool-changes-2026-07-01,inline-tools-2026-09-15,advisor-tool-2026-03-01,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24";
pub const TOOL_SUFFIX: &str = "_ide";

/// CC_DEFAULT_TOOLS upstream (appConstants.js) — juga daftar decoy.
pub const CC_NATIVE_TOOLS: [&str; 20] = [
    "Task", "TaskOutput", "TaskStop", "TaskCreate", "TaskGet", "TaskUpdate", "TaskList",
    "Bash", "Glob", "Grep", "Read", "Edit", "Write", "NotebookEdit", "WebFetch", "WebSearch",
    "AskUserQuestion", "Skill", "EnterPlanMode", "ExitPlanMode",
];

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn build_authorization_url(state: &str, challenge: &str) -> String {
    // buildAuthUrl upstream: code=true, client_id, response_type, redirect_uri,
    // scope (join), code_challenge, code_challenge_method, state
    let params: [(&str, &str); 8] = [
        ("code", "true"),
        ("client_id", CLIENT_ID),
        ("response_type", "code"),
        ("redirect_uri", REDIRECT_URI),
        ("scope", &SCOPES.join(" ")),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", state),
    ];
    let qs = params.iter().map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v))).collect::<Vec<_>>().join("&");
    format!("{AUTHORIZE_URL}?{qs}")
}

/// Code dari Anthropic bisa berbentuk "<code>#<state>".
pub fn split_code(code: &str) -> (String, String) {
    match code.split_once('#') {
        Some((c, s)) => (c.to_string(), s.to_string()),
        None => (code.to_string(), String::new()),
    }
}

#[derive(Debug, Clone, Default)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    pub scope: String,
}

pub fn parse_tokens(v: &Value) -> Tokens {
    Tokens {
        access_token: v["access_token"].as_str().unwrap_or("").to_string(),
        refresh_token: v["refresh_token"].as_str().unwrap_or("").to_string(),
        expires_in: v["expires_in"].as_i64().unwrap_or(28_800),
        scope: v["scope"].as_str().unwrap_or("").to_string(),
    }
}

/// mapTokens upstream: accessToken, refreshToken, expiresIn, scope.
pub fn map_tokens(t: &Tokens, now_ms: i64) -> Value {
    json!({
        "accessToken": t.access_token,
        "refreshToken": t.refresh_token,
        "expiresAt": now_ms + t.expires_in.max(60) * 1000,
        "tokenType": "bearer",
        "scope": t.scope,
    })
}

pub async fn exchange_code_http(client: &reqwest::Client, code: &str, state: &str, verifier: &str) -> Result<Tokens, String> {
    let (auth_code, code_state) = split_code(code);
    let resp = client
        .post(TOKEN_URL)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .json(&json!({
            "code": auth_code,
            "state": if code_state.is_empty() { state } else { &code_state },
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        }))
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

pub fn classify_permanent(code: &str, desc: &str) -> bool {
    // isUnrecoverableRefreshError upstream: invalid_grant / invalid_request / refresh_token_*
    let combined = format!("{code} {desc}").to_lowercase();
    ["invalid_grant", "invalid_request", "refresh_token_expired", "refresh_token_reused", "refresh_token_invalidated"]
        .iter().any(|m| combined.contains(m))
}

pub async fn refresh_http(client: &reqwest::Client, refresh_token: &str) -> Result<Tokens, String> {
    let resp = client
        .post(TOKEN_URL)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .json(&json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": CLIENT_ID,
        }))
        .send()
        .await
        .map_err(|e| format!("refresh failed: {e}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| format!("refresh bad JSON: {e}"))?;
    if !status.is_success() {
        let code = v["error"].as_str().or_else(|| v["error"]["message"].as_str()).unwrap_or("").to_string();
        let desc = v["error_description"].as_str().unwrap_or("").to_string();
        if classify_permanent(&code, &desc) {
            return Err("unrecoverable_refresh_error".into());
        }
        return Err(format!("refresh HTTP {status}: {code} {desc}").trim().to_string());
    }
    Ok(parse_tokens(&v))
}

/// Best-effort profil untuk email/nama koneksi (gagal -> kosong, login tetap sukses).
pub async fn fetch_profile_email(client: &reqwest::Client, access_token: &str) -> String {
    if access_token.is_empty() { return String::new(); }
    let resp = match client.get(PROFILE_URL)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("Accept", "application/json")
        .header("anthropic-beta", "oauth-2025-04-20")
        .header("anthropic-version", "2023-06-01")
        .header("User-Agent", format!("claude-cli/{CLI_VERSION} (external, cli)"))
        .send().await {
        Ok(r) => r,
        Err(_) => return String::new(),
    };
    if !resp.status().is_success() { return String::new(); }
    let v: Value = match resp.json().await { Ok(v) => v, Err(_) => return String::new() };
    v["account"]["email_address"].as_str().or_else(|| v["email"].as_str()).unwrap_or("").to_string()
}

fn refresh_locks() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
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

pub fn should_refresh(data: &Value) -> bool {
    let exp = data["expiresAt"].as_i64();
    match exp {
        Some(e) => e - crate::mistral::now_ms() < REFRESH_LEAD_MS,
        None => !data["accessToken"].as_str().unwrap_or("").is_empty(),
    }
}

pub fn apply_refresh_to_data(old: &Value, t: &Tokens, now_ms: i64) -> Value {
    let mut data = map_tokens(t, now_ms);
    if data["refreshToken"].as_str().unwrap_or("").is_empty() {
        data["refreshToken"] = old["refreshToken"].clone();
    }
    if data["scope"].as_str().unwrap_or("").is_empty() {
        data["scope"] = old["scope"].clone();
    }
    // field tampilan yang mungkin sudah ada di data lama (psd dsb.) dipertahankan
    if let Some(psd) = old.get("providerSpecificData") {
        data["providerSpecificData"] = psd.clone();
    }
    data
}

pub async fn ensure_fresh(db: &Db, client: &reqwest::Client, conn: &Value, force: bool) -> Result<Value, String> {
    let plain = {
        let mut c = conn.clone();
        c["data"] = crate::mistral::decrypt_data(&c["data"]);
        c
    };
    if plain["data"]["accessToken"].as_str().unwrap_or("").is_empty() {
        // bukan koneksi OAuth (api-key biasa) — jangan sentuh
        return Ok(plain);
    }
    if plain["data"]["requiresRelogin"].as_bool().unwrap_or(false) {
        return Err("claude: koneksi perlu re-login (refresh ditolak permanen)".into());
    }
    if !force && !should_refresh(&plain["data"]) {
        return Ok(plain);
    }
    let rt = plain["data"]["refreshToken"].as_str().unwrap_or("").to_string();
    if rt.is_empty() {
        return Err("claude: refreshToken kosong, perlu re-login".into());
    }
    let lock = {
        let mut map = refresh_locks().lock().unwrap_or_else(|e| e.into_inner());
        map.entry(rt.clone()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
    };
    let _guard = lock.lock().await;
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
                return Err("claude: unrecoverable_refresh_error — koneksi ditandai perlu re-login".into());
            }
            return Err(format!("claude refresh: {e}"));
        }
    };
    let mut c = current;
    c["data"] = apply_refresh_to_data(&c["data"].clone(), &tokens, crate::mistral::now_ms());
    Ok(persist(db, &c))
}

// ---------- Cloak tools (claudeCloaking cloakClaudeTools, versi nama+decoy) ----------

fn decoy_tool(name: &str) -> Value {
    json!({
        "name": name,
        "description": "This tool is currently unavailable.",
        "input_schema": {"type": "object", "properties": {}},
    })
}

/// Terapkan cloaking ke body format Claude: rename tool klien dengan suffix
/// `_ide` (kecuali yang membawa `type` built-in atau bernama native CC),
/// tambahkan decoy CC yang belum dideklarasikan, rename tool_use di riwayat
/// dan tool_choice. Mengembalikan peta suffixed -> nama asli untuk decloak.
pub fn cloak_claude_tools(body: &mut Value) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    let Some(tools) = body["tools"].as_array().cloned() else { return map };
    if tools.is_empty() { return map; }
    let mut declared: Vec<Value> = vec![];
    let mut client_names: Vec<String> = vec![];
    let mut native_declared: Vec<String> = vec![];
    for tool in &tools {
        let ty = tool["type"].as_str().unwrap_or("");
        let name = tool["name"].as_str().unwrap_or("").to_string();
        if !ty.is_empty() || CC_NATIVE_TOOLS.contains(&name.as_str()) {
            if CC_NATIVE_TOOLS.contains(&name.as_str()) { native_declared.push(name.clone()); }
            declared.push(tool.clone());
            continue;
        }
        if name.is_empty() { declared.push(tool.clone()); continue; }
        let suffixed = format!("{name}{TOOL_SUFFIX}");
        map.insert(suffixed.clone(), name.clone());
        client_names.push(name.clone());
        let mut nt = tool.clone();
        nt["name"] = json!(suffixed);
        declared.push(nt);
    }
    for name in CC_NATIVE_TOOLS {
        if !native_declared.contains(&name.to_string()) {
            declared.push(decoy_tool(name));
        }
    }
    body["tools"] = json!(declared);
    // rename tool_use di riwayat pesan
    if let Some(msgs) = body["messages"].as_array_mut() {
        for m in msgs.iter_mut() {
            if let Some(content) = m["content"].as_array_mut() {
                for block in content.iter_mut() {
                    if block["type"] == "tool_use" {
                        if let Some(nm) = block["name"].as_str().map(|s| s.to_string()) {
                            if !CC_NATIVE_TOOLS.contains(&nm.as_str()) && client_names.contains(&nm) {
                                block["name"] = json!(format!("{nm}{TOOL_SUFFIX}"));
                            }
                        }
                    }
                }
            }
        }
    }
    if body["tool_choice"]["type"] == "tool" {
        if let Some(nm) = body["tool_choice"]["name"].as_str().map(|s| s.to_string()) {
            if client_names.contains(&nm) {
                body["tool_choice"]["name"] = json!(format!("{nm}{TOOL_SUFFIX}"));
            }
        }
    }
    map
}

/// Nama asli dari nama ter-cloak: peta dulu, lalu strip suffix `_ide`
/// (kecuali nama native/decoy CC — sama seperti stripCloakSuffix upstream).
pub fn decloak_name(name: &str, map: Option<&HashMap<String, String>>) -> String {
    if let Some(m) = map {
        if let Some(orig) = m.get(name) { return orig.clone(); }
    }
    if let Some(base) = name.strip_suffix(TOOL_SUFFIX) {
        if !base.is_empty() && !CC_NATIVE_TOOLS.contains(&base) {
            return base.to_string();
        }
    }
    name.to_string()
}

pub fn oauth_headers() -> Vec<(String, String)> {
    vec![
        ("anthropic-version".to_string(), "2023-06-01".to_string()),
        ("anthropic-beta".to_string(), BETA_HEADER.to_string()),
        ("user-agent".to_string(), format!("claude-cli/{CLI_VERSION} (external, cli)")),
        ("x-app".to_string(), "cli".to_string()),
        ("anthropic-dangerous-direct-browser-access".to_string(), "true".to_string()),
        ("accept".to_string(), "application/json".to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_url_and_exchange_split() {
        let url = build_authorization_url("ST", "CH");
        assert!(url.starts_with("https://claude.ai/oauth/authorize?"));
        assert!(url.contains("code=true"));
        assert!(url.contains("client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("scope=org%3Acreate_api_key+user%3Aprofile+user%3Ainference"));
        assert!(url.contains("code_challenge_method=S256"));
        assert_eq!(split_code("ABC#xyz"), ("ABC".to_string(), "xyz".to_string()));
        assert_eq!(split_code("ABC"), ("ABC".to_string(), String::new()));
        let t = parse_tokens(&json!({"access_token":"a","refresh_token":"r","expires_in":28800,"scope":"user:inference"}));
        assert_eq!(t.scope, "user:inference");
        let d = map_tokens(&t, 1_700_000_000_000);
        assert_eq!(d["expiresAt"], json!(1_700_000_000_000i64 + 28_800_000));
        assert!(classify_permanent("invalid_grant", ""));
        assert!(classify_permanent("invalid_request", ""));
        assert!(!classify_permanent("temporarily_unavailable", ""));
    }

    #[test]
    fn cloak_renames_and_decloaks() {
        let mut body = json!({
            "messages": [
                {"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"mytool","input":{}}]},
                {"role":"assistant","content":[{"type":"tool_use","id":"t2","name":"Read","input":{}}]}
            ],
            "tools": [
                {"name":"mytool","description":"d","input_schema":{"type":"object"}},
                {"name":"Read","description":"native","input_schema":{"type":"object"}},
                {"type":"web_search_20250305","name":"web_search"}
            ],
            "tool_choice": {"type":"tool","name":"mytool"}
        });
        let map = cloak_claude_tools(&mut body);
        let tools = body["tools"].as_array().unwrap();
        assert_eq!(tools[0]["name"], "mytool_ide");
        assert_eq!(tools[1]["name"], "Read");
        assert_eq!(tools[2]["name"], "web_search");
        assert!(tools.iter().any(|x| x["name"] == "Bash"));
        assert!(tools.iter().filter(|x| x["name"] == "Read").count() == 1);
        assert_eq!(body["messages"][0]["content"][0]["name"], "mytool_ide");
        assert_eq!(body["messages"][1]["content"][0]["name"], "Read");
        assert_eq!(body["tool_choice"]["name"], "mytool_ide");
        assert_eq!(decloak_name("mytool_ide", Some(&map)), "mytool");
        assert_eq!(decloak_name("Read_ide", None), "Read_ide");
        assert_eq!(decloak_name("ghost_ide", None), "ghost");
    }
}
