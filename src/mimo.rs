//! MiMo Code Free executor — port dari `open-sse/executors/mimo-free.js`:
//! bootstrap JWT (fingerprint mesin) + marker sistem anti-abuse + session affinity.
//! Catatan: channel free Xiaomi sudah berakhir di upstream (bootstrap 404 saat
//! diverifikasi) — executor tetap diport apa adanya; registry upstream menandainya hidden.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};

pub const PROVIDER_ID: &str = "mimo-free";
pub const BOOTSTRAP_URL: &str = "https://api.xiaomimimo.com/api/free-ai/bootstrap";
pub const CHAT_URL: &str = "https://api.xiaomimimo.com/api/free-ai/openai/chat";
pub const SYSTEM_MARKER: &str = "You are MiMoCode, an interactive CLI tool that helps users with software engineering tasks.";
const JWT_EXPIRY_BUFFER_MS: i64 = 300_000;
const JWT_FALLBACK_TTL_MS: i64 = 3000 * 1000;

const USER_AGENTS: [&str; 3] = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
];

fn jwt_cache() -> &'static Mutex<Option<(String, i64)>> {
    static CACHE: OnceLock<Mutex<Option<(String, i64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn session_id() -> &'static str {
    static SID: OnceLock<String> = OnceLock::new();
    SID.get_or_init(|| {
        let bytes = uuid::Uuid::new_v4().into_bytes();
        let chars: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let suffix: String = (0..24).map(|i| chars[(bytes[i % 16] as usize) % 36] as char).collect();
        format!("ses_{suffix}")
    })
}

pub fn session_affinity() -> &'static str { session_id() }

fn fingerprint() -> String {
    let username = std::env::var("USER").unwrap_or_else(|_| "unknown-user".into());
    let hostname = std::env::var("HOSTNAME").unwrap_or_else(|_| {
        std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown-host".into())
    });
    let cpu = std::fs::read_to_string("/proc/cpuinfo").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("model name")).map(|l| l.split(':').nth(1).unwrap_or("unknown-cpu").trim().to_string()))
        .unwrap_or_else(|| "unknown-cpu".to_string());
    let arch = match std::env::consts::ARCH { "x86_64" => "x64", other => other };
    let seed = format!("{hostname}|{}|{arch}|{cpu}|{username}", std::env::consts::OS);
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_jwt_exp(jwt: &str) -> i64 {
    let part = jwt.split('.').nth(1).unwrap_or("");
    let mut s = part.replace('-', "+").replace('_', "/");
    while s.len() % 4 != 0 { s.push('='); }
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    if let Ok(bytes) = B64.decode(s) {
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(exp) = v["exp"].as_i64() { return exp * 1000; }
        }
    }
    crate::mistral::now_ms() + JWT_FALLBACK_TTL_MS
}

pub fn reset_jwt_cache() {
    *jwt_cache().lock().unwrap_or_else(|e| e.into_inner()) = None;
}

pub async fn ensure_jwt(client: &reqwest::Client) -> Result<String, String> {
    {
        let cache = jwt_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((jwt, exp)) = cache.as_ref() {
            if crate::mistral::now_ms() < *exp - JWT_EXPIRY_BUFFER_MS {
                return Ok(jwt.clone());
            }
        }
    }
    let ua = USER_AGENTS[(crate::mistral::now_ms() as usize) % USER_AGENTS.len()];
    let resp = client.post(BOOTSTRAP_URL)
        .header("Content-Type", "application/json")
        .header("User-Agent", ua)
        .json(&json!({"client": fingerprint()}))
        .send().await.map_err(|e| format!("MiMo bootstrap failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("MiMo bootstrap failed: HTTP {}", resp.status()));
    }
    let v: Value = resp.json().await.map_err(|e| format!("MiMo bootstrap bad JSON: {e}"))?;
    let jwt = v["jwt"].as_str().unwrap_or("").to_string();
    if jwt.is_empty() {
        return Err("MiMo bootstrap returned no JWT".into());
    }
    let exp = parse_jwt_exp(&jwt);
    *jwt_cache().lock().unwrap_or_else(|e| e.into_inner()) = Some((jwt.clone(), exp));
    Ok(jwt)
}

/// injectSystemMarker upstream: prepend system marker bila belum ada (idempoten).
pub fn inject_system_marker(body: &mut Value) {
    let has = body["messages"].as_array().map(|ms| ms.iter().any(|m| {
        m["role"] == "system" && m["content"].as_str().map(|c| c.contains(SYSTEM_MARKER)).unwrap_or(false)
    })).unwrap_or(false);
    if has { return; }
    let msgs = body["messages"].as_array_mut();
    match msgs {
        Some(arr) => arr.insert(0, json!({"role": "system", "content": SYSTEM_MARKER})),
        None => { body["messages"] = json!([{"role": "system", "content": SYSTEM_MARKER}]); }
    }
}

pub fn headers_for(jwt: &str) -> Vec<(String, String)> {
    let ua = USER_AGENTS[(crate::mistral::now_ms() as usize) % USER_AGENTS.len()];
    vec![
        ("authorization".to_string(), format!("Bearer {jwt}")),
        ("content-type".to_string(), "application/json".to_string()),
        ("x-mimo-source".to_string(), "mimocode-cli-free".to_string()),
        ("user-agent".to_string(), ua.to_string()),
        ("x-session-affinity".to_string(), session_affinity().to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_injection_idempotent() {
        let mut b = json!({"messages":[{"role":"user","content":"hi"}]});
        inject_system_marker(&mut b);
        inject_system_marker(&mut b);
        let msgs = b["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2);
        assert!(msgs[0]["content"].as_str().unwrap().contains(SYSTEM_MARKER));
        assert!(session_affinity().starts_with("ses_"));
        assert_eq!(session_affinity().len(), 28);
    }
}
