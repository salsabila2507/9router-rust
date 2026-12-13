//! System One smart routing — port dari upstream:
//! - `open-sse/services/systemoneRouter.js` (extractPromptState, kriteria,
//!   parse jawaban, orderModelsByChoice, sticky sesi 2 jam/5000)
//! - `src/sse/services/systemoneRouter.js` resolveSmartChoice (timeout 8s, fail-open)
//! - `open-sse/handlers/systemoneCore.js` (URL per provider, headers, auth)

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const DEFAULT_ROUTER_MODEL: &str = "oc/jev-1.13-free";
pub const TIMEOUT_MS: u64 = 8000;
pub const MAX_STATE_CHARS: usize = 2000;
pub const STICKY_TTL_MS: i64 = 2 * 60 * 60 * 1000;
pub const MAX_STICKY_SESSIONS: usize = 5000;

#[derive(Debug, Clone)]
pub struct SmartResult {
    pub choice: String,
    pub confidence: Option<f64>,
    pub probabilities: Option<HashMap<String, f64>>,
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts.iter().map(|p| {
            if let Some(t) = p["text"].as_str() { t.to_string() }
            else if let Some(s) = p.as_str() { s.to_string() }
            else { String::new() }
        }).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}

/// extractPromptState upstream: pesan user terakhir (truncate 2000), fallback pesan terakhir/prompt/input.
pub fn extract_prompt_state(body: &Value) -> String {
    let msgs = body["messages"].as_array().or_else(|| body["input"].as_array());
    if let Some(msgs) = msgs {
        if !msgs.is_empty() {
            for m in msgs.iter().rev() {
                let role = m["role"].as_str().unwrap_or("");
                if role == "user" || m["type"] == "message" || (role.is_empty() && m.get("content").is_some()) {
                    let t = text_of(&m["content"]).trim().to_string();
                    if !t.is_empty() { return t.chars().take(MAX_STATE_CHARS).collect(); }
                }
            }
            let last = msgs.last().unwrap();
            let t = text_of(&last["content"]).trim().to_string();
            if !t.is_empty() { return t.chars().take(MAX_STATE_CHARS).collect(); }
        }
    }
    if let Some(s) = body["prompt"].as_str() {
        if !s.trim().is_empty() { return s.trim().chars().take(MAX_STATE_CHARS).collect(); }
    }
    if let Some(s) = body["input"].as_str() {
        if !s.trim().is_empty() { return s.trim().chars().take(MAX_STATE_CHARS).collect(); }
    }
    String::new()
}

pub fn build_criteria(models: &[String]) -> Map<String, Value> {
    let mut m = Map::new();
    for model in models {
        let t = model.trim();
        if !t.is_empty() { m.insert(t.to_string(), Value::Null); }
    }
    m
}

pub fn parse_route_answer(json: &Value) -> Option<SmartResult> {
    let route = &json["answers"]["route"];
    if !route.is_object() { return None; }
    let choice = route["choice"].as_str().map(|s| s.trim().to_string()).unwrap_or_default();
    if choice.is_empty() { return None; }
    let confidence = route["confidence"].as_f64().filter(|v| v.is_finite());
    let mut probabilities: Option<HashMap<String, f64>> = None;
    if let Some(obj) = route["probabilities"].as_object() {
        let mut map: HashMap<String, f64> = HashMap::new();
        for (k, v) in obj {
            let n = v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()));
            if let Some(n) = n { if n.is_finite() { map.insert(k.clone(), n); } }
        }
        probabilities = Some(map);
    }
    Some(SmartResult { choice, confidence, probabilities })
}

/// orderModelsByChoice upstream: choice di depan, sisanya urut probabilitas desc (stabil).
pub fn order_by_choice(models: &[String], result: &SmartResult) -> Vec<String> {
    if models.len() <= 1 || !models.iter().any(|m| m == &result.choice) {
        return models.to_vec();
    }
    let mut others: Vec<String> = models.iter().filter(|m| *m != &result.choice).cloned().collect();
    if let Some(probs) = &result.probabilities {
        others.sort_by(|a, b| {
            let pa = probs.get(a).copied().unwrap_or(0.0);
            let pb = probs.get(b).copied().unwrap_or(0.0);
            pb.partial_cmp(&pa).unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    let mut out = vec![result.choice.clone()];
    out.extend(others);
    out
}

// ---------- sticky sesi (comboName:sessionId -> (model,lastUsedMs)) ----------

pub type StickyStore = HashMap<String, (String, i64)>;

pub fn get_sticky(store: &mut StickyStore, combo: &str, session: &str, models: &[String], now: i64) -> Option<String> {
    if session.is_empty() || combo.is_empty() { return None; }
    let key = format!("{combo}:{session}");
    let (model, last) = store.get(&key)?.clone();
    if now - last > STICKY_TTL_MS {
        store.remove(&key);
        return None;
    }
    if !models.iter().any(|m| m == &model) {
        store.remove(&key);
        return None;
    }
    store.insert(key, (model.clone(), now));
    Some(model)
}

pub fn set_sticky(store: &mut StickyStore, combo: &str, session: &str, model: &str, now: i64) {
    if session.is_empty() || combo.is_empty() || model.is_empty() { return; }
    if store.len() >= MAX_STICKY_SESSIONS {
        store.retain(|_, v| now - v.1 <= STICKY_TTL_MS);
        if store.len() >= MAX_STICKY_SESSIONS {
            let mut entries: Vec<(String, i64)> = store.iter().map(|(k, v)| (k.clone(), v.1)).collect();
            entries.sort_by_key(|(_, t)| *t);
            let drop_n = entries.len() / 4;
            for (k, _) in entries.into_iter().take(drop_n) { store.remove(&k); }
        }
    }
    store.insert(format!("{combo}:{session}"), (model.to_string(), now));
}

// ---------- System One endpoint per provider (registry systemoneConfig) ----------

pub struct SysOneCfg {
    pub url_template: String,
    pub headers: Vec<(String, String)>,
    pub needs_session: bool,
    pub auth: &'static str, // "public" | "connkey"
}

pub fn systemone_config(provider: &str) -> Option<SysOneCfg> {
    match provider {
        "opencode" => Some(SysOneCfg {
            url_template: "https://opencode.ai/inference/v1/systemone".into(),
            headers: vec![
                ("x-opencode-client".into(), "desktop".into()),
                ("User-Agent".into(), "opencode/1.19.4 ai-sdk/provider-utils/4.0.23 runtime/bun/1.4.4".into()),
            ],
            needs_session: true,
            auth: "public",
        }),
        "opencode-zen" => Some(SysOneCfg {
            url_template: "https://opencode.ai/zen/v1/systemone".into(),
            headers: vec![
                ("x-opencode-client".into(), "desktop".into()),
                ("User-Agent".into(), "opencode/1.19.4 ai-sdk/provider-utils/4.0.23 runtime/bun/1.4.4".into()),
            ],
            needs_session: true,
            auth: "connkey",
        }),
        "openrouter" => Some(SysOneCfg {
            url_template: "https://openrouter.ai/api/v1/systemone".into(),
            headers: vec![
                ("HTTP-Referer".into(), "https://endpoint-proxy.local".into()),
                ("X-Title".into(), "Endpoint Proxy".into()),
            ],
            needs_session: false,
            auth: "connkey",
        }),
        "cloudflare-ai" => Some(SysOneCfg {
            url_template: "https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/run/{model}".into(),
            headers: vec![],
            needs_session: false,
            auth: "connkey",
        }),
        _ => None,
    }
}

fn token_from_conn(conn: &Value) -> String {
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    plain["apiKey"].as_str().or_else(|| plain["accessToken"].as_str()).unwrap_or("").to_string()
}

/// resolveSmartChoice: fail-open, semua kegagalan -> None.
pub async fn resolve_smart_choice(
    state: &crate::chat::AppState,
    body: &Value,
    models: &[String],
    router_model: &str,
) -> Option<SmartResult> {
    if models.len() <= 1 { return None; }
    let target_raw = if router_model.trim().is_empty() { DEFAULT_ROUTER_MODEL } else { router_model.trim() };
    let Some((alias, model)) = target_raw.split_once('/') else { return None };
    let provider = crate::registry::canonical_provider(alias);
    let cfg = systemone_config(&provider)?;
    let state_text = extract_prompt_state(body);
    if state_text.is_empty() { return None; }
    let criteria = build_criteria(models);
    if criteria.is_empty() { return None; }

    // kredensial: lane gratis opencode membawa token "public"; selain itu koneksi aktif pertama
    let mut token = String::new();
    let mut psd_base: Option<String> = None;
    let mut psd_account: Option<String> = None;
    if cfg.auth == "public" {
        token = "public".to_string();
    } else {
        let conn = state.db.active_connections(&provider).into_iter().next()?;
        // refresh bila provider punya mekanisme refreshnya
        let conn = match provider.as_str() {
            "mistral-oauth" => crate::mistral::ensure_fresh(&state.db, &state.client, &conn, false).await.ok().unwrap_or(conn),
            "codex" => crate::codex::ensure_fresh(&state.db, &state.client, &conn, false).await.ok().unwrap_or(conn),
            "claude" => crate::anthropic::ensure_fresh(&state.db, &state.client, &conn, false).await.ok().unwrap_or(conn),
            _ => conn,
        };
        token = token_from_conn(&conn);
        let plain = crate::mistral::decrypt_data(&conn["data"]);
        psd_base = plain["providerSpecificData"]["baseUrl"].as_str().map(|s| s.to_string());
        psd_account = plain["providerSpecificData"]["accountId"].as_str().map(|s| s.to_string());
    }

    let mut url = cfg.url_template.clone();
    if let Some(ov) = &psd_base {
        if ov.starts_with("https://") || ov.starts_with("http://") {
            url = ov.trim_end_matches('/').to_string();
        }
    }
    if url.contains("{accountId}") {
        let acct = psd_account?;
        url = url.replace("{accountId}", &acct);
    }
    if url.contains("{model}") {
        url = url.replace("{model}", model);
    }

    let mut rb = state.client.post(&url)
        .header("Content-Type", "application/json")
        .timeout(std::time::Duration::from_millis(TIMEOUT_MS));
    if !token.is_empty() {
        rb = rb.bearer_auth(&token);
    }
    for (k, v) in &cfg.headers {
        rb = rb.header(k.clone(), v.clone());
    }
    if cfg.needs_session {
        rb = rb.header("x-opencode-session", uuid::Uuid::new_v4().simple().to_string());
    }
    let req_body = json!({
        "model": model,
        "state": state_text,
        "questions": {
            "route": {
                "type": "choice",
                "instructions": "Which of these configured models is the most appropriate for this request?",
                "criteria": criteria,
            }
        }
    });
    let resp = rb.json(&req_body).send().await.ok()?;
    if !resp.status().is_success() { return None; }
    let j: Value = resp.json().await.ok()?;
    parse_route_answer(&j)
}

/// Fallback session id untuk sticky: header/body eksplisit, selain itu hash percakapan
/// agar sticky tetap per-koversasi seperti tujuan aslinya (prompt cache).
pub fn session_fallback(body: &Value) -> String {
    let text = extract_prompt_state(body);
    if text.is_empty() { return String::new(); }
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    format!("conv-{}", &hex(&h.finalize())[..16])
}

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_state_and_parse() {
        let body = json!({"messages":[
            {"role":"system","content":"sys"},
            {"role":"user","content":"first"},
            {"role":"assistant","content":"ok"},
            {"role":"user","content":[{"type":"text","text":"latest question"}]}
        ]});
        assert_eq!(extract_prompt_state(&body), "latest question");
        let parsed = parse_route_answer(&json!({"answers":{"route":{"choice":"b","confidence":0.9,"probabilities":{"b":0.9,"a":0.1}}}})).unwrap();
        assert_eq!(parsed.choice, "b");
        assert_eq!(parsed.confidence, Some(0.9));
        let ordered = order_by_choice(&["a".into(), "b".into(), "c".into()], &parsed);
        assert_eq!(ordered, vec!["b", "a", "c"]);
        assert!(parse_route_answer(&json!({"answers":{}})).is_none());
    }

    #[test]
    fn sticky_ttl_and_touch() {
        let mut store: StickyStore = HashMap::new();
        let models = vec!["m1".to_string(), "m2".to_string()];
        set_sticky(&mut store, "combo", "sess", "m1", 1_000);
        assert_eq!(get_sticky(&mut store, "combo", "sess", &models, 2_000).as_deref(), Some("m1"));
        // kedaluwarsa setelah 2 jam
        assert_eq!(get_sticky(&mut store, "combo", "sess", &models, 2_000 + STICKY_TTL_MS + 1), None);
        // model sudah tidak ada di combo -> hapus
        set_sticky(&mut store, "combo", "sess", "gone", 5_000);
        assert_eq!(get_sticky(&mut store, "combo", "sess", &models, 6_000), None);
        assert!(store.is_empty());
    }

    #[test]
    fn criteria_and_config() {
        let c = build_criteria(&["a/b".into(), " ".into(), "c".into()]);
        assert_eq!(c.len(), 2);
        assert!(c["a/b"].is_null());
        assert!(systemone_config("opencode").is_some());
        assert!(systemone_config("opencode-zen").is_some());
        assert!(systemone_config("mistral-oauth").is_none());
    }
}
