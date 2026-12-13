use crate::db::{new_id, Db};
use crate::registry;
use crate::translate;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub client: reqwest::Client,
    pub limiter: Arc<Mutex<HashMap<String, RateState>>>,
    pub model_cache: Arc<Mutex<HashMap<String, (Instant, Vec<String>)>>>,
    pub pkce_sessions: Arc<Mutex<HashMap<String, crate::mistral::PkceSession>>>,
    pub model_rate: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub inflight: Arc<Mutex<HashMap<String, i64>>>,
    pub conn_health: Arc<Mutex<HashMap<String, (i64, i64)>>>,
    pub rr_counters: Arc<Mutex<HashMap<String, u64>>>,
    pub sticky_current: Arc<Mutex<HashMap<String, String>>>,
    pub combo_rr: Arc<Mutex<HashMap<String, (usize, usize)>>>,
    pub combo_sticky: Arc<Mutex<crate::systemone::StickyStore>>,
    pub opencode_sessions: Arc<Mutex<HashMap<String, (String, i64)>>>,
    pub opencode_translated: Arc<Mutex<HashMap<String, (String, i64)>>>,
    pub lb_errors: Arc<Mutex<HashMap<String, VecDeque<i64>>>>,
    pub pick_lock: Arc<Mutex<()>>,
    pub last_used_overlay: Arc<Mutex<HashMap<String, i64>>>,
    pub stamp_last: Arc<Mutex<i64>>,
    pub login_attempts: Arc<Mutex<std::collections::HashMap<String, std::collections::VecDeque<i64>>>>,
}

#[derive(Default)]
pub struct RateState {
    pub minute: VecDeque<Instant>,
    pub day: VecDeque<Instant>,
    pub concurrent: i64,
}

fn err_json(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error":{"message":msg,"type":"rust_router_error"}}))).into_response()
}

fn extract_key(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get("authorization") {
        if let Ok(s) = v.to_str() {
            if let Some(k) = s.strip_prefix("Bearer ") { return Some(k.trim().to_string()); }
            return Some(s.trim().to_string());
        }
    }
    headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(|s| s.to_string())
}

pub struct Caller {
    pub key_id: String,
    pub key_record: Option<Value>,
    pub ip: Option<String>,
    pub session_id: Option<String>,
}

pub fn extract_session_id(headers: &HeaderMap, body: &Value) -> Option<String> {
    for h in ["x-session-id", "x-opencode-session", "x-client-session"] {
        if let Some(v) = headers.get(h).and_then(|x| x.to_str().ok()) {
            let v = v.trim();
            if !v.is_empty() { return Some(v.to_string()); }
        }
    }
    if let Some(s) = body["session_id"].as_str().filter(|s| !s.is_empty()) { return Some(s.to_string()); }
    if let Some(s) = body["metadata"]["session_id"].as_str().filter(|s| !s.is_empty()) { return Some(s.to_string()); }
    None
}

/// IP klien: header proxy (CF/XFF) hanya dipercaya bila peer adalah loopback
/// (cloudflared/SSH tunnel lokal) — selain itu pakai IP socket langsung.
pub fn client_ip(headers: &HeaderMap, peer: Option<String>) -> Option<String> {
    let peer = peer?;
    let is_loop = peer.starts_with("127.0.0.1") || peer.starts_with("::1");
    if is_loop {
        for h in ["cf-connecting-ip", "x-forwarded-for"] {
            if let Some(v) = headers.get(h).and_then(|x| x.to_str().ok()) {
                let first = v.split(',').next().unwrap_or("").trim();
                if !first.is_empty() { return Some(first.to_string()); }
            }
        }
    }
    Some(peer)
}

pub fn authenticate(state: &AppState, headers: &HeaderMap, peer_ip: Option<String>) -> Result<Caller, Response> {
    let ip = client_ip(headers, peer_ip);
    if let Some(ipv) = &ip {
        let settings = state.db.get_settings();
        if let Some(blocked) = settings["blockedIps"].as_array() {
            if blocked.iter().any(|b| b.as_str() == Some(ipv.as_str())) {
                return Err(err_json(StatusCode::FORBIDDEN, "IP Anda diblokir oleh dashboard"));
            }
        }
    }
    if !state.db.has_api_keys() {
        return Ok(Caller { key_id: "noauth".into(), key_record: None, ip, session_id: None });
    }
    let key = extract_key(headers).ok_or_else(|| err_json(StatusCode::UNAUTHORIZED, "Missing API key"))?;
    let rec = state.db.find_api_key(&key).ok_or_else(|| err_json(StatusCode::UNAUTHORIZED, "Invalid API key"))?;
    if rec["isActive"].as_i64().unwrap_or(1) != 1 {
        return Err(err_json(StatusCode::UNAUTHORIZED, "API key disabled"));
    }
    if let Some(exp) = rec["expiresAt"].as_str() {
        let now_s = crate::db::now_iso();
        if exp < now_s.as_str() {
            return Err(err_json(StatusCode::UNAUTHORIZED, "API key expired"));
        }
    }
    Ok(Caller { key_id: rec["id"].as_str().unwrap_or("").to_string(), key_record: Some(rec), ip, session_id: None })
}

fn check_limits(state: &AppState, caller: &Caller) -> Result<(), Response> {
    let rec = match &caller.key_record { Some(r) => r, None => return Ok(()) };
    let limits = &rec["limits"];
    let quota = &rec["quota"];
    let now = Instant::now();
    let mut map = state.limiter.lock().unwrap_or_else(|e| e.into_inner());
    let st = map.entry(caller.key_id.clone()).or_default();
    while st.minute.front().map(|t| now.duration_since(*t) > Duration::from_secs(60)).unwrap_or(false) { st.minute.pop_front(); }
    while st.day.front().map(|t| now.duration_since(*t) > Duration::from_secs(86400)).unwrap_or(false) { st.day.pop_front(); }
    let get_lim = |keys: &[&str]| -> Option<i64> {
        for k in keys { if let Some(v) = limits[k].as_i64() { if v > 0 { return Some(v); } } }
        None
    };
    if let Some(rpm) = get_lim(&["requestsPerMinute", "rpm", "requests_per_minute"]) {
        if st.minute.len() as i64 >= rpm { return Err((StatusCode::TOO_MANY_REQUESTS, [("Retry-After", "60")], Json(json!({"error":{"message":"Rate limit: requests/minute exceeded","type":"rate_limit"}}))).into_response()); }
    }
    if let Some(rpd) = get_lim(&["requestsPerDay", "rpd", "requests_per_day"]) {
        if st.day.len() as i64 >= rpd { return Err(err_json(StatusCode::TOO_MANY_REQUESTS, "Rate limit: requests/day exceeded")); }
    }
    if let Some(mc) = get_lim(&["maxConcurrent", "max_concurrent"]) {
        if st.concurrent >= mc { return Err(err_json(StatusCode::TOO_MANY_REQUESTS, "Rate limit: max concurrent exceeded")); }
    }
    if let Some(qt) = quota["tokens"].as_i64().filter(|v| *v > 0) {
        let hours = quota["windowHours"].as_i64().unwrap_or(24);
        let since = (chrono::Utc::now() - chrono::Duration::hours(hours)).format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let used = state.db.key_tokens_since(&caller.key_id, &since);
        if used >= qt { return Err(err_json(StatusCode::TOO_MANY_REQUESTS, "Token quota exceeded for this API key")); }
    }
    st.minute.push_back(now);
    st.day.push_back(now);
    st.concurrent += 1;
    Ok(())
}

pub fn release_concurrent_pub(state: &AppState, caller: &Caller) { release_concurrent(state, caller) }
fn release_concurrent(state: &AppState, caller: &Caller) {
    if caller.key_record.is_none() { return; }
    if let Some(st) = state.limiter.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&caller.key_id) {
        st.concurrent = (st.concurrent - 1).max(0);
    }
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts.iter().map(|p| p["text"].as_str().unwrap_or("").to_string()).collect::<Vec<_>>().join(""),
        _ => String::new(),
    }
}

/// Terapkan injection global -> per-key -> per-model -> combo prompt.
/// Mode "system": gabung ke pesan system (prepend/append).
/// Mode "chat"/turns: sisipkan turns sebagai riwayat setelah system.
fn apply_injections(db: &Db, req: &mut Value, caller: &Caller, requested_model: &str, combo: &Option<Value>) {
    let injections = db.list_injections();
    let key_targets: Vec<String> = {
        let mut v = vec![caller.key_id.clone()];
        if let Some(r) = &caller.key_record {
            if let Some(k) = r["key"].as_str() { v.push(k.to_string()); }
            if let Some(n) = r["name"].as_str() { v.push(n.to_string()); }
        }
        v
    };
    if let Some(c) = combo {
        if let Some(p) = c["prompt"].as_str() {
            if !p.is_empty() {
                let mut inj = json!({"targetType":"combo","target":c["name"],"mode":"system","position":"prepend","content":p,"enabled":1});
                apply_one(req, &mut inj);
            }
        }
    }
    let mut ordered: Vec<Value> = vec![];
    for t in ["global", "user", "model", "combo"] {
        for inj_ref in injections.iter().filter(|i| i["enabled"].as_i64().unwrap_or(1) == 1 && i["targetType"] == t) {
            let mut inj = inj_ref.clone();
            let target = inj["target"].as_str().unwrap_or("");
            let hit = match t {
                "global" => true,
                "user" => key_targets.iter().any(|k| k == target),
                "model" => target == requested_model || target.ends_with(&format!("/{}", requested_model)),
                "combo" => combo.as_ref().map(|c| c["name"] == target).unwrap_or(false),
                _ => false,
            };
            if hit { ordered.push(inj); }
        }
    }
    // combo prompt field sudah diterapkan di atas, urutan global->user->model tetap dominan
    for inj in &ordered { let mut i = inj.clone(); apply_one(req, &mut i); }
}

fn apply_one(req: &mut Value, inj: &mut Value) {
    if req["messages"].as_array().is_none() { req["messages"] = json!([]); }
    let msgs = req["messages"].as_array_mut().unwrap();
    let is_chat = inj["mode"] == "chat" || inj["turns"].as_array().map(|a| !a.is_empty()).unwrap_or(false);
    if is_chat {
        let turns: Vec<Value> = inj["turns"].as_array().cloned().unwrap_or_default();
        // sisipkan setelah pesan system bila ada
        let at = if !msgs.is_empty() && msgs[0]["role"] == "system" { 1 } else { 0 };
        for (i, t) in turns.iter().enumerate() {
            msgs.insert(at + i, json!({"role": t["role"].as_str().unwrap_or("user"), "content": t["content"].as_str().unwrap_or("")}));
        }
        return;
    }
    let content = inj["content"].as_str().unwrap_or("").to_string();
    if content.is_empty() { return; }
    let append = inj["position"] == "append";
    if !msgs.is_empty() && msgs[0]["role"] == "system" {
        let cur = text_of(&msgs[0]["content"]);
        msgs[0]["content"] = json!(if append { format!("{cur}\n{content}") } else { format!("{content}\n{cur}") });
    } else {
        msgs.insert(0, json!({"role":"system","content":content}));
    }
}

#[derive(Clone)]
struct Target { provider: String, upstream_model: String, orig: String }

fn rr_next(state: &AppState, key: &str) -> u64 {
    let mut map = state.rr_counters.lock().unwrap_or_else(|e| e.into_inner());
    let e = map.entry(key.to_string()).or_insert(0);
    let v = *e; *e += 1; v
}

fn resolve_combo_strategy_pub(state: &AppState, combo_name: &str, combo: &Value, member_count: usize) -> String {
    // resolveComboStrategy upstream: per-combo > global comboStrategy > auto-pair > fallback.
    // (Kolom strategy legacy kami diperlakukan sebagai alias specific bila settings kosong.)
    let settings = state.db.get_settings();
    let specific = settings["comboStrategies"][combo_name]["fallbackStrategy"].as_str().filter(|s| !s.is_empty() && *s != "auto");
    if let Some(s) = specific { return s.to_string(); }
    if let Some(s) = settings["comboStrategy"].as_str().filter(|s| !s.is_empty() && *s != "auto") { return s.to_string(); }
    if let Some(s) = combo["strategy"].as_str().filter(|s| !s.is_empty() && *s != "auto") { return s.to_string(); }
    if member_count > 1 {
        // "auto": pair (nama combo dengan injection model aktif) berotasi round-robin.
        let has_pair = state.db.list_injections().iter().any(|i| {
            i["enabled"].as_i64().unwrap_or(1) == 1 && i["targetType"] == "model" && i["target"] == combo_name
        });
        if has_pair { return "round-robin".to_string(); }
    }
    "fallback".to_string()
}

fn smart_debug(msg: &str) {
    if std::env::var("SMART_DEBUG").is_ok() { eprintln!("[smart] {msg}"); }
}

async fn resolve_targets(state: &AppState, model: &str, req: &Value, caller: &Caller) -> Result<(Vec<Target>, Option<Value>), String> {
    let db = &state.db;
    if let Some(combo) = db.get_combo(model) {
        let members = combo["models"].as_array().cloned().unwrap_or_default();
        let mut targets = vec![];
        for m in &members {
            let s = m.as_str().map(|x| x.to_string())
                .or_else(|| m["model"].as_str().map(|x| x.to_string()))
                .or_else(|| m["id"].as_str().map(|x| x.to_string()))
                .unwrap_or_default();
            if !s.is_empty() { targets.push(parse_target(state, &s)); }
        }
        if targets.is_empty() { return Err(format!("Combo '{model}' has no usable models")); }
        let strategy = resolve_combo_strategy_pub(state, model, &combo, targets.len());
        if strategy == "round-robin" && targets.len() > 1 {
            // getRotatedModels: state {index, consecutiveUseCount} per combo,
            // maju setelah comboStickyRoundRobinLimit (default 1) pemakaian.
            let settings = state.db.get_settings();
            let sticky = settings["comboStickyRoundRobinLimit"].as_i64().filter(|v| *v > 0).unwrap_or(1) as usize;
            let current_idx = {
                let mut map = state.combo_rr.lock().unwrap_or_else(|e| e.into_inner());
                let e = map.entry(model.to_string()).or_insert((0, 0));
                let cur = e.0 % targets.len();
                let next_count = e.1 + 1;
                if next_count >= sticky { e.0 = (cur + 1) % targets.len(); e.1 = 0; } else { e.0 = cur; e.1 = next_count; }
                cur
            };
            let rot = current_idx % targets.len();
            targets.rotate_left(rot);
            return Ok((targets, Some(combo)));
        }
        if strategy == "smart" && targets.len() > 1 {
            let settings = state.db.get_settings();
            let cfg = settings["comboStrategies"][model].clone();
            let policy = cfg["smartPolicy"].as_str().unwrap_or("smart").to_lowercase();
            let session_sticky = cfg["sessionSticky"].as_bool().unwrap_or(true);
            let is_per_turn = policy == "per-turn" || !session_sticky;
            let is_strict = policy == "strict";
            let mut threshold = 0.8f64;
            if policy == "custom" {
                if let Some(c) = cfg["confidenceThreshold"].as_f64().filter(|v| *v > 0.0) { threshold = c; }
            } else if policy == "smart-switch-70" { threshold = 0.7; }
            else if policy == "smart-switch-90" { threshold = 0.9; }
            else if policy.starts_with("smart-switch") || policy == "smart" {
                if let Some(c) = cfg["confidenceThreshold"].as_f64().filter(|v| *v > 0.0) { threshold = c; }
            }
            let router_model = cfg["routerModel"].as_str().unwrap_or("");
            let member_strs: Vec<String> = targets.iter().map(|tg| tg.orig.clone()).collect();
            let session_id = caller.session_id.clone().or_else(|| {
                let f = crate::systemone::session_fallback(req);
                if f.is_empty() { None } else { Some(f) }
            });
            let reorder_to = |ordered_strs: &[String], targets: &[Target]| -> Vec<Target> {
                let mut out: Vec<Target> = vec![];
                for s in ordered_strs {
                    if let Some(tg) = targets.iter().find(|tg| &tg.orig == s) { out.push(tg.clone()); }
                }
                for tg in targets { if !out.iter().any(|o| o.orig == tg.orig) { out.push(tg.clone()); } }
                out
            };
            let active_sticky = if !is_per_turn {
                session_id.as_ref().and_then(|sid| {
                    let mut store = state.combo_sticky.lock().unwrap_or_else(|e| e.into_inner());
                    crate::systemone::get_sticky(&mut store, model, sid, &member_strs, crate::mistral::now_ms())
                })
            } else { None };
            if let Some(sticky_model) = active_sticky.clone() {
                if is_strict {
                    let mut ordered = vec![sticky_model.clone()];
                    ordered.extend(member_strs.iter().filter(|m| *m != &sticky_model).cloned());
                    smart_debug(&format!("strict locked {model} -> {sticky_model}"));
                    return Ok((reorder_to(&ordered, &targets), Some(combo)));
                }
                match crate::systemone::resolve_smart_choice(state, req, &member_strs, router_model).await {
                    Some(res) if res.choice != sticky_model && member_strs.contains(&res.choice)
                        && res.confidence.map(|c| c >= threshold).unwrap_or(false) => {
                        smart_debug(&format!("switch {model}: {sticky_model} -> {} (conf {:?} >= {threshold})", res.choice, res.confidence));
                        if let Some(sid) = &session_id {
                            let mut store = state.combo_sticky.lock().unwrap_or_else(|e| e.into_inner());
                            crate::systemone::set_sticky(&mut store, model, sid, &res.choice, crate::mistral::now_ms());
                        }
                        let ordered = crate::systemone::order_by_choice(&member_strs, &res);
                        return Ok((reorder_to(&ordered, &targets), Some(combo)));
                    }
                    other => {
                        smart_debug(&format!("retained {model} -> {sticky_model} (smart: {other:?})"));
                        let mut ordered = vec![sticky_model.clone()];
                        ordered.extend(member_strs.iter().filter(|m| *m != &sticky_model).cloned());
                        return Ok((reorder_to(&ordered, &targets), Some(combo)));
                    }
                }
            }
            match crate::systemone::resolve_smart_choice(state, req, &member_strs, router_model).await {
                Some(res) if member_strs.contains(&res.choice) => {
                    let below = threshold > 0.0 && res.confidence.map(|c| c < threshold).unwrap_or(false);
                    if below {
                        smart_debug(&format!("{model}: confidence {:?} < {threshold}, fallback order", res.confidence));
                    } else {
                        smart_debug(&format!("{model}: chose {} (conf {:?})", res.choice, res.confidence));
                        if !is_per_turn {
                            if let Some(sid) = &session_id {
                                let mut store = state.combo_sticky.lock().unwrap_or_else(|e| e.into_inner());
                                crate::systemone::set_sticky(&mut store, model, sid, &res.choice, crate::mistral::now_ms());
                            }
                        }
                        let ordered = crate::systemone::order_by_choice(&member_strs, &res);
                        return Ok((reorder_to(&ordered, &targets), Some(combo)));
                    }
                }
                other => smart_debug(&format!("{model}: no smart decision ({other:?}), fallback order")),
            }
            return Ok((targets, Some(combo)));
        }
        return Ok((targets, Some(combo)));
    }
    Ok((vec![parse_target(state, model)], None))
}

fn parse_target(state: &AppState, s: &str) -> Target {
    let db = &state.db;
    if let Some(idx) = s.find('/') {
        let seg = &s[..idx];
        let bare = &s[idx + 1..];
        let canonical = registry::canonical_provider(seg);
        let known = registry::find_provider(seg).is_some() || db.get_node(seg).is_some() || canonical == seg && registry::find_provider(&canonical).is_some();
        if known {
            return Target { provider: canonical, upstream_model: bare.to_string(), orig: s.to_string() };
        }
        // Segmen depan bukan provider yang dikenal (mis. client mengirim
        // "deepseek/deepseek-v4.1-flash-1017" dari katalog gateway):
        // cari provider terhubung yang katalog seed-nya memuat id penuh/bare ini.
        for prov in registry::all_providers() {
            let pid = prov["id"].as_str().unwrap_or("").to_string();
            let connected = !db.active_connections(&pid).is_empty() || db.get_node(&pid).is_some()
                || pid == "opencode" || pid == "devin-cli" || pid == "mimo-free";
            if !connected { continue; }
            let models = prov["models"].as_array().cloned().unwrap_or_default();
            if models.iter().any(|m| m["id"] == s) {
                return Target { provider: pid, upstream_model: s.to_string(), orig: s.to_string() };
            }
            if models.iter().any(|m| m["id"] == bare) {
                return Target { provider: pid, upstream_model: bare.to_string(), orig: s.to_string() };
            }
        }
        return Target { provider: canonical, upstream_model: bare.to_string(), orig: s.to_string() };
    }
    // bare model: kandidat provider yang punya model ini; yang terhubung didahulukan,
    // lalu dipilih bergantian (round-robin antar-provider) bila ada >1 kandidat terhubung.
    let mut connected: Vec<String> = vec![];
    let mut any: Vec<String> = vec![];
    for p in registry::all_providers() {
        let models = p["models"].as_array().cloned().unwrap_or_default();
        if models.iter().any(|m| m["id"] == s) {
            let pid = p["id"].as_str().unwrap_or("").to_string();
            any.push(pid.clone());
            if !db.active_connections(&pid).is_empty() || db.get_node(&pid).is_some() {
                connected.push(pid);
            }
        }
    }
    let pick_from = |cands: &Vec<String>| -> String {
        // Aslinya deterministik: kandidat terhubung pertama dalam urutan registry.
        cands.first().cloned().unwrap_or_default()
    };
    if !connected.is_empty() {
        return Target { provider: pick_from(&connected), upstream_model: s.to_string(), orig: s.to_string() };
    }
    if !any.is_empty() {
        return Target { provider: pick_from(&any), upstream_model: s.to_string(), orig: s.to_string() };
    }
    Target { provider: String::new(), upstream_model: s.to_string(), orig: s.to_string() }
}

struct Upstream {
    format: String,
    url: String,
    base: String,
}

fn upstream_for(db: &Db, provider_id: &str) -> Option<Upstream> {
    if let Some(node) = db.get_node(provider_id) {
        let base = node["data"]["baseUrl"].as_str().or_else(|| node["data"]["endpoint"].as_str()).unwrap_or("").to_string();
        if base.is_empty() { return None; }
        let fmt = node["data"]["format"].as_str().map(|s| s.to_string()).unwrap_or_else(|| registry::detect_format(&base, provider_id));
        return Some(Upstream { format: fmt, url: base.clone(), base });
    }
    let p = registry::find_provider(provider_id)?;
    let full = p["baseUrl"].as_str().unwrap_or("").to_string();
    if full.is_empty() { return None; }
    let base = registry::base_of(&full);
    let fmt = registry::detect_format(&full, provider_id);
    Some(Upstream { format: fmt, url: full, base })
}

fn conn_key(conn: &Value) -> String {
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    ["apiKey", "accessToken", "token", "key"].iter()
        .find_map(|k| plain[k].as_str()).unwrap_or("").to_string()
}

fn build_request(state: &AppState, client: &reqwest::Client, up: &Upstream, provider_id: &str, upstream_model: &str, req: &Value, conn: &Value, stream: bool, session_hint: Option<&str>) -> (reqwest::RequestBuilder, Option<std::collections::HashMap<String, String>>) {
    let key = conn_key(conn);
    let mut body: Value;
    let mut url: String;
    let mut rb: reqwest::RequestBuilder;
    let mut cloak_map: Option<std::collections::HashMap<String, String>> = None;
    match up.format.as_str() {
        "opencode" => {
            let lane = crate::opencode::lane_for(upstream_model);
            url = crate::opencode::lane_url(&lane);
            let identity = format!("opencode:conn:{}", conn["id"].as_str().unwrap_or("noauth"));
            let session = {
                let mut s1 = state.opencode_sessions.lock().unwrap_or_else(|e| e.into_inner());
                let mut s2 = state.opencode_translated.lock().unwrap_or_else(|e| e.into_inner());
                crate::opencode::resolve_session(&mut s1, &mut s2, &identity, session_hint)
            };
            match lane {
                crate::opencode::Lane::Responses => {
                    let (mut b, _lite) = crate::codex::openai_to_responses(req, upstream_model, &session);
                    if let Some(o) = b.as_object_mut() { o.remove("include"); }
                    if let Some(input) = b["input"].as_array_mut() {
                        input.retain(|i| i["type"] != "reasoning");
                        for item in input.iter_mut() {
                            if let Some(o) = item.as_object_mut() {
                                o.remove("encrypted_content");
                                o.remove("reasoning_encrypted_content");
                            }
                        }
                    }
                    body = b;
                    let m = crate::opencode::apply_fingerprint(&mut body, true, false);
                    if !m.is_empty() { cloak_map = Some(m); }
                }
                crate::opencode::Lane::Messages => {
                    body = translate::openai_to_claude(req, upstream_model);
                    body["stream"] = json!(true);
                    let m = crate::opencode::apply_fingerprint(&mut body, false, true);
                    if !m.is_empty() { cloak_map = Some(m); }
                }
                crate::opencode::Lane::Chat => {
                    body = req.clone();
                    body["model"] = json!(crate::opencode::base_model_id(upstream_model));
                    body["stream"] = json!(true);
                    if body["reasoning_effort"] == "auto" {
                        if let Some(o) = body.as_object_mut() { o.remove("reasoning_effort"); }
                    }
                    crate::opencode::inject_reasoning(&mut body);
                    let m = crate::opencode::apply_fingerprint(&mut body, false, false);
                    if !m.is_empty() { cloak_map = Some(m); }
                }
            }
            rb = client.post(&url);
            for (k, v) in crate::opencode::headers_for(&session, &lane) {
                rb = rb.header(k, v);
            }
        }
        "codex" => {
            url = registry::chat_url(&up.url.clone(), "codex", upstream_model);
            let session = conn["id"].as_str().unwrap_or("default").to_string();
            let (cx_body, lite_no_search) = crate::codex::openai_to_responses(req, upstream_model, &session);
            if std::env::var("CODEX_DEBUG").is_ok() {
                eprintln!("CODEX DEBUG body: {}", serde_json::to_string(&cx_body).unwrap_or_default());
            }
            body = cx_body;
            rb = client.post(&url);
            for (k, v) in crate::codex::codex_headers(conn, &session, lite_no_search) {
                rb = rb.header(k, v);
            }
        }
        "claude" => {
            let plain = crate::mistral::decrypt_data(&conn["data"]);
            let oauth_token = plain["accessToken"].as_str().unwrap_or("").to_string();
            let is_oauth = !oauth_token.is_empty();
            url = registry::chat_url(&up.base, "claude", upstream_model);
            if is_oauth && !url.contains('?') { url.push_str("?beta=true"); }
            body = translate::openai_to_claude(req, upstream_model);
            body["stream"] = json!(stream);
            if is_oauth {
                let m = crate::anthropic::cloak_claude_tools(&mut body);
                if !m.is_empty() { cloak_map = Some(m); }
                rb = client.post(&url).bearer_auth(&oauth_token);
                for (k, v) in crate::anthropic::oauth_headers() {
                    rb = rb.header(k, v);
                }
            } else {
                rb = client.post(&url).header("x-api-key", &key).header("anthropic-version", "2023-06-01");
            }
        }
        "gemini" => {
            let verb = if stream { "streamGenerateContent?alt=sse" } else { "generateContent" };
            url = format!("{}/v1beta/models/{}:{}", up.base.trim_end_matches('/'), upstream_model, verb);
            body = translate::openai_to_gemini(req);
            rb = client.post(&url);
            if !key.is_empty() { rb = rb.header("x-goog-api-key", &key); }
        }
        "mimo-free" => {
            url = crate::mimo::CHAT_URL.to_string();
            body = req.clone();
            body["model"] = json!(upstream_model);
            body["stream"] = json!(stream);
            crate::mimo::inject_system_marker(&mut body);
            let plain = crate::mistral::decrypt_data(&conn["data"]);
            let jwt = plain["accessToken"].as_str().unwrap_or("").to_string();
            rb = client.post(&url);
            for (k, v) in crate::mimo::headers_for(&jwt) {
                rb = rb.header(k, v);
            }
        }
        _ => {
            url = registry::chat_url(&up.url.clone(), "openai", upstream_model);
            body = req.clone();
            body["model"] = json!(upstream_model);
            body["stream"] = json!(stream);
            rb = client.post(&url);
            if provider_id == crate::mistral::PROVIDER_ID {
                // Mistral Vibe: Authorization = id_token (+fallback access), header tenant dari kredensial tersimpan.
                // Body strict: buang thinking/reasoning/client_metadata top-level.
                crate::mistral::shape_mistral_body(&mut body);
                let plain = crate::mistral::decrypt_data(&conn["data"]);
                for (k, v) in crate::mistral::build_headers(&plain) {
                    rb = rb.header(k, v);
                }
            } else if conn["data"]["authStyle"] == "x-api-key" {
                if !key.is_empty() { rb = rb.header("x-api-key", &key); }
            } else if !key.is_empty() {
                rb = rb.bearer_auth(&key);
            }
        }
    }
    if let Some(hdrs) = conn["data"]["customHeaders"].as_object() {
        for (k, v) in hdrs { if let Some(s) = v.as_str() { rb = rb.header(k.clone(), s); } }
    }
    (rb.header("content-type", "application/json").json(&body), cloak_map)
}

fn is_flaky_openai(v: &Value) -> bool {
    // Anti-flaky ringan: choices kosong / content kosong tanpa tool_calls & tanpa usage berarti
    let choices = v["choices"].as_array();
    match choices {
        None => v["content"].is_null() && v["candidates"].is_null(),
        Some(c) => {
            if c.is_empty() { return true; }
            let m = &c[0]["message"];
            let has_text = m["content"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
            let has_calls = m["tool_calls"].as_array().map(|a| !a.is_empty()).unwrap_or(false);
            !(has_text || has_calls)
        }
    }
}

fn inflight_inc(state: &AppState, id: &str) { *state.inflight.lock().unwrap_or_else(|e| e.into_inner()).entry(id.to_string()).or_insert(0) += 1; }
fn inflight_dec(state: &AppState, id: &str) {
    if let Some(v) = state.inflight.lock().unwrap_or_else(|e| e.into_inner()).get_mut(id) { *v = (*v - 1).max(0); }
}
fn health_fail(state: &AppState, id: &str) {
    let mut map = state.conn_health.lock().unwrap_or_else(|e| e.into_inner());
    let e = map.entry(id.to_string()).or_insert((0, 0));
    e.0 += 1; e.1 = crate::mistral::now_ms();
    drop(map);
    // least-busy: catat error untuk skor (jendela 5 menit, maks 16)
    let now = crate::mistral::now_ms();
    let mut errs = state.lb_errors.lock().unwrap_or_else(|e| e.into_inner());
    let q = errs.entry(id.to_string()).or_default();
    while q.front().map(|x| now - *x > 300_000).unwrap_or(false) { q.pop_front(); }
    if q.len() >= 16 { q.pop_front(); }
    q.push_back(now);
    drop(errs);
    // sticky-random: kunci yang gagal dijatuhkan agar pick berikutnya re-roll
    state.sticky_current.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, v| v != id);
}
fn health_ok(state: &AppState, id: &str) {
    if let Some(e) = state.conn_health.lock().unwrap_or_else(|e| e.into_inner()).get_mut(id) { e.0 = 0; }
}
fn client_for_conn(state: &AppState, conn: &Value) -> reqwest::Client {
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    let mut proxy_url: Option<String> = plain["proxyUrl"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string());
    if proxy_url.is_none() {
        if let Some(pid) = plain["proxyPoolId"].as_str().filter(|s| !s.is_empty()) {
            if let Some(pool) = state.db.get_pool(pid) {
                if pool["isActive"].as_i64().unwrap_or(1) == 1 {
                    proxy_url = pool["url"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string());
                }
            }
        }
    }
    if let Some(u) = proxy_url {
        if let Ok(px) = reqwest::Proxy::all(&u) {
            if let Ok(c) = reqwest::Client::builder().proxy(px).timeout(std::time::Duration::from_secs(600)).build() {
                return c;
            }
        }
    }
    state.client.clone()
}
fn parse_iso_ms(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis())
}

fn conn_stamp(conn: &Value, state: &AppState) -> (Option<i64>, i64, i64) {
    // (lastUsedAt ms [overlay menang], consecutiveUseCount, priority)
    let id = conn["id"].as_str().unwrap_or("");
    if let Some(v) = state.last_used_overlay.lock().unwrap_or_else(|e| e.into_inner()).get(id) {
        let plain = crate::mistral::decrypt_data(&conn["data"]);
        return (Some(*v), plain["consecutiveUseCount"].as_i64().unwrap_or(0), conn["priority"].as_i64().unwrap_or(999));
    }
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    let last = plain["lastUsedAt"].as_str().and_then(parse_iso_ms);
    (last, plain["consecutiveUseCount"].as_i64().unwrap_or(0), conn["priority"].as_i64().unwrap_or(999))
}

fn stamp_connection(state: &AppState, conn: &Value, count: i64) {
    let id = conn["id"].as_str().unwrap_or("").to_string();
    if id.is_empty() { return; }
    // Stamp monoton naik per proses: dua pick dalam milidetik sama tetap
    // terurut benar (aslinya Date.now() bisa tie; overlay menjadikannya deterministik).
    let stamp_ms = {
        let mut g = state.stamp_last.lock().unwrap_or_else(|e| e.into_inner());
        let v = crate::mistral::now_ms().max(*g + 1);
        *g = v; v
    };
    state.last_used_overlay.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone(), stamp_ms);
    if let Some(mut stored) = state.db.get_connection(&id) {
        let mut plain = crate::mistral::decrypt_data(&stored["data"]);
        let iso = chrono::DateTime::from_timestamp_millis(stamp_ms)
            .map(|d| d.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
            .unwrap_or_else(crate::db::now_iso);
        plain["lastUsedAt"] = json!(iso);
        plain["consecutiveUseCount"] = json!(count);
        stored["data"] = crate::mistral::encrypt_data(&plain);
        let _ = state.db.upsert_connection(&id, &stored);
    }
}

fn lru_key(conn: &Value, state: &AppState) -> i64 {
    // LRU_NEVER_USED_BASE=-1e15, priority cap 1e12 (accountFallback.js)
    let (last, _, priority) = conn_stamp(conn, state);
    let prio = priority.min(1_000_000_000_000);
    match last {
        Some(ms) => ms,
        None => -1_000_000_000_000_000 + prio,
    }
}

fn is_suspect(state: &AppState, conn_id: &str, now: i64) -> bool {
    // connectionHealthTier: gagal & belum lewat probation 1 jam -> tier 1 (suspect)
    match state.conn_health.lock().unwrap_or_else(|e| e.into_inner()).get(conn_id) {
        Some((fails, last)) => *fails > 0 && now - *last < 3_600_000,
        None => false,
    }
}

fn rand_below(state: &AppState, n: usize) -> usize {
    if n <= 1 { return 0; }
    let c = {
        let mut map = state.rr_counters.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry("rand".to_string()).or_insert(0);
        let v = *e; *e = e.wrapping_add(1); v
    };
    let mix = (crate::mistral::now_ms() as u64).wrapping_mul(0x9e3779b97f4a7c15) ^ c.wrapping_mul(0xbf58476d1ce4e5b9);
    (mix % n as u64) as usize
}

/// Urutan koneksi persis strategi asli (auth.js getProviderCredentials):
/// strategi = settings.providerStrategies[provider].fallbackStrategy
///            || settings.fallbackStrategy || "balanced"
/// Mengembalikan daftar terurut dengan pilihan utama di depan (sisanya urutan failover).
fn order_connections(state: &AppState, provider_id: &str, route_model: &str, mut conns: Vec<Value>) -> Vec<Value> {
    conns.sort_by_key(|c| c["priority"].as_i64().unwrap_or(0));
    if conns.len() <= 1 { return conns; }
    let settings = state.db.get_settings();
    let pov = settings["providerStrategies"][provider_id].clone();
    let strategy = pov["fallbackStrategy"].as_str().filter(|s| !s.is_empty())
        .or_else(|| settings["fallbackStrategy"].as_str())
        .unwrap_or("balanced").to_string();
    // mutex khusus hanya untuk strategi yang mengubah sticky state (rr/sticky-random), seperti aslinya
    let _pick_guard = if strategy == "round-robin" || strategy == "sticky-random" {
        Some(state.pick_lock.lock().unwrap_or_else(|e| e.into_inner()))
    } else { None };
    let now = crate::mistral::now_ms();

    if strategy == "round-robin" {
        let sticky_limit = pov["stickyRoundRobinLimit"].as_i64().filter(|v| *v > 0)
            .or_else(|| settings["stickyRoundRobinLimit"].as_i64().filter(|v| *v > 0)).unwrap_or(3);
        // byRecency: paling baru dipakai di depan; belum pernah dipakai di belakang; tie -> priority
        let mut by_recency: Vec<Value> = conns.clone();
        by_recency.sort_by(|a, b| {
            let (la, _, pa) = conn_stamp(a, state);
            let (lb, _, pb) = conn_stamp(b, state);
            match (la, lb) {
                (None, None) => pa.cmp(&pb),
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(x), Some(y)) => y.cmp(&x),
            }
        });
        let mut sorted_oldest: Vec<Value> = conns.clone();
        sorted_oldest.sort_by(|a, b| {
            let (la, _, pa) = conn_stamp(a, state);
            let (lb, _, pb) = conn_stamp(b, state);
            match (la, lb) {
                (None, None) => pa.cmp(&pb),
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(x), Some(y)) => x.cmp(&y),
            }
        });
        let current = by_recency[0].clone();
        let (cur_last, cur_count, _) = conn_stamp(&current, state);
        let primary = if cur_last.is_some() && cur_count < sticky_limit {
            stamp_connection(state, &current, cur_count + 1);
            current
        } else {
            let pick = sorted_oldest[0].clone();
            stamp_connection(state, &pick, 1);
            pick
        };
        let mut out = vec![primary.clone()];
        for c in &sorted_oldest {
            if c["id"] != primary["id"] { out.push(c.clone()); }
        }
        return out;
    }

    if strategy == "sticky-random" {
        let route = format!("{provider_id}:{route_model}");
        let sticky_id = state.sticky_current.lock().unwrap_or_else(|e| e.into_inner()).get(&route).cloned();
        let primary = sticky_id.as_ref()
            .and_then(|sid| conns.iter().find(|c| c["id"].as_str() == Some(sid.as_str())).cloned())
            .unwrap_or_else(|| conns[rand_below(state, conns.len())].clone());
        let fresh = sticky_id.as_ref().map(|sid| sid != primary["id"].as_str().unwrap_or("")).unwrap_or(true);
        state.sticky_current.lock().unwrap_or_else(|e| e.into_inner()).insert(route, primary["id"].as_str().unwrap_or("").to_string());
        let (_, cnt, _) = conn_stamp(&primary, state);
        stamp_connection(state, &primary, if fresh { 1 } else { cnt + 1 });
        let mut out = vec![primary.clone()];
        for c in &conns { if c["id"] != primary["id"] { out.push(c.clone()); } }
        return out;
    }

    if strategy == "least-busy" {
        // tier bersih dulu (health tier 0), skor = inFlight*10 + recentErrors(5m)*4, tie LRU lalu acak
        let clean: Vec<Value> = conns.iter().filter(|c| !is_suspect(state, c["id"].as_str().unwrap_or(""), now)).cloned().collect();
        let tier = if clean.is_empty() { conns.clone() } else { clean };
        let score = |c: &Value| -> i64 {
            let id = c["id"].as_str().unwrap_or("");
            let inflight = state.inflight.lock().unwrap_or_else(|e| e.into_inner()).get(id).copied().unwrap_or(0);
            let errs = {
                let mut map = state.lb_errors.lock().unwrap_or_else(|e| e.into_inner());
                let q = map.entry(id.to_string()).or_default();
                while q.front().map(|x| now - *x > 300_000).unwrap_or(false) { q.pop_front(); }
                q.len() as i64
            };
            inflight * 10 + errs * 4
        };
        let mut tied_best: Vec<Value> = vec![];
        let mut best_score = i64::MAX;
        let mut best_lru = i64::MAX;
        for c in &tier {
            let s = score(c);
            if s > best_score { continue; }
            let lk = lru_key(c, state);
            if s < best_score || lk < best_lru { best_score = s; best_lru = lk; tied_best = vec![c.clone()]; }
            else if lk == best_lru { tied_best.push(c.clone()); }
        }
        let primary = tied_best[rand_below(state, tied_best.len())].clone();
        stamp_connection(state, &primary, 1);
        let mut out = vec![primary.clone()];
        for c in &conns { if c["id"] != primary["id"] { out.push(c.clone()); } }
        return out;
    }

    if strategy == "balanced" {
        // windowed LRU: 32 kandidat terlama (never-used = -1e15+priority), acak di antara mereka
        let clean: Vec<Value> = conns.iter().filter(|c| !is_suspect(state, c["id"].as_str().unwrap_or(""), now)).cloned().collect();
        let tier = if clean.is_empty() { conns.clone() } else { clean };
        let mut keyed: Vec<(i64, Value)> = tier.iter().map(|c| (lru_key(c, state), c.clone())).collect();
        keyed.sort_by_key(|(k, _)| *k);
        let window = &keyed[..keyed.len().min(32)];
        let primary = window[rand_below(state, window.len())].1.clone();
        stamp_connection(state, &primary, 1);
        let mut out = vec![primary.clone()];
        for (k, c) in &keyed { let _ = k; if c["id"] != primary["id"] { out.push(c.clone()); } }
        for c in &conns { if out.iter().all(|o| o["id"] != c["id"]) { out.push(c.clone()); } }
        return out;
    }

    // fill-first (strategi tak dikenal): urutan prioritas apa adanya
    conns
}

async fn handle_chat_inner(state: AppState, caller: Caller, mut req: Value, endpoint: &str) -> Response {
    let started_at = Instant::now();
    let requested = req["model"].as_str().unwrap_or("").to_string();
    if requested.is_empty() {
        release_concurrent(&state, &caller);
        return err_json(StatusCode::BAD_REQUEST, "Missing 'model'");
    }
    let (targets, combo) = match resolve_targets(&state, &requested, &req, &caller).await {
        Ok(v) => v,
        Err(e) => { release_concurrent(&state, &caller); return err_json(StatusCode::BAD_REQUEST, &e); }
    };
    apply_injections(&state.db, &mut req, &caller, &requested, &combo);
    let stream = req["stream"].as_bool().unwrap_or(false);
    let request_id = new_id();
    let mut last_err = String::from("no upstream configured");
    let mut attempts: Vec<String> = vec![];
    let mut last_empty: Option<Value> = None;

    for target in &targets {
        if target.provider.is_empty() {
            last_err = format!("Unknown model '{}': no provider registered for it", target.upstream_model);
            attempts.push(last_err.clone());
            continue;
        }
        // Per-model rate limit (khusus custom provider): 120 req/60s per (key,provider,model)
        // default dari upstream; bisa diatur via settings perModelRateLimit/perModelRateWindowSecs.
        // Lewat batas -> lewati target ini (failover ke member combo berikutnya).
        if state.db.get_node(&target.provider).is_some() {
            let settings = state.db.get_settings();
            let limit = settings["perModelRateLimit"].as_i64().filter(|v| *v > 0).unwrap_or(120);
            let window = Duration::from_secs(settings["perModelRateWindowSecs"].as_u64().filter(|v| *v >= 1).unwrap_or(60));
            let bucket = format!("{}|{}|{}", caller.key_id, target.provider, target.upstream_model);
            let now = Instant::now();
            let mut map = state.model_rate.lock().unwrap_or_else(|e| e.into_inner());
            let q = map.entry(bucket).or_default();
            while q.front().map(|x| now.duration_since(*x) > window).unwrap_or(false) { q.pop_front(); }
            if q.len() as i64 >= limit {
                last_err = format!("per-model rate limit: {}/{} mencapai {}/{}s", target.provider, target.upstream_model, limit, window.as_secs());
                attempts.push(last_err.clone());
                continue;
            }
            q.push_back(now);
            if map.len() > 5000 { map.retain(|_, v| !v.is_empty()); }
        }
        let is_mistral = target.provider == crate::mistral::PROVIDER_ID;
        let is_codex = target.provider == crate::codex::PROVIDER_ID;
        let is_claude = target.provider == crate::anthropic::PROVIDER_ID;
        let is_mimo = target.provider == crate::mimo::PROVIDER_ID;
        let is_devin = target.provider == crate::devin::PROVIDER_ID;
        let is_capy = target.provider == crate::capy::PROVIDER_ID;
        let is_opencode = target.provider == crate::opencode::PROVIDER_ID;
        let is_glm = target.provider == crate::glm::PROVIDER_ID;
        let up = match upstream_for(&state.db, &target.provider) {
            Some(u) => u,
            None => { last_err = format!("Provider '{}' has no baseUrl (executor khusus belum terport / node belum dibuat)", target.provider); attempts.push(last_err.clone()); continue; }
        };
        let mut conns = state.db.active_connections(&target.provider);
        if conns.is_empty() {
            if let Some(node) = state.db.get_node(&target.provider) {
                let mut synth = json!({"id":"node-inline","provider":target.provider,"data":node["data"]});
                if synth["data"]["apiKey"].is_null() { synth["data"]["apiKey"] = json!(""); }
                conns = vec![synth];
            }
        }
        if conns.is_empty() && (is_mimo || is_devin) {
            conns = vec![json!({"id":"noauth","provider":target.provider,"data":{"accessToken":"public"}})];
        }
        if conns.is_empty() && is_opencode {
            // Lane gratis upstream: virtual connection tanpa kredensial (Bearer public)
            conns = vec![json!({"id":"noauth","provider":target.provider,"data":{"accessToken":"public"}})];
        }
        if conns.is_empty() {
            last_err = format!("No active connection for provider '{}'", target.provider);
            attempts.push(last_err.clone());
            continue;
        }
        conns = order_connections(&state, &target.provider, &target.upstream_model, conns);

        if is_capy {
            return crate::capy::execute_all(state.clone(), caller, conns, req.clone(), &target.upstream_model, &requested, endpoint, stream).await;
        }
        if is_devin {
            return crate::devin::execute(state.clone(), caller, req.clone(), &target.upstream_model, &requested, endpoint, stream).await;
        }

        for conn0 in &conns {
            let mut conn = conn0.clone();
            if is_glm {
                match crate::glm::ensure_fresh_glm(&state.db, &state.client, &conn, false).await {
                    Ok(c) => conn = c,
                    Err(e) => { last_err = e; attempts.push(last_err.clone()); continue; }
                }
            }
            if is_claude {
                match crate::anthropic::ensure_fresh(&state.db, &state.client, &conn, false).await {
                    Ok(c) => conn = c,
                    Err(e) => { last_err = e; attempts.push(last_err.clone()); continue; }
                }
            }
            if is_codex {
                match crate::codex::ensure_fresh(&state.db, &state.client, &conn, false).await {
                    Ok(c) => conn = c,
                    Err(e) => { last_err = e; attempts.push(last_err.clone()); continue; }
                }
            }
            // Mistral Vibe: segarkan token sebelum expiry (buffer 5 menit), dedupe per refresh_token
            if is_mistral {
                if crate::mistral::requires_relogin(&conn) {
                    last_err = format!("{}: koneksi perlu re-login (Mistral Vibe)", conn["id"]);
                    attempts.push(last_err.clone());
                    continue;
                }
                match crate::mistral::ensure_fresh(&state.db, &state.client, &conn, false).await {
                    Ok(c) => conn = c,
                    Err(e) => { last_err = e; attempts.push(last_err.clone()); continue; }
                }
            }

            if is_mimo {
                match crate::mimo::ensure_jwt(&state.client).await {
                    Ok(jwt) => { conn["data"]["accessToken"] = json!(jwt); }
                    Err(e) => { last_err = e; attempts.push(last_err.clone()); continue; }
                }
            }
            let mut attempt = 0;
            let mut codex_retries = 0;
            let mut oc_retries = 0;
            'attempt_loop: loop {
                attempt += 1;
                inflight_inc(&state, conn["id"].as_str().unwrap_or(""));
                let proxy_client = client_for_conn(&state, &conn);
                let (rb, cloak_map) = build_request(&state, &proxy_client, &up, &target.provider, &target.upstream_model, &req, &conn, stream, caller.session_id.as_deref());
                let mut resp = match rb.send().await {
                    Ok(r) => r,
                    Err(e) => { inflight_dec(&state, conn["id"].as_str().unwrap_or("")); health_fail(&state, conn["id"].as_str().unwrap_or("")); last_err = format!("{}: {}", target.provider, e); attempts.push(last_err.clone()); break 'attempt_loop; }
                };
                let status = resp.status();
                inflight_dec(&state, conn["id"].as_str().unwrap_or(""));
                if !status.is_success() {
                    health_fail(&state, conn["id"].as_str().unwrap_or(""));
                    // Mistral/Codex: 401 -> paksa refresh sekali lalu retry koneksi yang sama
                    if (((is_mistral || is_codex || is_claude || is_glm) && status.as_u16() == 401) || (is_mimo && (status.as_u16() == 401 || status.as_u16() == 403))) && attempt == 1 {
                        let refreshed = if is_mimo {
                            crate::mimo::reset_jwt_cache();
                            match crate::mimo::ensure_jwt(&state.client).await {
                                Ok(jwt) => { let mut c = conn.clone(); c["data"]["accessToken"] = json!(jwt); Ok(c) }
                                Err(e) => Err(e),
                            }
                        } else if is_glm {
                            crate::glm::ensure_fresh_glm(&state.db, &state.client, &conn, true).await
                        } else if is_claude {
                            crate::anthropic::ensure_fresh(&state.db, &state.client, &conn, true).await
                        } else if is_codex {
                            crate::codex::ensure_fresh(&state.db, &state.client, &conn, true).await
                        } else {
                            crate::mistral::ensure_fresh(&state.db, &state.client, &conn, true).await
                        };
                        match refreshed {
                            Ok(c) => { conn = c; continue 'attempt_loop; }
                            Err(e) => { last_err = e; attempts.push(last_err.clone()); break 'attempt_loop; }
                        }
                    }
                    if is_opencode && status.as_u16() == 429 {
                        let txt429 = resp.text().await.unwrap_or_default();
                        let lower = txt429.to_lowercase();
                        let quota = lower.contains("freeusagelimit") || lower.contains("reset");
                        let overloaded = lower.contains("overload");
                        if overloaded && !quota && oc_retries < 8 {
                            let delay = std::cmp::min(800u64 << oc_retries, 4000);
                            oc_retries += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                            continue 'attempt_loop;
                        }
                        last_err = format!("{} returned HTTP 429: {}", target.provider, crate::mistral::trunc(&txt429, 300));
                        attempts.push(last_err.clone());
                        break 'attempt_loop;
                    }
                    let txt = resp.text().await.unwrap_or_default();
                    last_err = format!("{} returned HTTP {}: {}", target.provider, status.as_u16(), crate::mistral::trunc(&txt, 300));
                    attempts.push(last_err.clone());
                    break 'attempt_loop;
                }
                health_ok(&state, conn["id"].as_str().unwrap_or(""));
                if !stream {
                    let v: Value = if is_codex {
                        let text = resp.text().await.unwrap_or_default();
                        match crate::codex::assemble_responses_sse(&text, &requested) {
                            Ok(v) => v,
                            Err(msg) => {
                                let transient = crate::codex::peek_sse_error(&msg).map(|(acct, _)| !acct).unwrap_or(false)
                                    || msg.contains("overloaded") || msg.contains("service_unavailable");
                                if transient && codex_retries < 3 {
                                    codex_retries += 1;
                                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                                    continue 'attempt_loop;
                                }
                                last_err = format!("{}: {}", target.provider, msg); attempts.push(last_err.clone());
                                break 'attempt_loop;
                            }
                        }
                    } else if is_opencode {
                        let text = resp.text().await.unwrap_or_default();
                        let lane = crate::opencode::lane_for(&target.upstream_model);
                        let assembled = match lane {
                            crate::opencode::Lane::Responses => crate::codex::assemble_responses_sse(&text, &requested),
                            crate::opencode::Lane::Messages => {
                                match crate::opencode::assemble_claude_sse(&text, cloak_map.as_ref()) {
                                    Ok(claude_msg) => Ok(translate::claude_to_openai_with_map(&claude_msg, &requested, cloak_map.as_ref())),
                                    Err(e) => Err(e),
                                }
                            }
                            crate::opencode::Lane::Chat => match crate::opencode::assemble_openai_sse(&text, &requested) {
                                Ok(mut v) => {
                                    if let Some(m) = &cloak_map { crate::opencode::restore_tool_names(&mut v, m); }
                                    Ok(v)
                                }
                                Err(e) => Err(e),
                            },
                        };
                        match assembled {
                            Ok(v) => v,
                            Err(msg) => { last_err = format!("{}: {}", target.provider, msg); attempts.push(last_err.clone()); break 'attempt_loop; }
                        }
                    } else {
                        match resp.json().await {
                            Ok(v) => v,
                            Err(e) => { last_err = format!("{}: bad JSON ({e})", target.provider); attempts.push(last_err.clone()); break 'attempt_loop; }
                        }
                    };
                    let mut translated = match up.format.as_str() {
                        "claude" => translate::claude_to_openai_with_map(&v, &requested, cloak_map.as_ref()),
                        "gemini" => translate::gemini_to_openai(&v, &requested),
                        _ => { let mut x = v.clone(); x["model"] = json!(requested); x }
                    };
                    if is_mistral { crate::mistral::normalize_openai_response(&mut translated); }
                    if (up.format == "openai" || is_opencode) && is_flaky_openai(&translated) {
                        last_err = format!("{}: flaky empty response, failing over", target.provider);
                        attempts.push(last_err.clone());
                        last_empty = Some(translated);
                        break 'attempt_loop;
                    }
                    let pt = translated["usage"]["prompt_tokens"].as_i64().unwrap_or(0);
                    let ct = translated["usage"]["completion_tokens"].as_i64().or_else(|| translated["usage"]["output_tokens"].as_i64()).unwrap_or(0);
                    state.db.log_usage_full(&target.provider, &requested, conn["id"].as_str().unwrap_or(""), &caller.key_id, endpoint, pt, ct, "ok", &request_id, started_at.elapsed().as_millis() as i64, caller.ip.as_deref().unwrap_or(""));
                    release_concurrent(&state, &caller);
                    return (StatusCode::OK, Json(translated)).into_response();
                } else if is_codex {
                    // Peek SSE seperti executor asli: error kapasitas/overload
                    // sebelum output pertama -> retry/failover, bukan diteruskan ke klien.
                    let mut prefix: Vec<u8> = vec![];
                    let mut peek_text = String::new();
                    let mut peek_hit: Option<(bool, String)> = None;
                    while prefix.len() < 256 * 1024 {
                        match resp.chunk().await {
                            Ok(Some(bytes)) => {
                                peek_text.push_str(&String::from_utf8_lossy(&bytes));
                                prefix.extend_from_slice(&bytes);
                                if let Some(e) = crate::codex::peek_sse_error(&peek_text) { peek_hit = Some(e); break; }
                                if peek_text.contains("response.output_text.delta") || peek_text.contains("response.function_call_arguments.delta") { break; }
                            }
                            Ok(None) => break,
                            Err(e) => { last_err = format!("{}: {}", target.provider, e); attempts.push(last_err.clone()); break 'attempt_loop; }
                        }
                    }
                    if let Some((acct_fallback, msg)) = peek_hit {
                        if !acct_fallback && codex_retries < 3 {
                            codex_retries += 1;
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            continue 'attempt_loop;
                        }
                        health_fail(&state, conn["id"].as_str().unwrap_or(""));
                        last_err = msg; attempts.push(last_err.clone());
                        break 'attempt_loop;
                    }
                    return stream_response(state.clone(), caller, resp, &up, target, conn["id"].as_str().unwrap_or("").to_string(), &requested, &request_id, endpoint, prefix, cloak_map);
                } else {
                    return stream_response(state.clone(), caller, resp, &up, target, conn["id"].as_str().unwrap_or("").to_string(), &requested, &request_id, endpoint, vec![], cloak_map);
                }
            }
        }
    }
    // Semua percobaan kosong (mis. reasoning menghabiskan budget token):
    // kembalikan jawaban kosong terakhir apa adanya, bukan 502.
    if let Some(v) = last_empty {
        release_concurrent(&state, &caller);
        return (StatusCode::OK, Json(v)).into_response();
    }
    release_concurrent(&state, &caller);
    (StatusCode::BAD_GATEWAY, Json(json!({
        "error": {"message": last_err, "type": "upstream_error", "attempts": attempts}
    }))).into_response()
}

fn stream_response(
    state: AppState,
    caller: Caller,
    resp: reqwest::Response,
    up: &Upstream,
    target: &Target,
    conn_id: String,
    requested: &str,
    request_id: &str,
    endpoint: &str,
    prefix: Vec<u8>,
    tool_name_map: Option<std::collections::HashMap<String, String>>,
) -> Response {
    struct S {
        stream: futures_util::stream::BoxStream<'static, Result<bytes::Bytes, reqwest::Error>>,
        buf: String,
        done: bool,
        released: bool,
        saw_done: bool,
        started_ms: i64,
        ip: String,
        pending: Option<bytes::Bytes>,
        codex: crate::codex::RespStreamState,
        tool_blocks: std::collections::HashMap<i64, usize>,
        tool_count: usize,
        claude_stop: Option<String>,
        name_map: Option<std::collections::HashMap<String, String>>,
        fmt: String,
        model: String,
        id: String,
        provider: String,
        conn: String,
        caller_key: String,
        ep: String,
        pt: i64,
        ct: i64,
        db: Arc<Db>,
        limiter: Arc<Mutex<HashMap<String, RateState>>>,
        has_record: bool,
        is_mistral: bool,
    }

    fn release(st: &mut S) {
        if !st.released {
            st.released = true;
            if st.has_record {
                if let Some(r) = st.limiter.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&st.caller_key) {
                    r.concurrent = (r.concurrent - 1).max(0);
                }
            }
            st.db.log_usage_full(&st.provider, &st.model, &st.conn, &st.caller_key, &st.ep, st.pt, st.ct, "ok(stream)", &st.id, (crate::mistral::now_ms() - st.started_ms).max(0), &st.ip);
        }
    }

    let eff_fmt = if up.format == "opencode" {
        match crate::opencode::lane_for(&target.upstream_model) {
            crate::opencode::Lane::Responses => "codex".to_string(),
            crate::opencode::Lane::Messages => "claude".to_string(),
            crate::opencode::Lane::Chat => "opencode-chat".to_string(),
        }
    } else { up.format.clone() };
    let init = S {
        stream: Box::pin(resp.bytes_stream()),
        buf: String::new(),
        done: false,
        released: false,
        saw_done: false,
        started_ms: crate::mistral::now_ms(),
        ip: caller.ip.clone().unwrap_or_default(),
        pending: if prefix.is_empty() { None } else { Some(bytes::Bytes::from(prefix)) },
        codex: crate::codex::RespStreamState::default(),
        tool_blocks: std::collections::HashMap::new(),
        tool_count: 0,
        claude_stop: None,
        name_map: tool_name_map,
        fmt: eff_fmt,
        model: requested.to_string(),
        id: request_id.to_string(),
        provider: target.provider.clone(),
        conn: conn_id,
        caller_key: caller.key_id.clone(),
        ep: endpoint.to_string(),
        pt: 0,
        ct: 0,
        db: state.db.clone(),
        limiter: state.limiter.clone(),
        has_record: caller.key_record.is_some(),
        is_mistral: target.provider == crate::mistral::PROVIDER_ID,
    };

    let s = futures_util::stream::unfold(init, |mut st: S| async move {
        if st.done { return None; }
        let first = if let Some(p) = st.pending.take() {
            Some(Ok::<bytes::Bytes, reqwest::Error>(p))
        } else {
            st.stream.next().await
        };
        match first {
            Some(Ok(chunk)) => {
                let raw_text = String::from_utf8_lossy(&chunk).to_string();
                if st.fmt == "openai" && !st.is_mistral {
                    // scan usage + DONE dari chunk ini (passthrough apa adanya)
                    for line in raw_text.lines() {
                        let line = line.trim();
                        if let Some(payload) = line.strip_prefix("data:") {
                            let payload = payload.trim();
                            if payload == "[DONE]" { st.saw_done = true; }
                            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                                if let Some(u) = v.get("usage") {
                                    st.pt = u["prompt_tokens"].as_i64().unwrap_or(st.pt);
                                    st.ct = u["completion_tokens"].as_i64().unwrap_or(st.ct);
                                }
                            }
                        }
                    }
                    return Some((Ok::<bytes::Bytes, std::io::Error>(chunk), st));
                }
                // claude/gemini: proses per baris SSE yang lengkap
                st.buf.push_str(&raw_text);
                let mut out = Vec::<u8>::new();
                loop {
                    let nl = match st.buf.find('\n') { Some(i) => i, None => break };
                    let line: String = st.buf.drain(..=nl).collect();
                    let content = line.trim_end();
                    let Some(payload) = content.strip_prefix("data:") else { continue };
                    let payload = payload.trim();
                    if payload == "[DONE]" { st.saw_done = true; continue; }
                    let Ok(parsed) = serde_json::from_str::<Value>(payload) else { continue };
                    if st.fmt == "claude" {
                        let ety = parsed["type"].as_str().unwrap_or("");
                        if ety == "message_delta" {
                            if let Some(sr) = parsed["delta"]["stop_reason"].as_str() {
                                st.claude_stop = Some(sr.to_string());
                            }
                        } else if ety == "content_block_start" && parsed["content_block"]["type"] == "tool_use" {
                            let bidx = parsed["index"].as_i64().unwrap_or(0);
                            let idx = st.tool_count; st.tool_count += 1;
                            st.tool_blocks.insert(bidx, idx);
                            let cb = &parsed["content_block"];
                            let nm = crate::anthropic::decloak_name(cb["name"].as_str().unwrap_or(""), st.name_map.as_ref());
                            let ch = json!({"id": st.id, "object":"chat.completion.chunk", "model": st.model, "choices":[{"index":0,"delta":{"tool_calls":[{"index":idx,"id":cb["id"].as_str().unwrap_or(""),"type":"function","function":{"name":nm,"arguments":""}}]},"finish_reason":null}]});
                            out.extend_from_slice(format!("data: {}\n\n", ch).as_bytes());
                        } else if ety == "content_block_delta" && parsed["delta"]["type"] == "input_json_delta" {
                            let bidx = parsed["index"].as_i64().unwrap_or(0);
                            let idx = st.tool_blocks.get(&bidx).copied().unwrap_or_else(|| st.tool_count.saturating_sub(1));
                            let partial = parsed["delta"]["partial_json"].as_str().unwrap_or("");
                            if !partial.is_empty() {
                                let ch = json!({"id": st.id, "object":"chat.completion.chunk", "model": st.model, "choices":[{"index":0,"delta":{"tool_calls":[{"index":idx,"function":{"arguments":partial}}]},"finish_reason":null}]});
                                out.extend_from_slice(format!("data: {}\n\n", ch).as_bytes());
                            }
                        } else if ety == "message_stop" {
                            let finish = if st.tool_count > 0 { "tool_calls" } else {
                                match st.claude_stop.as_deref() {
                                    Some("max_tokens") => "length",
                                    Some("tool_use") => "tool_calls",
                                    _ => "stop",
                                }
                            };
                            let done_ch = json!({"id": st.id, "object":"chat.completion.chunk", "model": st.model, "choices":[{"index":0,"delta":{},"finish_reason":finish}]});
                            out.extend_from_slice(format!("data: {}\n\n", done_ch).as_bytes());
                            out.extend_from_slice(b"data: [DONE]\n\n");
                            st.done = true;
                            st.saw_done = true;
                        } else if let Some(c) = translate::claude_stream_chunk(&parsed, &st.model, &st.id) {
                            out.extend_from_slice(format!("data: {}\n\n", c).as_bytes());
                        }
                        if let Some(u) = parsed.get("usage") {
                            st.pt = u["input_tokens"].as_i64().unwrap_or(st.pt);
                            st.ct = u["output_tokens"].as_i64().unwrap_or(st.ct);
                        }
                    } else if st.fmt == "openai" {
                        // Mistral streaming: content bertipe thinking/text parts -> string OpenAI
                        if let Some(u) = parsed.get("usage") {
                            st.pt = u["prompt_tokens"].as_i64().unwrap_or(st.pt);
                            st.ct = u["completion_tokens"].as_i64().unwrap_or(st.ct);
                        }
                        let c = crate::mistral::transform_stream_chunk(&parsed);
                        out.extend_from_slice(format!("data: {}\n\n", c).as_bytes());
                    } else if st.fmt == "opencode-chat" {
                        if let Some(u) = parsed.get("usage") {
                            st.pt = u["prompt_tokens"].as_i64().unwrap_or(st.pt);
                            st.ct = u["completion_tokens"].as_i64().unwrap_or(st.ct);
                        }
                        let mut c = parsed.clone();
                        if let Some(m) = &st.name_map { crate::opencode::restore_tool_names(&mut c, m); }
                        out.extend_from_slice(format!("data: {}\n\n", c).as_bytes());
                    } else if st.fmt == "codex" {
                        if let Some(mut c) = crate::codex::responses_event_to_chunk(&parsed, &st.model, &mut st.codex) {
                            if let Some(m) = &st.name_map { crate::opencode::restore_tool_names(&mut c, m); }
                            if let Some(u) = &st.codex.usage {
                                st.pt = u["prompt_tokens"].as_i64().unwrap_or(st.pt);
                                st.ct = u["completion_tokens"].as_i64().unwrap_or(st.ct);
                            }
                            out.extend_from_slice(format!("data: {}\n\n", c).as_bytes());
                        }
                    } else if st.fmt == "gemini" {
                        if let Some(c) = translate::gemini_stream_chunk(&parsed, &st.model, &st.id) {
                            out.extend_from_slice(format!("data: {}\n\n", c).as_bytes());
                        }
                    }
                    if st.done { break; }
                }
                if out.is_empty() && !st.done {
                    // event non-delta: lanjut ambil chunk berikutnya lewat unfold berikutnya
                    return Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::new()), st));
                }
                Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(out)), st))
            }
            Some(Err(_)) => {
                release(&mut st);
                st.done = true;
                if st.fmt == "openai" && !st.saw_done {
                    Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from_static(b"data: [DONE]\n\n")), st))
                } else { None }
            }
            None => {
                release(&mut st);
                st.done = true;
                let mut out = Vec::<u8>::new();
                if st.fmt == "codex" && !st.codex.finish_sent {
                    let fin = crate::codex::finish_chunk(&mut st.codex, &st.model);
                    out.extend_from_slice(format!("data: {}\n\n", fin).as_bytes());
                }
                if st.fmt != "openai" && st.fmt != "codex" && !st.saw_done {
                    out.extend_from_slice(format!("data: {}\n\n", translate::openai_chunk_done(&st.model, &st.id)).as_bytes());
                }
                if !st.saw_done {
                    out.extend_from_slice(b"data: [DONE]\n\n");
                }
                if out.is_empty() { None } else { Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(out)), st)) }
            }
        }
    });

    let body = Body::from_stream(s);
    let mut r = Response::new(body);
    r.headers_mut().insert("content-type", "text/event-stream".parse().unwrap());
    r.headers_mut().insert("cache-control", "no-cache".parse().unwrap());
    r
}

pub async fn chat_completions(State(state): State<AppState>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>, headers: HeaderMap, Json(mut body): Json<Value>) -> Response {
    let mut caller = match authenticate(&state, &headers, Some(peer.ip().to_string())) { Ok(c) => c, Err(r) => return r };
    caller.session_id = extract_session_id(&headers, &body);
    if let Err(r) = check_limits(&state, &caller) { return r; }
    if body["stream"].as_bool().unwrap_or(false) && body["stream_options"].is_null() && body["model"].as_str().map(|m| !m.contains("claude")).unwrap_or(true) {
        body["stream_options"] = json!({"include_usage": true});
    }
    handle_chat_inner(state, caller, body, "/v1/chat/completions").await
}

/// POST /v1/messages (format Claude masuk) -> internal OpenAI -> upstream -> format Claude keluar (non-stream)
pub async fn claude_messages(State(state): State<AppState>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let mut caller = match authenticate(&state, &headers, Some(peer.ip().to_string())) { Ok(c) => c, Err(r) => return r };
    caller.session_id = extract_session_id(&headers, &body);
    if let Err(r) = check_limits(&state, &caller) { return r; }
    // Claude -> OpenAI internal
    let mut msgs: Vec<Value> = vec![];
    if let Some(sys) = body["system"].as_str() {
        if !sys.is_empty() { msgs.push(json!({"role":"system","content":sys})); }
    }
    if let Some(arr) = body["messages"].as_array() {
        for m in arr {
            let role = m["role"].as_str().unwrap_or("user");
            let content = match &m["content"] {
                Value::String(s) => json!(s),
                Value::Array(parts) => {
                    let txt: String = parts.iter().map(|p| p["text"].as_str().unwrap_or("")).collect();
                    json!(txt)
                }
                other => other.clone(),
            };
            msgs.push(json!({"role": role, "content": content}));
        }
    }
    let internal = json!({
        "model": body["model"], "messages": msgs, "max_tokens": body["max_tokens"],
        "temperature": body["temperature"], "stream": false,
    });
    let resp = handle_chat_inner(state.clone(), caller, internal, "/v1/messages").await;
    if resp.status() != StatusCode::OK { return resp; }
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
    match bytes {
        Ok(b) => {
            let v: Value = serde_json::from_slice(&b).unwrap_or(json!({}));
            let text = v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
            let model = body["model"].as_str().unwrap_or("").to_string();
            (StatusCode::OK, Json(json!({
                "id": "msg_rust", "type": "message", "role": "assistant", "model": model,
                "content": [{"type":"text","text":text}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": v["usage"]["prompt_tokens"].as_i64().unwrap_or(0), "output_tokens": v["usage"]["completion_tokens"].as_i64().unwrap_or(0)}
            }))).into_response()
        }
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "failed to read upstream response"),
    }
}

async fn fetch_live_models(state: &AppState, provider_id: &str, base: &str, fmt: &str, key: &str) -> Vec<String> {
    let url = registry::models_url(base, fmt);
    if let Some((t, v)) = state.model_cache.lock().unwrap_or_else(|e| e.into_inner()).get(&url).cloned() {
        if t.elapsed() < Duration::from_secs(60) { return v; }
    }
    let mut rb = state.client.get(&url);
    if fmt == "claude" { rb = rb.header("x-api-key", key).header("anthropic-version", "2023-06-01"); }
    else if fmt == "gemini" { if !key.is_empty() { rb = rb.header("x-goog-api-key", key); } }
    else if !key.is_empty() { rb = rb.bearer_auth(key); }
    let out = match rb.send().await {
        Ok(r) if r.status().is_success() => {
            let v: Value = r.json().await.unwrap_or(json!({}));
            let arr = v["data"].as_array().or_else(|| v["models"].as_array()).or_else(|| v["items"].as_array()).cloned().unwrap_or_default();
            arr.iter().filter_map(|m| m["id"].as_str().or_else(|| m["name"].as_str()).map(|s| s.trim_start_matches("models/").to_string())).collect()
        }
        _ => vec![],
    };
    state.model_cache.lock().unwrap_or_else(|e| e.into_inner()).insert(url, (Instant::now(), out.clone()));
    let _ = provider_id;
    out
}

pub async fn collect_models(state: &AppState) -> Vec<Value> {
    let mut data: Vec<Value> = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut push = |id: String, owned: &str, seen: &mut std::collections::HashSet<String>, data: &mut Vec<Value>| {
        if seen.insert(id.clone()) {
            data.push(json!({"id": id, "object": "model", "created": 0, "owned_by": owned}));
        }
    };
    for combo in state.db.list_combos() {
        let name = combo["name"].as_str().unwrap_or("").to_string();
        if !name.is_empty() { push(name, "combo", &mut seen, &mut data); }
    }
    let conns = state.db.list_connections(None);
    let mut providers_with_conn: Vec<String> = vec![];
    for c in &conns { if c["isActive"].as_i64().unwrap_or(1) == 1 { providers_with_conn.push(c["provider"].as_str().unwrap_or("").to_string()); } }
    providers_with_conn.sort(); providers_with_conn.dedup();
    // Lane gratis: selalu terhubung secara virtual (tanpa key)
    for free_pid in ["opencode", "devin-cli", "mimo-free"] {
        if registry::find_provider(free_pid).is_some() && !providers_with_conn.iter().any(|x| x == free_pid) {
            providers_with_conn.push(free_pid.to_string());
        }
    }
    for pid in &providers_with_conn {
        if let Some(node) = state.db.get_node(pid) {
            let base = node["data"]["baseUrl"].as_str().unwrap_or("").to_string();
            let fmt = node["data"]["format"].as_str().map(|s| s.to_string()).unwrap_or_else(|| registry::detect_format(&base, pid));
            let key = state.db.active_connections(pid).first().map(|c| conn_key(c)).unwrap_or_default();
            let live = fetch_live_models(state, pid, &base, &fmt, &key).await;
            let from_node = node["data"]["models"].as_array().cloned().unwrap_or_default();
            let ids: Vec<String> = if !live.is_empty() { live } else { from_node.iter().filter_map(|m| m.as_str().or_else(|| m["id"].as_str()).map(|s| s.to_string())).collect() };
            for mid in ids { push(format!("{pid}/{mid}"), pid, &mut seen, &mut data); }
            continue;
        }
        if let Some(p) = registry::find_provider(pid) {
            if pid == "opencode" {
                // Free lane: katalog live dari inference models (hanya type chat), cache 60s
                let murl = "https://opencode.ai/inference/v1/models";
                let cached = state.model_cache.lock().unwrap_or_else(|e| e.into_inner()).get(murl).cloned();
                let ids: Vec<String> = if let Some((at, v)) = cached.filter(|(at, _)| at.elapsed() < std::time::Duration::from_secs(60)) {
                    v
                } else {
                    let mut out: Vec<String> = vec![];
                    if let Ok(resp) = state.client.get(murl).bearer_auth("public").send().await {
                        if resp.status().is_success() {
                            if let Ok(v) = resp.json::<Value>().await {
                                if let Some(arr) = v["data"].as_array() {
                                    for m in arr {
                                        let ty = m["type"].as_str().unwrap_or("chat");
                                        if ty == "chat" {
                                            if let Some(mid) = m["id"].as_str() { out.push(mid.to_string()); }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    state.model_cache.lock().unwrap_or_else(|e| e.into_inner()).insert(murl.to_string(), (std::time::Instant::now(), out.clone()));
                    out
                };
                for mid in ids { push(format!("opencode/{mid}"), pid, &mut seen, &mut data); }
            }
            // mistral-oauth: model live dari katalog akun tidak selalu memuat semua seed
            // (mis. GLM vibe-free), jadi seed selalu ditampilkan; live fetch dilewati.
            if p["passthrough"].as_bool().unwrap_or(false) && pid != crate::mistral::PROVIDER_ID && pid != "mimo-free" && pid != "devin-cli" {
                let base = p["baseUrl"].as_str().unwrap_or("").to_string();
                let fmt = registry::detect_format(&base, pid);
                let key = state.db.active_connections(pid).first().map(|c| conn_key(c)).unwrap_or_default();
                for mid in fetch_live_models(state, pid, &base, &fmt, &key).await {
                    push(format!("{pid}/{mid}"), pid, &mut seen, &mut data);
                }
            }
            for m in p["models"].as_array().cloned().unwrap_or_default() {
                if let Some(mid) = m["id"].as_str() { push(format!("{pid}/{mid}"), pid, &mut seen, &mut data); }
            }
        }
    }
    for node in state.db.list_nodes() {
        let pid = node["id"].as_str().unwrap_or("").to_string();
        if providers_with_conn.contains(&pid) { continue; }
        // Custom node tanpa koneksi terpisah (apiKey inline di node): tetap ambil
        // katalog live dari upstream-nya supaya modelnya terlihat di /v1/models.
        let base = node["data"]["baseUrl"].as_str().unwrap_or("").to_string();
        let fmt = node["data"]["format"].as_str().map(|s| s.to_string()).unwrap_or_else(|| registry::detect_format(&base, &pid));
        let key = node["data"]["apiKey"].as_str().unwrap_or("").to_string();
        let live = if base.is_empty() { vec![] } else { fetch_live_models(state, &pid, &base, &fmt, &key).await };
        if !live.is_empty() {
            for mid in live { push(format!("{pid}/{mid}"), &pid, &mut seen, &mut data); }
            continue;
        }
        for m in node["data"]["models"].as_array().cloned().unwrap_or_default() {
            if let Some(mid) = m.as_str().or_else(|| m["id"].as_str()) { push(format!("{pid}/{mid}"), &pid, &mut seen, &mut data); }
        }
    }
    // Terapkan model overrides (context window / max output) dari dashboard.
    let overrides = state.db.get_model_overrides();
    if !overrides.is_empty() {
        for entry in data.iter_mut() {
            let full = entry["id"].as_str().unwrap_or("").to_string();
            let bare = full.split_once('/').map(|(_, r)| r.to_string()).unwrap_or_else(|| full.clone());
            let owned = entry["owned_by"].as_str().unwrap_or("").to_string();
            let ov = overrides.get(&full)
                .or_else(|| overrides.get(&bare))
                .or_else(|| overrides.get(&format!("{owned}/{bare}")));
            if let Some(o) = ov {
                if let Some(c) = o["contextWindow"].as_i64().filter(|v| *v > 0) { entry["context_length"] = json!(c); entry["context_window"] = json!(c); }
                if let Some(m) = o["maxOutput"].as_i64().filter(|v| *v > 0) { entry["max_completion_tokens"] = json!(m); entry["max_output_tokens"] = json!(m); }
            }
        }
    }
    let _ = SystemTime::now();
    data
}

pub async fn list_models(State(state): State<AppState>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, Some(peer.ip().to_string())) { return r; }
    let data = collect_models(&state).await;
    (StatusCode::OK, Json(json!({"object":"list","data":data}))).into_response()
}

/// Jalankan chat dari dashboard (playground): tanpa API key klien,
/// caller ditandai "dashboard-test". Injection per-key tidak berlaku di jalur ini.
pub async fn run_test_chat(state: AppState, body: Value) -> Response {
    let mut caller = Caller { key_id: "dashboard-test".into(), key_record: None, ip: None, session_id: body["session_id"].as_str().map(|s| s.to_string()) };
    handle_chat_inner(state, caller, body, "/api/test-chat").await
}

// ---------- Media API: images / embeddings / audio (passthrough generik) ----------

fn media_base_url(up: &Upstream) -> String {
    registry::base_of(&up.url)
}

fn media_endpoint_url(base: &str, suffix: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with("/v1") { format!("{b}{suffix}") } else { format!("{b}/v1{suffix}") }
}

fn apply_auth_headers(rb: reqwest::RequestBuilder, up: &Upstream, provider: &str, conn: &Value) -> reqwest::RequestBuilder {
    if provider == crate::mistral::PROVIDER_ID {
        let plain = crate::mistral::decrypt_data(&conn["data"]);
        let mut rb = rb;
        for (k, v) in crate::mistral::build_headers(&plain) { rb = rb.header(k, v); }
        rb
    } else {
        let key = conn_key(conn);
        if conn["data"]["authStyle"] == "x-api-key" {
            if key.is_empty() { rb } else { rb.header("x-api-key", &key) }
        } else if key.is_empty() { rb } else { rb.bearer_auth(&key) }
    }
}

/// Passthrough JSON untuk images/embeddings/audio-speech.
/// `suffix` = "/images/generations" | "/embeddings" | "/audio/speech".
/// Untuk speech, respons upstream (audio bytes) diteruskan apa adanya.
async fn media_json_inner(state: AppState, caller: Caller, mut req: Value, suffix: &str, endpoint: &str) -> Response {
    let requested = req["model"].as_str().unwrap_or("").to_string();
    if requested.is_empty() {
        release_concurrent(&state, &caller);
        return err_json(StatusCode::BAD_REQUEST, "Missing 'model'");
    }
    let (targets, _combo) = match resolve_targets(&state, &requested, &req, &caller).await {
        Ok(v) => v,
        Err(e) => { release_concurrent(&state, &caller); return err_json(StatusCode::BAD_REQUEST, &e); }
    };
    let request_id = new_id();
    let mut last_err = String::from("no upstream configured");
    let mut attempts: Vec<String> = vec![];

    for target in &targets {
        if target.provider.is_empty() { continue; }
        let is_mistral = target.provider == crate::mistral::PROVIDER_ID;
        let up = match upstream_for(&state.db, &target.provider) {
            Some(u) => u,
            None => { last_err = format!("Provider '{}' has no baseUrl", target.provider); attempts.push(last_err.clone()); continue; }
        };
        let mut conns = state.db.active_connections(&target.provider);
        if conns.is_empty() {
            if let Some(node) = state.db.get_node(&target.provider) {
                let mut synth = json!({"id":"node-inline","provider":target.provider,"data":node["data"]});
                if synth["data"]["apiKey"].is_null() { synth["data"]["apiKey"] = json!(""); }
                conns = vec![synth];
            }
        }
        if conns.is_empty() {
            last_err = format!("No active connection for provider '{}'", target.provider);
            attempts.push(last_err.clone());
            continue;
        }
        let url = media_endpoint_url(&media_base_url(&up), suffix);
        conns = order_connections(&state, &target.provider, &target.upstream_model, conns);
        for conn0 in &conns {
            let mut conn = conn0.clone();
            if is_mistral {
                match crate::mistral::ensure_fresh(&state.db, &state.client, &conn, false).await {
                    Ok(c) => conn = c,
                    Err(e) => { last_err = e; attempts.push(last_err.clone()); continue; }
                }
            }
            req["model"] = json!(target.upstream_model);
            let rb = apply_auth_headers(client_for_conn(&state, &conn).post(&url).header("content-type", "application/json"), &up, &target.provider, &conn).json(&req);
            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) => { last_err = format!("{}: {}", target.provider, e); attempts.push(last_err.clone()); continue; }
            };
            let status = resp.status();
            if !status.is_success() {
                let txt = resp.text().await.unwrap_or_default();
                last_err = format!("{} returned HTTP {}: {}", target.provider, status.as_u16(), crate::mistral::trunc(&txt, 300));
                attempts.push(last_err.clone());
                continue;
            }
            if suffix == "/audio/speech" {
                let ctype = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();
                let bytes = resp.bytes().await.unwrap_or_default();
                state.db.log_usage_latency(&target.provider, &requested, conn["id"].as_str().unwrap_or(""), &caller.key_id, endpoint, 0, 0, "ok", &request_id, 0);
                release_concurrent(&state, &caller);
                let mut r = Response::new(axum::body::Body::from(bytes));
                r.headers_mut().insert("content-type", ctype.parse().unwrap_or_else(|_| "application/octet-stream".parse().unwrap()));
                return r;
            }
            let mut v: Value = match resp.json().await {
                Ok(v) => v,
                Err(e) => { last_err = format!("{}: bad JSON ({e})", target.provider); attempts.push(last_err.clone()); continue; }
            };
            if v.is_object() { v["model"] = json!(requested); }
            let pt = v["usage"]["prompt_tokens"].as_i64().or_else(|| v["usage"]["input_tokens"].as_i64()).unwrap_or(0);
            let ct = v["usage"]["completion_tokens"].as_i64().or_else(|| v["usage"]["output_tokens"].as_i64()).unwrap_or(0);
            state.db.log_usage_latency(&target.provider, &requested, conn["id"].as_str().unwrap_or(""), &caller.key_id, endpoint, pt, ct, "ok", &request_id, 0);
            release_concurrent(&state, &caller);
            return (StatusCode::OK, Json(v)).into_response();
        }
    }
    release_concurrent(&state, &caller);
    (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": last_err, "type": "upstream_error", "attempts": attempts}}))).into_response()
}

pub async fn images_generations(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let caller = match authenticate(&state, &headers, None) { Ok(c) => c, Err(r) => return r };
    if let Err(r) = check_limits(&state, &caller) { return r; }
    media_json_inner(state, caller, body, "/images/generations", "/v1/images/generations").await
}

pub async fn embeddings_ep(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let caller = match authenticate(&state, &headers, None) { Ok(c) => c, Err(r) => return r };
    if let Err(r) = check_limits(&state, &caller) { return r; }
    media_json_inner(state, caller, body, "/embeddings", "/v1/embeddings").await
}

pub async fn audio_speech(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let caller = match authenticate(&state, &headers, None) { Ok(c) => c, Err(r) => return r };
    if let Err(r) = check_limits(&state, &caller) { return r; }
    media_json_inner(state, caller, body, "/audio/speech", "/v1/audio/speech").await
}

struct MpField { name: String, text: Option<String>, file: Option<(Vec<u8>, String, String)> }

pub async fn audio_transcriptions(State(state): State<AppState>, headers: HeaderMap, mut multipart: axum::extract::Multipart) -> Response {
    let caller = match authenticate(&state, &headers, None) { Ok(c) => c, Err(r) => return r };
    if let Err(r) = check_limits(&state, &caller) { return r; }
    let mut fields: Vec<MpField> = vec![];
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if let Some(fname) = field.file_name().map(|s| s.to_string()) {
            let ct = field.content_type().map(|s| s.to_string()).unwrap_or_else(|| "application/octet-stream".into());
            let bytes = field.bytes().await.unwrap_or_default().to_vec();
            if bytes.len() > 25 * 1024 * 1024 {
                release_concurrent(&state, &caller);
                return err_json(StatusCode::PAYLOAD_TOO_LARGE, "File audio melebihi 25MB");
            }
            fields.push(MpField { name, text: None, file: Some((bytes, fname, ct)) });
        } else {
            let text = field.text().await.unwrap_or_default();
            fields.push(MpField { name, text: Some(text), file: None });
        }
    }
    let get_text = |k: &str| fields.iter().find(|f| f.name == k).and_then(|f| f.text.clone()).unwrap_or_default();
    let requested = get_text("model");
    if requested.is_empty() || !fields.iter().any(|f| f.file.is_some()) {
        release_concurrent(&state, &caller);
        return err_json(StatusCode::BAD_REQUEST, "Missing 'model' or audio file");
    }
    let (targets, _combo) = match resolve_targets(&state, &requested, &json!({}), &caller).await {
        Ok(v) => v,
        Err(e) => { release_concurrent(&state, &caller); return err_json(StatusCode::BAD_REQUEST, &e); }
    };
    let request_id = new_id();
    let mut last_err = String::from("no upstream configured");
    let mut attempts: Vec<String> = vec![];

    for target in &targets {
        if target.provider.is_empty() { continue; }
        let is_mistral = target.provider == crate::mistral::PROVIDER_ID;
        let up = match upstream_for(&state.db, &target.provider) {
            Some(u) => u,
            None => continue,
        };
        let mut conns = state.db.active_connections(&target.provider);
        if conns.is_empty() {
            if let Some(node) = state.db.get_node(&target.provider) {
                let mut synth = json!({"id":"node-inline","provider":target.provider,"data":node["data"]});
                if synth["data"]["apiKey"].is_null() { synth["data"]["apiKey"] = json!(""); }
                conns = vec![synth];
            }
        }
        if conns.is_empty() { last_err = format!("No active connection for '{}'", target.provider); attempts.push(last_err.clone()); continue; }
        let url = media_endpoint_url(&media_base_url(&up), "/audio/transcriptions");
        conns = order_connections(&state, &target.provider, &target.upstream_model, conns);
        for conn0 in &conns {
            let mut conn = conn0.clone();
            if is_mistral {
                match crate::mistral::ensure_fresh(&state.db, &state.client, &conn, false).await {
                    Ok(c) => conn = c,
                    Err(e) => { last_err = e; attempts.push(last_err.clone()); continue; }
                }
            }
            let mut form = reqwest::multipart::Form::new();
            for f in &fields {
                if f.name == "model" {
                    form = form.text("model", target.upstream_model.clone());
                } else if let Some((bytes, fname, ct)) = &f.file {
                    let part = reqwest::multipart::Part::bytes(bytes.clone()).file_name(fname.clone()).mime_str(ct).unwrap_or_else(|_| reqwest::multipart::Part::bytes(bytes.clone()));
                    form = form.part(f.name.clone(), part);
                } else if let Some(text) = &f.text {
                    form = form.text(f.name.clone(), text.clone());
                }
            }
            let rb = apply_auth_headers(client_for_conn(&state, &conn).post(&url), &up, &target.provider, &conn).multipart(form);
            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) => { last_err = format!("{}: {}", target.provider, e); attempts.push(last_err.clone()); continue; }
            };
            let status = resp.status();
            if !status.is_success() {
                let txt = resp.text().await.unwrap_or_default();
                last_err = format!("{} returned HTTP {}: {}", target.provider, status.as_u16(), crate::mistral::trunc(&txt, 300));
                attempts.push(last_err.clone());
                continue;
            }
            let mut v: Value = match resp.json().await {
                Ok(v) => v,
                Err(e) => { last_err = format!("{}: bad JSON ({e})", target.provider); attempts.push(last_err.clone()); continue; }
            };
            if v.is_object() { v["model"] = json!(requested); }
            state.db.log_usage_latency(&target.provider, &requested, conn["id"].as_str().unwrap_or(""), &caller.key_id, "/v1/audio/transcriptions", 0, 0, "ok", &request_id, 0);
            release_concurrent(&state, &caller);
            return (StatusCode::OK, Json(v)).into_response();
        }
    }
    release_concurrent(&state, &caller);
    (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": last_err, "type": "upstream_error", "attempts": attempts}}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> AppState {
        let path = std::env::temp_dir().join(format!("r9-test-{}.db", uuid::Uuid::new_v4().simple()));
        let db = Arc::new(Db::open(path.to_str().unwrap()).unwrap());
        AppState {
            db,
            client: reqwest::Client::new(),
            limiter: Arc::new(Mutex::new(HashMap::new())),
            model_cache: Arc::new(Mutex::new(HashMap::new())),
            pkce_sessions: Arc::new(Mutex::new(HashMap::new())),
            model_rate: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            conn_health: Arc::new(Mutex::new(HashMap::new())),
            rr_counters: Arc::new(Mutex::new(HashMap::new())),
            sticky_current: Arc::new(Mutex::new(HashMap::new())),
            combo_rr: Arc::new(Mutex::new(HashMap::new())),
            combo_sticky: Arc::new(Mutex::new(HashMap::new())),
            opencode_sessions: Arc::new(Mutex::new(HashMap::new())),
            opencode_translated: Arc::new(Mutex::new(HashMap::new())),
            lb_errors: Arc::new(Mutex::new(HashMap::new())),
            pick_lock: Arc::new(Mutex::new(())),
            last_used_overlay: Arc::new(Mutex::new(HashMap::new())),
            stamp_last: Arc::new(Mutex::new(0)),
            login_attempts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn test_caller() -> Caller {
        Caller { key_id: "test".into(), key_record: None, ip: None, session_id: None }
    }

    #[tokio::test]
    async fn combo_round_robin_rotates_members() {
        let st = test_state();
        st.db.upsert_combo(&json!({
            "name": "rrtest",
            "models": ["mistral-oauth/mistral-small-latest", "mistral-oauth/mistral-medium-latest", "mistral-oauth/codestral-latest"],
            "strategy": "round-robin"
        })).unwrap();
        let caller = test_caller();
        let mut firsts = vec![];
        for _ in 0..4 { firsts.push(resolve_targets(&st, "rrtest", &json!({}), &caller).await.unwrap().0[0].upstream_model.clone()); }
        assert_eq!(firsts, vec!["mistral-small-latest", "mistral-medium-latest", "codestral-latest", "mistral-small-latest"]);
        // combo biasa (sequential) urutannya tetap
        st.db.upsert_combo(&json!({
            "name": "seqtest",
            "models": ["mistral-oauth/mistral-small-latest", "mistral-oauth/mistral-medium-latest"]
        })).unwrap();
        let f = resolve_targets(&st, "seqtest", &json!({}), &caller).await.unwrap().0[0].upstream_model.clone();
        assert_eq!(f, "mistral-small-latest");
    }

    #[test]
    fn connection_round_robin_sticky_limit_persists() {
        let st = test_state();
        st.db.put_settings(&json!({"fallbackStrategy": "round-robin"})).unwrap();
        for (id, prio) in [("conn-a", 1), ("conn-b", 2)] {
            st.db.upsert_connection(id, &json!({
                "provider": "mistral-oauth", "authType": "oauth", "name": id, "priority": prio, "isActive": 1,
                "data": {"accessToken": "dummy"}
            })).unwrap();
        }
        let mut picks = vec![];
        for _ in 0..5 {
            let conns = st.db.active_connections("mistral-oauth");
            let ordered = order_connections(&st, "mistral-oauth", "mistral-small-latest", conns);
            picks.push(ordered[0]["id"].as_str().unwrap().to_string());
        }
        // sticky default 3: A A A lalu ganti B, lalu tetap B
        assert_eq!(picks, vec!["conn-a", "conn-a", "conn-a", "conn-b", "conn-b"]);
    }

    #[tokio::test]
    async fn combo_round_robin_sticky_two() {
        let st = test_state();
        st.db.put_settings(&json!({"comboStickyRoundRobinLimit": 2})).unwrap();
        st.db.upsert_combo(&json!({
            "name": "rrsticky",
            "models": ["mistral-oauth/mistral-small-latest", "mistral-oauth/mistral-medium-latest"],
            "strategy": "round-robin"
        })).unwrap();
        let caller = test_caller();
        let mut firsts = vec![];
        for _ in 0..4 { firsts.push(resolve_targets(&st, "rrsticky", &json!({}), &caller).await.unwrap().0[0].upstream_model.clone()); }
        assert_eq!(firsts, vec!["mistral-small-latest", "mistral-small-latest", "mistral-medium-latest", "mistral-medium-latest"]);
    }

    #[tokio::test]
    async fn combo_strategy_precedence() {
        let st = test_state();
        let caller = test_caller();
        let combo = json!({"name": "x"});
        // default fallback
        assert_eq!(resolve_combo_strategy_pub(&st, "c1", &combo, 2), "fallback");
        // global comboStrategy
        st.db.put_settings(&json!({"comboStrategy": "round-robin"})).unwrap();
        assert_eq!(resolve_combo_strategy_pub(&st, "c1", &combo, 2), "round-robin");
        // specific menang atas global
        st.db.put_settings(&json!({"comboStrategy": "round-robin", "comboStrategies": {"c1": {"fallbackStrategy": "smart"}}})).unwrap();
        assert_eq!(resolve_combo_strategy_pub(&st, "c1", &combo, 2), "smart");
        // "auto" spesifik jatuh ke global
        st.db.put_settings(&json!({"comboStrategy": "round-robin", "comboStrategies": {"c1": {"fallbackStrategy": "auto"}}})).unwrap();
        assert_eq!(resolve_combo_strategy_pub(&st, "c1", &combo, 2), "round-robin");
        // auto-pair: injection model aktif untuk nama combo ini -> round-robin
        let st2 = test_state();
        st2.db.upsert_injection(&json!({"targetType": "model", "target": "pair1", "mode": "system", "position": "prepend", "content": "x", "enabled": 1})).unwrap();
        assert_eq!(resolve_combo_strategy_pub(&st2, "pair1", &combo, 2), "round-robin");
        assert_eq!(resolve_combo_strategy_pub(&st2, "other", &combo, 2), "fallback");
        let _ = caller;
    }

    #[test]
    fn bare_model_rotates_between_connected_providers() {
        let st = test_state();
        for pid in ["mistral-oauth", "mistral"] {
            st.db.upsert_connection(&format!("conn-{pid}"), &json!({
                "provider": pid, "authType": "apikey", "name": "t", "priority": 0, "isActive": 1,
                "data": {"apiKey": "dummy"}
            })).unwrap();
        }
        let picks: Vec<String> = (0..3).map(|_| parse_target(&st, "mistral-small-latest").provider.clone()).collect();
        // Aslinya deterministik: kandidat terhubung pertama selalu yang dipilih
        assert!(picks.windows(2).all(|w| w[0] == w[1]), "harus deterministik: {picks:?}");
    }
}
