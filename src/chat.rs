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
        return Ok(Caller { key_id: "noauth".into(), key_record: None, ip });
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
    Ok(Caller { key_id: rec["id"].as_str().unwrap_or("").to_string(), key_record: Some(rec), ip })
}

fn check_limits(state: &AppState, caller: &Caller) -> Result<(), Response> {
    let rec = match &caller.key_record { Some(r) => r, None => return Ok(()) };
    let limits = &rec["limits"];
    let quota = &rec["quota"];
    let now = Instant::now();
    let mut map = state.limiter.lock().unwrap();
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

fn release_concurrent(state: &AppState, caller: &Caller) {
    if caller.key_record.is_none() { return; }
    if let Some(st) = state.limiter.lock().unwrap().get_mut(&caller.key_id) {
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
struct Target { provider: String, upstream_model: String }

fn resolve_targets(db: &Db, model: &str) -> Result<(Vec<Target>, Option<Value>), String> {
    if let Some(combo) = db.get_combo(model) {
        let members = combo["models"].as_array().cloned().unwrap_or_default();
        let mut targets = vec![];
        for m in &members {
            let s = m.as_str().map(|x| x.to_string())
                .or_else(|| m["model"].as_str().map(|x| x.to_string()))
                .or_else(|| m["id"].as_str().map(|x| x.to_string()))
                .unwrap_or_default();
            if !s.is_empty() { targets.push(parse_target(db, &s)); }
        }
        if targets.is_empty() { return Err(format!("Combo '{model}' has no usable models")); }
        return Ok((targets, Some(combo)));
    }
    Ok((vec![parse_target(db, model)], None))
}

fn parse_target(db: &Db, s: &str) -> Target {
    if let Some(idx) = s.find('/') {
        return Target { provider: registry::canonical_provider(&s[..idx]), upstream_model: s[idx + 1..].to_string() };
    }
    // bare model: cari provider terdaftar yang punya model ini & punya koneksi aktif,
    // fallback registry saja.
    for p in registry::all_providers() {
        let models = p["models"].as_array().cloned().unwrap_or_default();
        if models.iter().any(|m| m["id"] == s) {
            let pid = p["id"].as_str().unwrap_or("").to_string();
            if !db.active_connections(&pid).is_empty() || db.get_node(&pid).is_some() {
                return Target { provider: pid, upstream_model: s.to_string() };
            }
        }
    }
    for p in registry::all_providers() {
        let models = p["models"].as_array().cloned().unwrap_or_default();
        if models.iter().any(|m| m["id"] == s) {
            return Target { provider: p["id"].as_str().unwrap_or("").to_string(), upstream_model: s.to_string() };
        }
    }
    Target { provider: String::new(), upstream_model: s.to_string() }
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

fn build_request(client: &reqwest::Client, up: &Upstream, provider_id: &str, upstream_model: &str, req: &Value, conn: &Value, stream: bool) -> reqwest::RequestBuilder {
    let key = conn_key(conn);
    let mut body: Value;
    let url: String;
    let mut rb: reqwest::RequestBuilder;
    match up.format.as_str() {
        "claude" => {
            url = registry::chat_url(&up.base, "claude", upstream_model);
            body = translate::openai_to_claude(req, upstream_model);
            body["stream"] = json!(stream);
            rb = client.post(&url).header("x-api-key", &key).header("anthropic-version", "2023-06-01");
        }
        "gemini" => {
            let verb = if stream { "streamGenerateContent?alt=sse" } else { "generateContent" };
            url = format!("{}/v1beta/models/{}:{}", up.base.trim_end_matches('/'), upstream_model, verb);
            body = translate::openai_to_gemini(req);
            rb = client.post(&url);
            if !key.is_empty() { rb = rb.header("x-goog-api-key", &key); }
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
    rb.header("content-type", "application/json").json(&body)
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
            let has_usage = v["usage"]["total_tokens"].as_i64().unwrap_or(0) > 0;
            !(has_text || has_calls || has_usage)
        }
    }
}

fn inflight_inc(state: &AppState, id: &str) { *state.inflight.lock().unwrap().entry(id.to_string()).or_insert(0) += 1; }
fn inflight_dec(state: &AppState, id: &str) {
    if let Some(v) = state.inflight.lock().unwrap().get_mut(id) { *v = (*v - 1).max(0); }
}
fn health_fail(state: &AppState, id: &str) {
    let mut map = state.conn_health.lock().unwrap();
    let e = map.entry(id.to_string()).or_insert((0, 0));
    e.0 += 1; e.1 = crate::mistral::now_ms();
}
fn health_ok(state: &AppState, id: &str) {
    if let Some(e) = state.conn_health.lock().unwrap().get_mut(id) { e.0 = 0; }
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
fn sort_connections(state: &AppState, conns: &mut Vec<Value>) {
    conns.sort_by_key(|c| c["priority"].as_i64().unwrap_or(0));
    let strategy = state.db.get_settings()["routingStrategy"].as_str().unwrap_or("balanced").to_string();
    if strategy == "least-busy" {
        let infl = state.inflight.lock().unwrap().clone();
        conns.sort_by_key(|c| infl.get(c["id"].as_str().unwrap_or("")).copied().unwrap_or(0));
    } else {
        // balanced: koneksi dalam cooldown (gagal >=3, 60 dtk terakhir) ditaruh terakhir
        let health = state.conn_health.lock().unwrap().clone();
        let now = crate::mistral::now_ms();
        conns.sort_by_key(|c| {
            let (f, last) = health.get(c["id"].as_str().unwrap_or("")).copied().unwrap_or((0, 0));
            if f >= 3 && now - last < 60_000 { 1 } else { 0 }
        });
    }
}

async fn handle_chat_inner(state: AppState, caller: Caller, mut req: Value, endpoint: &str) -> Response {
    let started_at = Instant::now();
    let requested = req["model"].as_str().unwrap_or("").to_string();
    if requested.is_empty() {
        release_concurrent(&state, &caller);
        return err_json(StatusCode::BAD_REQUEST, "Missing 'model'");
    }
    let (targets, combo) = match resolve_targets(&state.db, &requested) {
        Ok(v) => v,
        Err(e) => { release_concurrent(&state, &caller); return err_json(StatusCode::BAD_REQUEST, &e); }
    };
    apply_injections(&state.db, &mut req, &caller, &requested, &combo);
    let stream = req["stream"].as_bool().unwrap_or(false);
    let request_id = new_id();
    let mut last_err = String::from("no upstream configured");
    let mut attempts: Vec<String> = vec![];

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
            let mut map = state.model_rate.lock().unwrap();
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
        if conns.is_empty() {
            last_err = format!("No active connection for provider '{}'", target.provider);
            attempts.push(last_err.clone());
            continue;
        }
        sort_connections(&state, &mut conns);

        for conn0 in &conns {
            let mut conn = conn0.clone();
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

            let mut attempt = 0;
            'attempt_loop: loop {
                attempt += 1;
                inflight_inc(&state, conn["id"].as_str().unwrap_or(""));
                let proxy_client = client_for_conn(&state, &conn);
                let rb = build_request(&proxy_client, &up, &target.provider, &target.upstream_model, &req, &conn, stream);
                let resp = match rb.send().await {
                    Ok(r) => r,
                    Err(e) => { inflight_dec(&state, conn["id"].as_str().unwrap_or("")); health_fail(&state, conn["id"].as_str().unwrap_or("")); last_err = format!("{}: {}", target.provider, e); attempts.push(last_err.clone()); break 'attempt_loop; }
                };
                let status = resp.status();
                inflight_dec(&state, conn["id"].as_str().unwrap_or(""));
                if !status.is_success() {
                    health_fail(&state, conn["id"].as_str().unwrap_or(""));
                    // Mistral: 401 -> paksa refresh sekali lalu retry koneksi yang sama
                    if is_mistral && status.as_u16() == 401 && attempt == 1 {
                        match crate::mistral::ensure_fresh(&state.db, &state.client, &conn, true).await {
                            Ok(c) => { conn = c; continue 'attempt_loop; }
                            Err(e) => { last_err = e; attempts.push(last_err.clone()); break 'attempt_loop; }
                        }
                    }
                    let txt = resp.text().await.unwrap_or_default();
                    last_err = format!("{} returned HTTP {}: {}", target.provider, status.as_u16(), &txt[..txt.len().min(300)]);
                    attempts.push(last_err.clone());
                    break 'attempt_loop;
                }
                health_ok(&state, conn["id"].as_str().unwrap_or(""));
                if !stream {
                    let v: Value = match resp.json().await {
                        Ok(v) => v,
                        Err(e) => { last_err = format!("{}: bad JSON ({e})", target.provider); attempts.push(last_err.clone()); break 'attempt_loop; }
                    };
                    let mut translated = match up.format.as_str() {
                        "claude" => translate::claude_to_openai(&v, &requested),
                        "gemini" => translate::gemini_to_openai(&v, &requested),
                        _ => { let mut x = v.clone(); x["model"] = json!(requested); x }
                    };
                    if is_mistral { crate::mistral::normalize_openai_response(&mut translated); }
                    if up.format == "openai" && is_flaky_openai(&translated) {
                        last_err = format!("{}: flaky empty response, failing over", target.provider);
                        attempts.push(last_err.clone());
                        break 'attempt_loop;
                    }
                    let pt = translated["usage"]["prompt_tokens"].as_i64().unwrap_or(0);
                    let ct = translated["usage"]["completion_tokens"].as_i64().or_else(|| translated["usage"]["output_tokens"].as_i64()).unwrap_or(0);
                    state.db.log_usage_full(&target.provider, &requested, conn["id"].as_str().unwrap_or(""), &caller.key_id, endpoint, pt, ct, "ok", &request_id, started_at.elapsed().as_millis() as i64, caller.ip.as_deref().unwrap_or(""));
                    release_concurrent(&state, &caller);
                    return (StatusCode::OK, Json(translated)).into_response();
                } else {
                    return stream_response(state.clone(), caller, resp, &up, target, conn["id"].as_str().unwrap_or("").to_string(), &requested, &request_id, endpoint);
                }
            }
        }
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
) -> Response {
    struct S {
        stream: futures_util::stream::BoxStream<'static, Result<bytes::Bytes, reqwest::Error>>,
        buf: String,
        done: bool,
        released: bool,
        saw_done: bool,
        started_ms: i64,
        ip: String,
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
                if let Some(r) = st.limiter.lock().unwrap().get_mut(&st.caller_key) {
                    r.concurrent = (r.concurrent - 1).max(0);
                }
            }
            st.db.log_usage_full(&st.provider, &st.model, &st.conn, &st.caller_key, &st.ep, st.pt, st.ct, "ok(stream)", &st.id, (crate::mistral::now_ms() - st.started_ms).max(0), &st.ip);
        }
    }

    let init = S {
        stream: Box::pin(resp.bytes_stream()),
        buf: String::new(),
        done: false,
        released: false,
        saw_done: false,
        started_ms: crate::mistral::now_ms(),
        ip: caller.ip.clone().unwrap_or_default(),
        fmt: up.format.clone(),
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
        match st.stream.next().await {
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
                        if parsed["type"] == "message_stop" {
                            out.extend_from_slice(format!("data: {}\n\n", translate::openai_chunk_done(&st.model, &st.id)).as_bytes());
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
                if st.fmt != "openai" && !st.saw_done {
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
    let caller = match authenticate(&state, &headers, Some(peer.ip().to_string())) { Ok(c) => c, Err(r) => return r };
    if let Err(r) = check_limits(&state, &caller) { return r; }
    if body["stream"].as_bool().unwrap_or(false) && body["stream_options"].is_null() && body["model"].as_str().map(|m| !m.contains("claude")).unwrap_or(true) {
        body["stream_options"] = json!({"include_usage": true});
    }
    handle_chat_inner(state, caller, body, "/v1/chat/completions").await
}

/// POST /v1/messages (format Claude masuk) -> internal OpenAI -> upstream -> format Claude keluar (non-stream)
pub async fn claude_messages(State(state): State<AppState>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let caller = match authenticate(&state, &headers, Some(peer.ip().to_string())) { Ok(c) => c, Err(r) => return r };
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
    if let Some((t, v)) = state.model_cache.lock().unwrap().get(&url).cloned() {
        if t.elapsed() < Duration::from_secs(60) { return v; }
    }
    let mut rb = state.client.get(&url);
    if fmt == "claude" { rb = rb.header("x-api-key", key).header("anthropic-version", "2023-06-01"); }
    else if fmt == "gemini" { if !key.is_empty() { rb = rb.header("x-goog-api-key", key); } }
    else if !key.is_empty() { rb = rb.bearer_auth(key); }
    let out = match rb.send().await {
        Ok(r) if r.status().is_success() => {
            let v: Value = r.json().await.unwrap_or(json!({}));
            let arr = v["data"].as_array().or_else(|| v["models"].as_array()).cloned().unwrap_or_default();
            arr.iter().filter_map(|m| m["id"].as_str().or_else(|| m["name"].as_str()).map(|s| s.trim_start_matches("models/").to_string())).collect()
        }
        _ => vec![],
    };
    state.model_cache.lock().unwrap().insert(url, (Instant::now(), out.clone()));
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
            // mistral-oauth: model live dari katalog akun tidak selalu memuat semua seed
            // (mis. GLM vibe-free), jadi seed selalu ditampilkan; live fetch dilewati.
            if p["passthrough"].as_bool().unwrap_or(false) && pid != crate::mistral::PROVIDER_ID {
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
    let caller = Caller { key_id: "dashboard-test".into(), key_record: None, ip: None };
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
    let (targets, _combo) = match resolve_targets(&state.db, &requested) {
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
                last_err = format!("{} returned HTTP {}: {}", target.provider, status.as_u16(), &txt[..txt.len().min(300)]);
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
    let (targets, _combo) = match resolve_targets(&state.db, &requested) {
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
                last_err = format!("{} returned HTTP {}: {}", target.provider, status.as_u16(), &txt[..txt.len().min(300)]);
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
