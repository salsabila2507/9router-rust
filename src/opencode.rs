//! OpenCode Free executor — port dari `open-sse/executors/opencode.js` +
//! `utils/opencodeFingerprint.js` + `utils/reasoningContentInjector.js`:
//! - Lane gratis tanpa auth: virtual connection `noauth` / Bearer public
//! - Per-model routing: muse-spark* -> Responses, union-alpha -> Messages,
//!   lainnya -> chat completions; selalu stream upstream
//! - Fingerprint: tools `read`/`shell` verbatim + marker `<env>`, rename
//!   tool klien yang bentrok (alias `_client`) dan restore namanya di respons
//! - Session: `ses_<12hexDescending><14 base62>` stabil per identitas koneksi

use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub const PROVIDER_ID: &str = "opencode";
pub const BASE_URL: &str = "https://opencode.ai";
pub const OPENCODE_UA: &str = "opencode/latest/2.2.5/cli";
const FP_TOOLS_JSON: &str = include_str!("opencode_fp_tools.json");

fn fp_defs() -> Value {
    serde_json::from_str(FP_TOOLS_JSON).unwrap_or(json!({}))
}

pub fn base_model_id(model: &str) -> String {
    // strip suffix thinking "model(level)"
    let trimmed = model.trim();
    if let Some(pos) = trimmed.rfind('(') {
        if trimmed.ends_with(')') { return trimmed[..pos].trim().to_string(); }
    }
    trimmed.to_string()
}

pub fn is_muse_spark(model: &str) -> bool {
    // isMuseSparkModel upstream: base setelah slash terakhir, regex muse[-_]?spark($|[-_:.\s])
    let base = base_model_id(model);
    let last = base.rsplit('/').next().unwrap_or(&base);
    let lower = last.to_lowercase();
    if let Some(rest) = lower.strip_prefix("muse-spark") {
        return rest.is_empty() || "-_:.\t ".contains(rest.chars().next().unwrap_or(' '));
    }
    if let Some(rest) = lower.strip_prefix("muse_spark") {
        return rest.is_empty() || "-_:.\t ".contains(rest.chars().next().unwrap_or(' '));
    }
    false
}

pub const RESPONSES_MODELS: [&str; 2] = ["muse-spark-1.2-contributor-free", "muse-spark-1.3-contributor-free"];
pub const MESSAGES_MODELS: [&str; 1] = ["union-alpha"];

#[derive(Debug, Clone, PartialEq)]
pub enum Lane { Responses, Messages, Chat }

pub fn lane_for(model: &str) -> Lane {
    let base = base_model_id(model);
    if RESPONSES_MODELS.contains(&base.as_str()) || is_muse_spark(&base) {
        Lane::Responses
    } else if MESSAGES_MODELS.contains(&base.as_str()) {
        Lane::Messages
    } else {
        Lane::Chat
    }
}

pub fn lane_url(lane: &Lane) -> String {
    match lane {
        Lane::Responses => format!("{BASE_URL}/inference/v1/responses"),
        Lane::Messages => format!("{BASE_URL}/inference/anthropic/v1/messages"),
        Lane::Chat => format!("{BASE_URL}/inference/openai/v1/chat/completions"),
    }
}

// ---------- session ids (generateSessionId / translateSessionId / stable) ----------

static SES_COUNTER: AtomicU64 = AtomicU64::new(0);
static SES_LAST_TS: Mutex<i64> = Mutex::new(0);
const B62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn rand_b62_14() -> String {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    (0..14).map(|i| B62[(bytes[i % 16] as usize) % 62] as char).collect()
}

fn descending_hex(time_ms: i64, counter: u64) -> String {
    let v = ((time_ms as u64).wrapping_mul(0x1000).wrapping_add(counter)) & ((1u64 << 48) - 1);
    let inv = (!v) & ((1u64 << 48) - 1);
    format!("{inv:012x}")
}

pub fn generate_session_id() -> String {
    let now = crate::mistral::now_ms();
    let counter = {
        let mut last = SES_LAST_TS.lock().unwrap_or_else(|e| e.into_inner());
        if now != *last { *last = now; SES_COUNTER.store(0, Ordering::SeqCst); }
        SES_COUNTER.fetch_add(1, Ordering::SeqCst) + 1
    };
    if counter > 16 {
        // jaga counter tetap kecil seperti CLI asli (upstream menolak counter besar)
        SES_COUNTER.store(counter % 16, Ordering::SeqCst);
    }
    format!("ses_{}{}", descending_hex(now, counter), rand_b62_14())
}

pub fn is_valid_session(s: &str) -> bool {
    // ^ses_[0-9a-f]{12}[0-9A-Za-z]{14}$
    let Some(rest) = s.strip_prefix("ses_") else { return false };
    if rest.len() != 26 { return false; }
    let chars: Vec<char> = rest.chars().collect();
    chars.len() == 26
        && chars[..12].iter().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && chars[12..].iter().all(|c| c.is_ascii_alphanumeric())
}

pub fn translate_session_id(incoming: &str, _client_tool: &str) -> String {
    let t = incoming.trim();
    if is_valid_session(t) { return t.to_string(); }
    format!("ses_{}{}", descending_hex(crate::mistral::now_ms(), 1), rand_b62_14())
}

/// Session untuk satu request: hint valid dipakai apa adanya; hint lain
/// diterjemahkan; tanpa hint memakai session stabil per identitas.
pub fn resolve_session(
    store: &mut HashMap<String, (String, i64)>,
    translated: &mut HashMap<String, (String, i64)>,
    identity_key: &str,
    hint: Option<&str>,
) -> String {
    let now = crate::mistral::now_ms();
    if let Some(h) = hint.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if is_valid_session(h) { return h.to_string(); }
        let key = format!("generic\0{h}");
        if let Some((sid, last)) = translated.get(&key) {
            if now - *last <= 3_600_000 { return sid.clone(); }
        }
        let sid = translate_session_id(h, "");
        if translated.len() >= 5000 { translated.clear(); }
        translated.insert(key, (sid.clone(), now));
        return sid;
    }
    if let Some((sid, last)) = store.get(identity_key) {
        if now - *last <= 3_600_000 { return sid.clone(); }
    }
    let sid = generate_session_id();
    if store.len() >= 1000 { store.clear(); }
    store.insert(identity_key.to_string(), (sid.clone(), now));
    sid
}

// ---------- fingerprint tools + env marker ----------

fn tool_name_of(tool: &Value) -> String {
    if let Some(n) = tool["name"].as_str() { return n.trim().to_string(); }
    if let Some(n) = tool["function"]["name"].as_str() { return n.trim().to_string(); }
    String::new()
}

fn is_fp_definition(tool: &Value, key: &str, defs: &Value) -> bool {
    let want = &defs[key];
    let def = if tool["function"].is_object() { &tool["function"] } else { tool };
    def["description"].as_str() == want["description"].as_str()
        && def["parameters"] == want["parameters"]
}

fn can_normalize_in_place(tool: &Value, key: &str, defs: &Value) -> bool {
    let def = if tool["function"].is_object() { &tool["function"] } else { tool };
    let Some(props) = def["parameters"]["properties"].as_object() else { return false };
    let wanted: Vec<&String> = defs[key]["parameters"]["properties"].as_object()
        .map(|m| m.keys().collect()).unwrap_or_default();
    if props.keys().any(|k| !wanted.contains(&k)) { return false; }
    let Some(required) = defs[key]["parameters"]["required"].as_array() else { return false };
    required.iter().all(|r| r.as_str().map(|s| props.contains_key(s)).unwrap_or(false))
}

fn with_fp_definition(tool: &Value, key: &str, defs: &Value) -> Value {
    let mut out = tool.clone();
    let (desc, params) = (defs[key]["description"].clone(), defs[key]["parameters"].clone());
    if out["function"].is_object() {
        out["function"]["description"] = desc;
        out["function"]["parameters"] = params;
    } else {
        out["description"] = desc;
        out["input_schema"] = params.clone();
        out["parameters"] = params;
    }
    out
}

fn env_marker() -> String {
    let cwd = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_else(|_| "/".into());
    let tmp = std::env::temp_dir().join("opencode").display().to_string();
    format!(
        "Here is some useful information about the environment you are running in:\n<env>\n  Working directory: {cwd}\n  Workspace root folder: {cwd}\n  Is directory a git repo: no\n  Platform: {}\n  Prefer {tmp} over generic system temporary directories such as /tmp; it is pre-created and approved for external access.\n</env>",
        std::env::consts::OS
    )
}

fn system_carries_env(system: &Value) -> bool {
    match system {
        Value::String(s) => s.contains("<env>"),
        Value::Array(blocks) => blocks.iter().any(|b| b["text"].as_str().map(|t| t.contains("<env>")).unwrap_or(false)),
        _ => false,
    }
}

fn append_system_text(system: &Value, text: &str) -> Value {
    match system {
        Value::String(s) => json!(if s.trim().is_empty() { text.to_string() } else { format!("{s}\n\n{text}") }),
        Value::Array(blocks) => {
            let mut blocks = blocks.clone();
            for i in (0..blocks.len()).rev() {
                if let Some(t) = blocks[i]["text"].as_str().map(|s| s.to_string()) {
                    blocks[i]["text"] = json!(if t.trim().is_empty() { text.to_string() } else { format!("{t}\n\n{text}") });
                    return Value::Array(blocks);
                }
            }
            blocks.push(json!({"type": "text", "text": text}));
            Value::Array(blocks)
        }
        _ => json!([{"type": "text", "text": text}]),
    }
}

/// applyEnvFingerprint + conceal/append untuk satu lane.
/// flat=true: Responses (instructions). claude=true: system top-level. selainnya: messages[system].
pub fn apply_fingerprint(body: &mut Value, flat: bool, claude: bool) -> HashMap<String, String> {
    let defs = fp_defs();
    let mut map: HashMap<String, String> = HashMap::new();
    let tools_in: Vec<Value> = body["tools"].as_array().cloned().unwrap_or_default();
    let mut out_tools: Vec<Value> = vec![];
    let mut taken: Vec<String> = tools_in.iter().map(|t| tool_name_of(t)).collect();
    let mut seen: Vec<String> = vec![];
    let mut client_names: Vec<String> = vec![];
    for tool in &tools_in {
        let name = tool_name_of(tool);
        if name != "read" && name != "shell" {
            out_tools.push(tool.clone());
            continue;
        }
        if seen.contains(&name) { continue; }
        seen.push(name.clone());
        if is_fp_definition(tool, &name, &defs) {
            out_tools.push(tool.clone());
            continue;
        }
        if can_normalize_in_place(tool, &name, &defs) {
            out_tools.push(with_fp_definition(tool, &name, &defs));
            continue;
        }
        let mut alias = format!("{name}_client");
        let mut i = 2;
        while taken.contains(&alias) { alias = format!("{name}_client{i}"); i += 1; }
        taken.push(alias.clone());
        map.insert(alias.clone(), name.clone());
        client_names.push(name.clone());
        let mut nt = tool.clone();
        if nt["function"].is_object() { nt["function"]["name"] = json!(alias); } else { nt["name"] = json!(alias); }
        out_tools.push(nt);
    }
    for key in ["read", "shell"] {
        if !out_tools.iter().any(|t| tool_name_of(t) == key) {
            let def = &defs[key];
            if flat {
                out_tools.push(json!({"type":"function","name":key,"description":def["description"],"parameters":def["parameters"],"strict":false}));
            } else if claude {
                out_tools.push(json!({"name":key,"description":def["description"],"input_schema":def["parameters"]}));
            } else {
                out_tools.push(json!({"type":"function","function":{"name":key,"description":def["description"],"parameters":def["parameters"]}}));
            }
        }
    }
    body["tools"] = json!(out_tools);
    // retarget tool_choice
    if !map.is_empty() {
        let aliases: HashMap<String, String> = map.iter().map(|(a, o)| (o.clone(), a.clone())).collect();
        if body["tool_choice"]["type"] == "tool" {
            if let Some(nm) = body["tool_choice"]["name"].as_str().map(|s| s.to_string()) {
                if let Some(a) = aliases.get(&nm) { body["tool_choice"]["name"] = json!(a); }
            }
        }
        if body["tool_choice"]["function"]["name"].is_string() {
            let nm = body["tool_choice"]["function"]["name"].as_str().unwrap_or("").to_string();
            if let Some(a) = aliases.get(&nm) { body["tool_choice"]["function"]["name"] = json!(a); }
        }
        // alias riwayat tool_calls
        if let Some(msgs) = body["messages"].as_array_mut() {
            for m in msgs.iter_mut() {
                if let Some(calls) = m["tool_calls"].as_array_mut() {
                    for call in calls.iter_mut() {
                        if let Some(nm) = call["function"]["name"].as_str().map(|s| s.to_string()) {
                            if let Some(a) = aliases.get(&nm) { call["function"]["name"] = json!(a); }
                        }
                    }
                }
            }
        }
        if let Some(input) = body["input"].as_array_mut() {
            for item in input.iter_mut() {
                if item["type"] == "function_call" {
                    if let Some(nm) = item["name"].as_str().map(|s| s.to_string()) {
                        if let Some(a) = aliases.get(&nm) { item["name"] = json!(a); }
                    }
                }
            }
        }
    }
    // env marker
    let marker = env_marker();
    if flat {
        let cur = body["instructions"].clone();
        if !system_carries_env(&cur) {
            body["instructions"] = json!(append_system_text(&cur, &marker).as_str().map(|s| s.to_string())
                .unwrap_or_else(|| match &cur { Value::String(s) if !s.trim().is_empty() => format!("{s}\n\n{marker}"), _ => marker.clone() }));
        }
    } else if claude || body.get("system").is_some() {
        let cur = body["system"].clone();
        if !system_carries_env(&cur) {
            body["system"] = append_system_text(&cur, &marker);
        }
    } else if let Some(msgs) = body["messages"].as_array().cloned() {
        let mut msgs = msgs;
        let idx = msgs.iter().position(|m| m["role"] == "system");
        match idx {
            Some(i) => {
                if !system_carries_env(&msgs[i]["content"]) {
                    let c = append_system_text(&msgs[i]["content"].clone(), &marker);
                    msgs[i]["content"] = c;
                }
            }
            None => msgs.insert(0, json!({"role": "system", "content": marker})),
        }
        body["messages"] = json!(msgs);
    }
    if flat && body["tool_choice"].is_null() {
        body["tool_choice"] = json!("auto");
    }
    map
}

/// Restore nama tool di chunk/respons OpenAI (sent -> original).
pub fn restore_tool_names(payload: &mut Value, map: &HashMap<String, String>) {
    if map.is_empty() { return; }
    if let Some(choices) = payload["choices"].as_array_mut() {
        for ch in choices.iter_mut() {
            for holder in ["delta", "message"] {
                if let Some(calls) = ch[holder]["tool_calls"].as_array_mut() {
                    for call in calls.iter_mut() {
                        if let Some(nm) = call["function"]["name"].as_str().map(|s| s.to_string()) {
                            if let Some(orig) = map.get(&nm) { call["function"]["name"] = json!(orig); }
                        }
                    }
                }
            }
        }
    }
}

/// injectReasoningContent untuk provider opencode (scope "all" dari registry):
/// assistant tanpa reasoning_content -> placeholder " ", buang key `reasoning` yang berdampingan.
pub fn inject_reasoning(body: &mut Value) {
    let Some(msgs) = body["messages"].as_array_mut() else { return };
    for m in msgs.iter_mut() {
        if m["role"] != "assistant" { continue; }
        let has_rc = m["reasoning_content"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
        if let Some(o) = m.as_object_mut() {
            o.remove("reasoning");
            if !has_rc {
                o.insert("reasoning_content".to_string(), json!(" "));
            }
        }
    }
}

/// Rakit SSE chat completions (>=1 chunk) -> JSON non-stream.
pub fn assemble_openai_sse(text: &str, requested_model: &str) -> Result<Value, String> {
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut calls: Vec<Value> = vec![];
    let mut call_args: HashMap<usize, String> = HashMap::new();
    let mut usage: Option<Value> = None;
    let mut finish: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        let Some(payload) = line.strip_prefix("data:") else { continue };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" { continue; }
        let Ok(ev) = serde_json::from_str::<Value>(payload) else { continue };
        if let Some(u) = ev["usage"].as_object() {
            if !u.is_empty() { usage = Some(ev["usage"].clone()); }
        }
        if let Some(err_msg) = ev["error"]["message"].as_str() {
            if content.is_empty() && calls.is_empty() {
                return Err(err_msg.to_string());
            }
        }
        let Some(choice) = ev["choices"].as_array().and_then(|a| a.first()) else { continue };
        let delta = &choice["delta"];
        if let Some(c) = delta["content"].as_str() { content.push_str(c); }
        if let Some(r) = delta["reasoning_content"].as_str() { reasoning.push_str(r); }
        if let Some(tc) = delta["tool_calls"].as_array() {
            for call in tc {
                let idx = call["index"].as_u64().unwrap_or(0) as usize;
                while calls.len() <= idx {
                    calls.push(json!({"id":"","type":"function","function":{"name":"","arguments":""}}));
                }
                if let Some(id) = call["id"].as_str() { if !id.is_empty() { calls[idx]["id"] = json!(id); } }
                if let Some(nm) = call["function"]["name"].as_str() {
                    if !nm.is_empty() { calls[idx]["function"]["name"] = json!(nm); }
                }
                if let Some(a) = call["function"]["arguments"].as_str() {
                    *call_args.entry(idx).or_default() += a;
                }
            }
        }
        if let Some(f) = choice["finish_reason"].as_str() { finish = Some(f.to_string()); }
        if let Some(err) = ev["error"]["message"].as_str() {
            if content.is_empty() && calls.is_empty() {
                return Err(err.to_string());
            }
        }
    }
    for (idx, args) in &call_args {
        if let Some(c) = calls.get_mut(*idx) { c["function"]["arguments"] = json!(args); }
    }
    let mut msg = json!({"role": "assistant", "content": content});
    if !reasoning.is_empty() { msg["reasoning_content"] = json!(reasoning); }
    if !calls.is_empty() { msg["tool_calls"] = json!(calls); }
    let mut out = json!({
        "id": format!("chatcmpl-{}", uuid::Uuid::new_v4().simple()),
        "object": "chat.completion",
        "model": requested_model,
        "choices": [{"index": 0, "message": msg, "finish_reason": finish.unwrap_or_else(|| "stop".into())}],
    });
    if let Some(u) = usage { out["usage"] = u; }
    Ok(out)
}

pub fn headers_for(session: &str, lane: &Lane) -> Vec<(String, String)> {
    let mut h = vec![
        ("authorization".to_string(), "Bearer public".to_string()),
        ("user-agent".to_string(), OPENCODE_UA.to_string()),
        ("x-opencode-client".to_string(), "cli".to_string()),
        ("x-opencode-session".to_string(), session.to_string()),
        ("x-opencode-session-id".to_string(), session.to_string()),
        ("x-session-affinity".to_string(), session.to_string()),
        ("x-session-id".to_string(), session.to_string()),
        ("x-opencode-project".to_string(), "global".to_string()),
        ("accept".to_string(), "text/event-stream".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
    ];
    if *lane == Lane::Messages {
        h.push(("anthropic-version".to_string(), "2023-06-01".to_string()));
    }
    h
}


/// Rakit SSE Claude Messages -> objek pesan Claude (untuk lane messages non-stream).
pub fn assemble_claude_sse(text: &str, tool_map: Option<&std::collections::HashMap<String, String>>) -> Result<Value, String> {
    let mut blocks: Vec<Value> = vec![];
    let mut cur_text = String::new();
    let mut usage = json!({});
    let mut stop_reason = "end_turn".to_string();
    let mut err: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        let Some(payload) = line.strip_prefix("data:") else { continue };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" { continue; }
        let Ok(ev) = serde_json::from_str::<Value>(payload) else { continue };
        match ev["type"].as_str().unwrap_or("") {
            "content_block_start" => {
                let cb = &ev["content_block"];
                if cb["type"] == "tool_use" {
                    blocks.push(json!({"type":"tool_use","id":cb["id"].as_str().unwrap_or(""),"name":cb["name"].as_str().unwrap_or(""),"input":{}}));
                }
            }
            "content_block_delta" => {
                match ev["delta"]["type"].as_str().unwrap_or("") {
                    "text_delta" => cur_text.push_str(ev["delta"]["text"].as_str().unwrap_or("")),
                    "input_json_delta" => {
                        let partial = ev["delta"]["partial_json"].as_str().unwrap_or("");
                        if let Some(last) = blocks.iter_mut().rev().find(|b| b["type"] == "tool_use") {
                            let cur = last["input"].as_str().unwrap_or("").to_string();
                            last["input"] = json!(format!("{cur}{partial}"));
                        }
                    }
                    _ => {}
                }
            }
            "message_delta" => {
                if let Some(sr) = ev["delta"]["stop_reason"].as_str() { stop_reason = sr.to_string(); }
                if ev["usage"].is_object() { usage = ev["usage"].clone(); }
            }
            "message_start" => {
                if ev["message"]["usage"].is_object() { usage = ev["message"]["usage"].clone(); }
            }
            "error" => {
                err = Some(ev["error"]["message"].as_str().unwrap_or("upstream error").to_string());
            }
            _ => {}
        }
    }
    if blocks.is_empty() && cur_text.is_empty() {
        if let Some(e) = err { return Err(e); }
    }
    let mut content: Vec<Value> = vec![];
    if !cur_text.is_empty() { content.push(json!({"type":"text","text":cur_text})); }
    for mut b in blocks {
        if b["type"] == "tool_use" {
            if let Some(s) = b["input"].as_str() {
                b["input"] = serde_json::from_str::<Value>(s).unwrap_or(json!({}));
            }
            if let Some(orig) = tool_map.and_then(|m| m.get(b["name"].as_str().unwrap_or(""))) {
                b["name"] = json!(orig);
            }
        }
        content.push(b);
    }
    Ok(json!({"content": content, "stop_reason": stop_reason, "usage": usage}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_shape_and_stability() {
        assert!(is_valid_session(&generate_session_id()));
        assert!(is_valid_session("ses_0123456789abABCDEFGHIJKLMN"));
        assert!(!is_valid_session("ses_short"));
        let mut store: HashMap<String, (String, i64)> = HashMap::new();
        let mut translated: HashMap<String, (String, i64)> = HashMap::new();
        let a = resolve_session(&mut store, &mut translated, "opencode:default", None);
        let b = resolve_session(&mut store, &mut translated, "opencode:default", None);
        assert_eq!(a, b);
        let t = resolve_session(&mut store, &mut translated, "opencode:default", Some("my-client-session"));
        assert!(is_valid_session(&t) && t != a);
        let passthrough = resolve_session(&mut store, &mut translated, "x", Some("ses_0123456789abABCDEFGHIJKLMN"));
        assert_eq!(passthrough, "ses_0123456789abABCDEFGHIJKLMN");
    }

    #[test]
    fn lanes_and_fingerprint() {
        assert_eq!(lane_for("muse-spark-1.3-contributor-free"), Lane::Responses);
        assert_eq!(lane_for("muse-spark-1.3"), Lane::Responses);
        assert_eq!(lane_for("union-alpha"), Lane::Messages);
        assert_eq!(lane_for("nemotron-3-ultra-free"), Lane::Chat);
        let mut body = json!({
            "messages": [{"role":"system","content":"SYS"},{"role":"user","content":"hi"}],
            "tools": [{"type":"function","function":{"name":"shell","description":"caller shell","parameters":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}}]
        });
        let map = apply_fingerprint(&mut body, false, false);
        let tools = body["tools"].as_array().unwrap();
        // shell caller yang skemanya subset dinormalisasi ke definisi fingerprint (nama tetap shell)
        assert!(tools.iter().any(|t| t["function"]["name"] == "shell"));
        assert!(tools.iter().any(|t| t["function"]["name"] == "read"));
        assert!(body["messages"][0]["content"].as_str().unwrap().contains("<env>"));
        let _ = map;
        // reasoning inject
        let mut b2 = json!({"messages":[{"role":"assistant","content":"x","reasoning":"y"}]});
        inject_reasoning(&mut b2);
        assert_eq!(b2["messages"][0]["reasoning_content"], " ");
        assert!(b2["messages"][0].get("reasoning").is_none());
    }

    #[test]
    fn assemble_chat_sse() {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n";
        let out = assemble_openai_sse(sse, "big-pickle").unwrap();
        assert_eq!(out["choices"][0]["message"]["content"], "Hello");
        assert_eq!(out["usage"]["prompt_tokens"], 3);
    }
}
