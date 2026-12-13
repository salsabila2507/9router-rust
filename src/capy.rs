//! Capy (api.capy.ai) executor — platform agent berbasis thread, bukan
//! chat endpoint biasa. Pemetaan chat -> thread:
//! - POST /api/v1/threads {requestId, projectId?, message, model:{modelId, reasoningMode?}}
//! - GET  /api/v1/threads/{id}/stream?until=run  (SSE: assistant fragments,
//!   transcript commits, status/run/turn/tool_call/done)
//! - projectId: dari koneksi bila diisi, selain itu proyek pertama dari GET /projects

use crate::chat::{release_concurrent_pub, AppState, Caller};
use crate::devin::build_prompt_text;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::HashMap;

pub const PROVIDER_ID: &str = "capy";
pub const BASE_URL: &str = "https://api.capy.ai/api/v1";

fn conn_key(conn: &Value) -> String {
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    plain["apiKey"].as_str().or_else(|| plain["accessToken"].as_str()).unwrap_or("").to_string()
}

fn conn_project(conn: &Value) -> String {
    let plain = crate::mistral::decrypt_data(&conn["data"]);
    plain["projectId"].as_str().unwrap_or("").to_string()
}

async fn discover_project(client: &reqwest::Client, key: &str) -> Result<String, String> {
    let resp = client.get(format!("{BASE_URL}/projects")).bearer_auth(key).send().await
        .map_err(|e| format!("capy projects failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("capy projects HTTP {}", resp.status()));
    }
    let v: Value = resp.json().await.map_err(|e| format!("capy projects bad JSON: {e}"))?;
    let items = v["items"].as_array().or_else(|| v["data"].as_array());
    let first = items.and_then(|a| a.first()).and_then(|p| p["id"].as_str()).unwrap_or("").to_string();
    if first.is_empty() {
        return Err("capy: tidak ada project yang bisa diakses key ini".into());
    }
    Ok(first)
}

fn reasoning_mode(req: &Value) -> Option<String> {
    let raw = req["reasoning_effort"].as_str().or_else(|| req["reasoning"]["effort"].as_str())?;
    let allowed = ["none", "instant", "minimal", "low", "medium", "high", "xhigh", "max", "persistent"];
    if allowed.contains(&raw) { Some(raw.to_string()) } else { None }
}

/// Satu frame SSE Capy: event name + data JSON.
#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    AssistantFragment(String),
    TranscriptAssistant(String),
    Done,
    StatusFailed(String),
    Other,
}

pub fn parse_frame(event_name: &str, data: &Value) -> Frame {
    match event_name {
        "assistant" => Frame::AssistantFragment(data["text"].as_str().unwrap_or("").to_string()),
        "transcript" => {
            if data["source"] == "assistant" {
                Frame::TranscriptAssistant(data["text"].as_str().unwrap_or("").to_string())
            } else { Frame::Other }
        }
        "status" => {
            if data["status"] == "failed" {
                Frame::StatusFailed("capy thread failed".to_string())
            } else { Frame::Other }
        }
        "done" => Frame::Done,
        _ => Frame::Other,
    }
}

/// Pengumpul teks assistant dari frame-frame stream (fragment per callId
/// dijumlahkan; transcript yang sama tidak didobelkan).
#[derive(Default)]
pub struct Collector {
    pub text: String,
    pub frag_calls: Vec<String>,
    saw_fragment: bool,
    emitted_any: bool,
}

impl Collector {
    pub fn push(&mut self, frame: &Frame) -> Option<String> {
        match frame {
            Frame::AssistantFragment(t) => {
                self.saw_fragment = true;
                self.emitted_any = true;
                self.text.push_str(t);
                Some(t.clone())
            }
            Frame::TranscriptAssistant(t) => {
                // transcript adalah commit penuh; tampilkan hanya bila belum ada fragment,
                // atau bila teksnya memperpanjang yang sudah ada secara utuh
                if self.saw_fragment {
                    None
                } else if !t.is_empty() && !self.text.ends_with(t.as_str()) {
                    self.emitted_any = true;
                    let delta = t.strip_prefix(self.text.as_str()).unwrap_or(t).to_string();
                    self.text = t.clone();
                    Some(delta)
                } else { None }
            }
            _ => None,
        }
    }
    pub fn has_output(&self) -> bool { self.emitted_any }
}

fn chunk(id: &str, model: &str, delta: Value, finish: Option<&str>) -> String {
    let mut choice = json!({"index": 0, "delta": delta});
    choice["finish_reason"] = finish.map(|f| json!(f)).unwrap_or(Value::Null);
    format!("data: {}\n\n", serde_json::to_string(&json!({
        "id": id, "object": "chat.completion.chunk", "created": 0, "model": model, "choices": [choice],
    })).unwrap_or_default())
}

async fn create_thread(client: &reqwest::Client, key: &str, project_id: &str, message: &str, upstream_model: &str, req: &Value) -> Result<String, String> {
    let mut body = json!({
        "requestId": uuid::Uuid::new_v4().simple().to_string(),
        "message": message,
    });
    if !project_id.is_empty() { body["projectId"] = json!(project_id); }
    let mut model_sel = json!({"modelId": upstream_model});
    if let Some(rm) = reasoning_mode(req) { model_sel["reasoningMode"] = json!(rm); }
    body["model"] = model_sel;
    let resp = client.post(format!("{BASE_URL}/threads"))
        .bearer_auth(key)
        .header("Content-Type", "application/json")
        .json(&body)
        .send().await.map_err(|e| format!("capy create thread failed: {e}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| format!("capy create thread bad JSON: {e}"))?;
    if !status.is_success() {
        let msg = v["message"].as_str().or_else(|| v["error"]["message"].as_str()).unwrap_or("");
        return Err(format!("capy create thread HTTP {status}: {msg}").trim().to_string());
    }
    let tid = v["id"].as_str().unwrap_or("").to_string();
    if tid.is_empty() { return Err("capy create thread: response missing id".into()); }
    Ok(tid)
}

/// Eksekusi satu percobaan koneksi. Ok(Response) bila thread berhasil dibuat
/// (stream sudah terbuka), Err bila gagal sebelum ada output ke klien.
async fn execute_one(
    state: &AppState,
    caller_key: &str,
    caller_ip: &str,
    limiter: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, crate::chat::RateState>>>,
    has_record: bool,
    conn: &Value,
    req: &Value,
    upstream_model: &str,
    requested: &str,
    endpoint: &str,
    client_stream: bool,
    started_ms: i64,
) -> Result<Response, String> {
    let client = &state.client;
    let key = conn_key(conn);
    if key.is_empty() {
        return Err("capy: apiKey kosong pada koneksi".into());
    }
    let prompt_text = {
        let messages: Vec<Value> = req["messages"].as_array().cloned().unwrap_or_default();
        build_prompt_text(&messages)
    };
    let mut project_id = conn_project(conn);
    if project_id.is_empty() {
        project_id = discover_project(client, &key).await?;
    }
    let thread_id = create_thread(client, &key, &project_id, &prompt_text, upstream_model, req).await?;
    let stream_url = format!("{BASE_URL}/threads/{thread_id}/stream?until=run");
    let resp = client.get(&stream_url)
        .bearer_auth(&key)
        .header("Accept", "text/event-stream")
        .send().await.map_err(|e| format!("capy stream open failed: {e}"))?;
    let stream_status = resp.status();
    if !stream_status.is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("capy stream HTTP {}: {}", stream_status, crate::mistral::trunc(&txt, 300)));
    }
    let chat_id = format!("chatcmpl-{}", uuid::Uuid::new_v4().simple());
    let db = state.db.clone();
    let provider_s = PROVIDER_ID.to_string();
    let model_req = requested.to_string();
    let conn_id = conn["id"].as_str().unwrap_or("").to_string();
    let ck = caller_key.to_string();
    let cip = caller_ip.to_string();
    let ep = endpoint.to_string();
    let pt_est = ((prompt_text.len() as f64) / 4.0).ceil() as i64;

    if client_stream {
        struct CapyS {
            up: futures_util::stream::BoxStream<'static, Result<bytes::Bytes, reqwest::Error>>,
            buf: String,
            ev_name: String,
            col: Collector,
            role_sent: bool,
            finished: bool,
            chat_id: String,
            model_req: String,
            db: std::sync::Arc<crate::db::Db>,
            conn_id: String,
            ck: String,
            cip: String,
            ep: String,
            limiter: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, crate::chat::RateState>>>,
            has_record: bool,
            pt_est: i64,
            started_ms: i64,
        }
        fn release(st: &CapyS) {
            if st.has_record {
                if let Some(r) = st.limiter.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&st.ck) {
                    r.concurrent = (r.concurrent - 1).max(0);
                }
            }
        }
        let init = CapyS {
            up: Box::pin(resp.bytes_stream()),
            buf: String::new(),
            ev_name: String::new(),
            col: Collector::default(),
            role_sent: false,
            finished: false,
            chat_id: chat_id.clone(),
            model_req: model_req.clone(),
            db: db.clone(),
            conn_id: conn_id.clone(),
            ck: ck.clone(),
            cip: cip.clone(),
            ep: ep.clone(),
            limiter: limiter.clone(),
            has_record,
            pt_est,
            started_ms,
        };
        let stream = futures_util::stream::unfold(init, |mut st: CapyS| async move {
            if st.finished { return None; }
            match st.up.next().await {
                Some(Ok(bytes)) => {
                    st.buf.push_str(&String::from_utf8_lossy(&bytes));
                    let mut out = String::new();
                    loop {
                        let Some(nl) = st.buf.find('\n') else { break };
                        let line: String = st.buf.drain(..=nl).collect();
                        let line = line.trim_end().to_string();
                        if let Some(rest) = line.strip_prefix("event:") {
                            st.ev_name = rest.trim().to_string();
                            continue;
                        }
                        if let Some(rest) = line.strip_prefix("data:") {
                            let payload = rest.trim();
                            if payload.is_empty() { continue; }
                            let Ok(parsed) = serde_json::from_str::<Value>(payload) else { continue };
                            let frame = parse_frame(&st.ev_name, &parsed);
                            match &frame {
                                Frame::Done => {
                                    if !st.role_sent {
                                        out.push_str(&chunk(&st.chat_id, &st.model_req, json!({"role": "assistant", "content": ""}), None));
                                        st.role_sent = true;
                                    }
                                    let ct = ((st.col.text.len() as f64) / 4.0).ceil() as i64;
                                    let usage = json!({"prompt_tokens": st.pt_est, "completion_tokens": ct, "total_tokens": st.pt_est + ct, "estimated": true});
                                    let mut fin = chunk(&st.chat_id, &st.model_req, json!({}), Some("stop"));
                                    if let Ok(mut v) = serde_json::from_str::<Value>(fin.trim_start_matches("data: ").trim()) {
                                        v["usage"] = usage;
                                        fin = format!("data: {}\n\n", serde_json::to_string(&v).unwrap_or_default());
                                    }
                                    out.push_str(&fin);
                                    out.push_str("data: [DONE]\n\n");
                                    st.finished = true;
                                    st.db.log_usage_full(PROVIDER_ID, &st.model_req, &st.conn_id, &st.ck, &st.ep, st.pt_est, ct, "ok", &st.chat_id, (crate::mistral::now_ms() - st.started_ms).max(0), &st.cip);
                                    release(&st);
                                }
                                Frame::StatusFailed(e) => {
                                    out.push_str(&format!("data: {}\n\n", json!({"error": {"message": e, "type": "upstream_error"}})));
                                    out.push_str("data: [DONE]\n\n");
                                    st.finished = true;
                                    st.db.log_usage_full(PROVIDER_ID, &st.model_req, &st.conn_id, &st.ck, &st.ep, st.pt_est, 0, "error", &st.chat_id, (crate::mistral::now_ms() - st.started_ms).max(0), &st.cip);
                                    release(&st);
                                }
                                _ => {
                                    if let Some(delta) = st.col.push(&frame) {
                                        if !st.role_sent {
                                            out.push_str(&chunk(&st.chat_id, &st.model_req, json!({"role": "assistant", "content": ""}), None));
                                            st.role_sent = true;
                                        }
                                        if !delta.is_empty() {
                                            out.push_str(&chunk(&st.chat_id, &st.model_req, json!({"content": delta}), None));
                                        }
                                    }
                                }
                            }
                            st.ev_name = String::new();
                        }
                    }
                    if out.is_empty() {
                        return Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::new()), st));
                    }
                    Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(out)), st))
                }
                Some(Err(_)) | None => {
                    let mut out = String::new();
                    if !st.finished {
                        if !st.role_sent {
                            out.push_str(&chunk(&st.chat_id, &st.model_req, json!({"role": "assistant", "content": ""}), None));
                        }
                        out.push_str(&chunk(&st.chat_id, &st.model_req, json!({}), Some("stop")));
                        out.push_str("data: [DONE]\n\n");
                        let ct = ((st.col.text.len() as f64) / 4.0).ceil() as i64;
                        st.db.log_usage_full(PROVIDER_ID, &st.model_req, &st.conn_id, &st.ck, &st.ep, st.pt_est, ct, "ok(stream-end)", &st.chat_id, (crate::mistral::now_ms() - st.started_ms).max(0), &st.cip);
                        release(&st);
                        st.finished = true;
                    }
                    if out.is_empty() { None } else { Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(out)), st)) }
                }
            }
        });
        let mut r = Response::new(Body::from_stream(stream));
        r.headers_mut().insert("content-type", "text/event-stream".parse().unwrap());
        r.headers_mut().insert("cache-control", "no-cache".parse().unwrap());
        Ok(r)
    } else {
        let text = resp.text().await.map_err(|e| format!("capy stream read failed: {e}"))?;
        let mut col = Collector::default();
        let mut ev_name = String::new();
        let mut failed: Option<String> = None;
        for line in text.lines() {
            let line = line.trim_end();
            if let Some(rest) = line.strip_prefix("event:") {
                ev_name = rest.trim().to_string();
                continue;
            }
            if let Some(rest) = line.strip_prefix("data:") {
                let payload = rest.trim();
                if payload.is_empty() { continue; }
                if let Ok(parsed) = serde_json::from_str::<Value>(payload) {
                    let frame = parse_frame(&ev_name, &parsed);
                    if let Frame::StatusFailed(e) = &frame { failed = Some(e.clone()); }
                    let _ = col.push(&frame);
                }
                ev_name = String::new();
            }
        }
        if col.text.is_empty() {
            if let Some(e) = failed { return Err(e); }
            return Err("capy: thread selesai tanpa balasan assistant".into());
        }
        let ct = ((col.text.len() as f64) / 4.0).ceil() as i64;
        db.log_usage_full(&provider_s, &model_req, &conn_id, &ck, &ep, pt_est, ct, "ok", &chat_id, (crate::mistral::now_ms() - started_ms).max(0), &cip);
        Ok((StatusCode::OK, Json(json!({
            "id": chat_id,
            "object": "chat.completion",
            "model": requested,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": col.text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": pt_est, "completion_tokens": ct, "total_tokens": pt_est + ct, "estimated": true},
        }))).into_response())
    }
}

/// Jalankan lewat semua koneksi capy aktif (failover per koneksi).
#[allow(clippy::too_many_arguments)]
pub async fn execute_all(
    state: AppState,
    caller: Caller,
    conns: Vec<Value>,
    req: Value,
    upstream_model: &str,
    requested: &str,
    endpoint: &str,
    client_stream: bool,
) -> Response {
    let started_ms = crate::mistral::now_ms();
    let mut last_err = "no upstream configured".to_string();
    let mut attempts: Vec<String> = vec![];
    for conn in &conns {
        match execute_one(&state, &caller.key_id, caller.ip.as_deref().unwrap_or(""), state.limiter.clone(), caller.key_record.is_some(), conn, &req, upstream_model, requested, endpoint, client_stream, started_ms).await {
            Ok(r) => {
                // non-stream: release sekarang; stream: release terjadi di dalam unfold saat selesai
                if !client_stream { release_concurrent_pub(&state, &caller); }
                return r;
            }
            Err(e) => {
                last_err = e.clone();
                attempts.push(e);
            }
        }
    }
    release_concurrent_pub(&state, &caller);
    (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": last_err, "type": "upstream_error", "attempts": attempts}}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_parsing_and_collect() {
        let mut col = Collector::default();
        let f1 = parse_frame("assistant", &json!({"callId":"c1","text":"Hel"}));
        assert_eq!(col.push(&f1), Some("Hel".to_string()));
        let f2 = parse_frame("assistant", &json!({"callId":"c1","text":"lo"}));
        assert_eq!(col.push(&f2), Some("lo".to_string()));
        // transcript penuh yang sama tidak didobelkan
        let f3 = parse_frame("transcript", &json!({"id":"m1","source":"assistant","text":"Hello"}));
        assert_eq!(col.push(&f3), None);
        assert_eq!(col.text, "Hello");
        // transcript tool diabaikan
        let f4 = parse_frame("transcript", &json!({"source":"tool","text":"running"}));
        assert_eq!(col.push(&f4), None);
        // status failed
        assert!(matches!(parse_frame("status", &json!({"status":"failed"})), Frame::StatusFailed(_)));
        assert_eq!(reasoning_mode(&json!({"reasoning_effort":"high"})), Some("high".to_string()));
        assert_eq!(reasoning_mode(&json!({"reasoning_effort":"ultra"})), None);
    }
}
