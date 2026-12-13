//! Devin CLI executor — port dari `open-sse/executors/devin-cli.js`:
//! spawn binary `devin acp`, JSON-RPC 2.0/NDJSON di stdio:
//! initialize -> session/new -> session/prompt, notifications session/update
//! diteruskan sebagai chunk OpenAI SSE, client tools dijembatani via MCP
//! server stdio kecil (node), permission di-auto-approve.

use crate::chat::{AppState, Caller};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

pub const PROVIDER_ID: &str = "devin-cli";
const MCP_SCRIPT: &str = include_str!("devin_mcp_script.mjs");

pub fn resolve_bin() -> String {
    if let Ok(v) = std::env::var("CLI_DEVIN_BIN") {
        if !v.trim().is_empty() { return v.trim().to_string(); }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let candidates = [
        format!("{home}/.local/share/devin/bin/devin"),
        format!("{home}/.devin/bin/devin"),
        format!("{home}/.local/bin/devin"),
        "/opt/homebrew/bin/devin".to_string(),
        "/usr/local/bin/devin".to_string(),
        "/usr/bin/devin".to_string(),
    ];
    for c in &candidates {
        if PathBuf::from(c).exists() { return c.clone(); }
    }
    "devin".to_string()
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts.iter().map(|p| {
            if let Some(t) = p["text"].as_str() { t.to_string() }
            else if let Some(s) = p.as_str() { s.to_string() }
            else { String::new() }
        }).collect::<Vec<_>>().join(""),
        _ => String::new(),
    }
}

/// buildPromptText upstream: seluruh percakapan di-inline jadi satu prompt.
pub fn build_prompt_text(messages: &[Value]) -> String {
    let mut lines: Vec<String> = vec![];
    for m in messages {
        let role = m["role"].as_str().unwrap_or("user").to_string();
        let mut text = String::new();
        match &m["content"] {
            Value::String(s) => text = s.clone(),
            Value::Array(parts) => {
                for p in parts {
                    match p["type"].as_str().unwrap_or("") {
                        "text" => text.push_str(p["text"].as_str().unwrap_or("")),
                        "tool_use" => text.push_str(&format!("\n[Tool call {} id={}]\n{}\n", p["name"].as_str().unwrap_or(""), p["id"].as_str().unwrap_or(""), serde_json::to_string(&p["input"]).unwrap_or_else(|_| "{}".into()))),
                        "tool_result" => {
                            let c = match &p["content"] {
                                Value::String(s) => s.clone(),
                                other => serde_json::to_string(other).unwrap_or_default(),
                            };
                            text.push_str(&format!("\n[Tool result id={}]\n{c}\n", p["tool_use_id"].as_str().unwrap_or("")));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if role == "assistant" {
            if let Some(calls) = m["tool_calls"].as_array() {
                if !calls.is_empty() {
                    let parts: Vec<String> = calls.iter().map(|tc| {
                        let name = tc["function"]["name"].as_str().or_else(|| tc["name"].as_str()).unwrap_or("tool");
                        let args = tc["function"]["arguments"].as_str().map(|s| s.to_string())
                            .unwrap_or_else(|| serde_json::to_string(&tc["function"]["arguments"]).unwrap_or_else(|_| "{}".into()));
                        format!("[Tool call {name} id={}]\n{args}", tc["id"].as_str().unwrap_or(""))
                    }).collect();
                    text = [text, parts.join("\n\n")].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join("\n\n");
                }
            }
        }
        if role == "tool" {
            let c = match &m["content"] {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            text = format!("[Tool result id={}]\n{c}", m["tool_call_id"].as_str().unwrap_or(""));
        }
        if text.trim().is_empty() { continue; }
        let label = match role.as_str() {
            "system" => "System",
            "assistant" => "Assistant",
            "tool" => "Tool",
            _ => "User",
        };
        lines.push(format!("[{label}]\n{text}"));
    }
    let out = lines.join("\n\n");
    if out.is_empty() { "(empty)".to_string() } else { out }
}

fn to_mcp_name(name: &str) -> String {
    if name.starts_with("mcp_") { name.to_string() } else { format!("mcp_{name}") }
}
fn from_mcp_name(name: &str) -> String {
    name.strip_prefix("mcp_").unwrap_or(name).to_string()
}

/// extractClientToolResults upstream.
pub fn extract_client_tool_results(messages: &[Value]) -> HashMap<String, String> {
    let mut id_to_mcp: HashMap<String, String> = HashMap::new();
    let mut results: HashMap<String, String> = HashMap::new();
    for m in messages {
        if m["role"] == "assistant" {
            if let Some(calls) = m["tool_calls"].as_array() {
                for tc in calls {
                    let name = tc["function"]["name"].as_str().or_else(|| tc["name"].as_str()).unwrap_or("");
                    if let (Some(id), false) = (tc["id"].as_str(), name.is_empty()) {
                        id_to_mcp.insert(id.to_string(), to_mcp_name(name));
                    }
                }
            }
            if let Some(content) = m["content"].as_array() {
                for b in content {
                    if b["type"] == "tool_use" {
                        if let (Some(id), Some(name)) = (b["id"].as_str(), b["name"].as_str()) {
                            id_to_mcp.insert(id.to_string(), to_mcp_name(name));
                        }
                    }
                }
            }
        }
        if m["role"] == "tool" {
            if let Some(tcid) = m["tool_call_id"].as_str() {
                if let Some(mcp_name) = id_to_mcp.get(tcid) {
                    let txt = match &m["content"] {
                        Value::String(s) => s.clone(),
                        other => serde_json::to_string(other).unwrap_or_default(),
                    };
                    results.insert(mcp_name.clone(), txt);
                }
            }
        }
        if m["role"] == "user" {
            if let Some(content) = m["content"].as_array() {
                for b in content {
                    if b["type"] == "tool_result" {
                        if let Some(tuid) = b["tool_use_id"].as_str() {
                            if let Some(mcp_name) = id_to_mcp.get(tuid) {
                                let txt = match &b["content"] {
                                    Value::String(s) => s.clone(),
                                    other => serde_json::to_string(other).unwrap_or_default(),
                                };
                                results.insert(mcp_name.clone(), txt);
                            }
                        }
                    }
                }
            }
        }
    }
    results
}

pub fn resolve_workspace_cwd(body: &Value) -> PathBuf {
    let mut candidates: Vec<String> = vec![];
    let push = |v: Option<&str>, out: &mut Vec<String>| {
        if let Some(s) = v { if !s.trim().is_empty() { out.push(s.trim().to_string()); } }
    };
    push(body["cwd"].as_str(), &mut candidates);
    push(body["working_directory"].as_str(), &mut candidates);
    push(body["workdir"].as_str(), &mut candidates);
    push(body["workspace"].as_str(), &mut candidates);
    push(body["metadata"]["cwd"].as_str(), &mut candidates);
    push(body["metadata"]["working_directory"].as_str(), &mut candidates);
    let scan = |text: &str, out: &mut Vec<String>| {
        // cari <cwd>...</cwd>
        let lower = text.to_lowercase();
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find("<cwd>") {
            let after = &rest[pos + 5..];
            if let Some(end) = after.find("</cwd>") {
                let orig_start = lower.len() - rest.len() + pos + 5;
                push(Some(text[orig_start..orig_start + end].trim()), out);
                rest = &after[end + 6..];
            } else { break; }
        }
    };
    if let Some(msgs) = body["messages"].as_array() {
        for m in msgs {
            scan(&text_of(&m["content"]), &mut candidates);
        }
    }
    for c in &candidates {
        let p = PathBuf::from(c);
        if p.is_absolute() && p.is_dir() { return p; }
    }
    std::env::temp_dir()
}

fn rpc_line(method: &str, params: Value, id: Option<u64>) -> String {
    let mut m = json!({"jsonrpc": "2.0", "method": method, "params": params});
    if let Some(i) = id { m["id"] = json!(i); }
    format!("{}\n", serde_json::to_string(&m).unwrap_or_default())
}

fn sse_chunk(id: &str, created: i64, model: &str, delta: Value, finish: Option<&str>, usage: Option<Value>) -> String {
    let mut choice = json!({"index": 0, "delta": delta});
    choice["finish_reason"] = finish.map(|f| json!(f)).unwrap_or(Value::Null);
    let mut chunk = json!({
        "id": id, "object": "chat.completion.chunk", "created": created, "model": model,
        "choices": [choice],
    });
    if let Some(u) = usage { chunk["usage"] = u; }
    format!("data: {}\n\n", serde_json::to_string(&chunk).unwrap_or_default())
}

/// Eksekusi satu request lewat `devin acp`. Mengembalikan Response OpenAI
/// (stream SSE diteruskan, non-stream dirakit dari SSE yang sama).
pub async fn execute(
    state: AppState,
    caller: Caller,
    req: Value,
    upstream_model: &str,
    requested: &str,
    endpoint: &str,
    client_stream: bool,
) -> Response {
    let started_ms = crate::mistral::now_ms();
    let messages: Vec<Value> = req["messages"].as_array().cloned()
        .or_else(|| req["input"].as_array().cloned())
        .unwrap_or_default();
    let prompt_text = build_prompt_text(&messages);
    let workspace = resolve_workspace_cwd(&req);
    let bin = resolve_bin();
    let request_id = format!("chatcmpl-devin-{}", crate::db::new_id());
    let created = (started_ms / 1000) as i64;

    // MCP servers: env DEVIN_MCP_SERVERS + client tools bridge
    let mut mcp_servers = json!({});
    if let Ok(raw) = std::env::var("DEVIN_MCP_SERVERS") {
        if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
            if let (Some(dst), Some(src)) = (mcp_servers.as_object_mut(), v.as_object()) {
                for (k, val) in src { dst.insert(k.clone(), val.clone()); }
            }
        }
    }
    let client_tools: Vec<Value> = req["tools"].as_array().cloned().unwrap_or_default();
    let tool_results = extract_client_tool_results(&messages);
    let has_client_tools = !client_tools.is_empty();
    let mut mcp_config_dir: Option<PathBuf> = None;
    if has_client_tools {
        let script_path = std::env::temp_dir().join("9router-devin-client-tools.mjs");
        let _ = std::fs::write(&script_path, MCP_SCRIPT);
        let mcp_tools: Vec<Value> = client_tools.iter().filter_map(|t| {
            let name = t["function"]["name"].as_str().or_else(|| t["name"].as_str()).filter(|s| !s.is_empty())?;
            Some(json!({
                "name": to_mcp_name(name),
                "description": t["function"]["description"].as_str().or_else(|| t["description"].as_str()).unwrap_or(""),
                "inputSchema": if t["function"]["parameters"].is_object() { t["function"]["parameters"].clone() }
                    else if t["parameters"].is_object() { t["parameters"].clone() }
                    else { json!({"type":"object","properties":{}}) },
            }))
        }).collect();
        let mut env_map = json!({"DEVIN_MCP_TOOLS": serde_json::to_string(&mcp_tools).unwrap_or_else(|_| "[]".into())});
        if !tool_results.is_empty() {
            env_map["DEVIN_MCP_RESULTS"] = json!(serde_json::to_string(&tool_results).unwrap_or_else(|_| "{}".into()));
        }
        if let Some(dst) = mcp_servers.as_object_mut() {
            dst.insert("clientTools".to_string(), json!({
                "command": "node",
                "args": [script_path.display().to_string()],
                "env": env_map,
            }));
        }
    }
    if mcp_servers.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
        let dir = std::env::temp_dir().join(format!("devin-mcp-{}", uuid::Uuid::new_v4().simple()));
        let cfg_dev = dir.join("devin");
        if std::fs::create_dir_all(&cfg_dev).is_ok() {
            let _ = std::fs::write(cfg_dev.join("config.json"), serde_json::to_string(&json!({"mcpServers": mcp_servers})).unwrap_or_default());
            mcp_config_dir = Some(dir);
        }
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
    let spawn_bin = bin.clone();
    let prompt_for_task = prompt_text.clone();
    let workspace_for_task = workspace.clone();
    let model_for_task = upstream_model.to_string();
    let model_req = requested.to_string();
    let db = state.db.clone();
    let caller_key = caller.key_id.clone();
    let caller_ip = caller.ip.clone().unwrap_or_default();
    let has_record = caller.key_record.is_some();
    let limiter = state.limiter.clone();
    let endpoint_s = endpoint.to_string();
    let req_id = request_id.clone();

    tokio::spawn(async move {
        let mut relog = |status: &str, total_text: &str| {
            let pt = ((prompt_for_task.len() as f64) / 4.0).ceil() as i64;
            let ct = ((total_text.len() as f64) / 4.0).ceil() as i64;
            db.log_usage_full(PROVIDER_ID, &model_req, "noauth", &caller_key, &endpoint_s, pt, ct, status, &req_id, (crate::mistral::now_ms() - started_ms).max(0), &caller_ip);
            if has_record {
                if let Some(r) = limiter.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&caller_key) {
                    r.concurrent = (r.concurrent - 1).max(0);
                }
            }
        };
        let cleanup = |dir: &Option<PathBuf>| {
            if let Some(d) = dir { let _ = std::fs::remove_dir_all(d); }
        };
        let mut cmd = Command::new(&spawn_bin);
        cmd.arg("acp");
        if let Ok(at) = std::env::var("CLI_DEVIN_AGENT_TYPE") {
            let at = at.trim().to_string();
            if !at.is_empty() { cmd.arg("--agent-type").arg(at); }
        }
        cmd.env("DEVIN_PERMISSION_MODE", std::env::var("DEVIN_PERMISSION_MODE").unwrap_or_else(|_| "bypass".into()));
        // Jangan wariskan secret server ke subprocess agent
        for k in ["JWT_SECRET", "INITIAL_PASSWORD", "PRO_CREDENTIAL_KEY", "CREDENTIAL_KEY", "DASHBOARD_NO_AUTH", "OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG"] {
            cmd.env_remove(k);
        }
        if let Some(d) = &mcp_config_dir {
            cmd.env("XDG_CONFIG_HOME", d);
        }
        cmd.current_dir(&workspace_for_task)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let msg = if e.kind() == std::io::ErrorKind::NotFound {
                    format!("Devin CLI not found: {spawn_bin}. Install via https://cli.devin.ai or set CLI_DEVIN_BIN env var.")
                } else { format!("Devin CLI spawn error: {e}") };
                let _ = tx.send(format!("data: {}\n\n", json!({"error": {"message": msg, "type": "devin_cli_error", "code": "spawn_failed"}}))).await;
                let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                cleanup(&mcp_config_dir);
                relog("error", "");
                return;
            }
        };
        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut lines = BufReader::new(stdout).lines();
        let mut id_counter: u64 = 1;
        let mut init_done = false;
        let mut session_created = false;
        let mut prompt_sent = false;
        let mut role_emitted = false;
        let mut total_text = String::new();
        let mut finished = false;
        let mut tool_use_emitted = false;
        let mut pending_tools: HashMap<String, String> = HashMap::new();

        let send = async |stdin: &mut tokio::process::ChildStdin, line: String| {
            let _ = stdin.write_all(line.as_bytes()).await;
        };
        // initialize
        {
            // Binary devin >=3000 menolak string "0.3" (Invalid params):
            // versi protokol ACP yang diterima adalah angka 1 (terverifikasi live).
            let line = rpc_line("initialize", json!({"protocolVersion": 1, "clientInfo": {"name": "9router", "version": "1.0"}, "capabilities": {}}), Some(id_counter));
            id_counter += 1;
            send(&mut stdin, line).await;
        }
        while let Ok(Some(line)) = lines.next_line().await {
            if finished { break; }
            let line = line.trim();
            if line.is_empty() { continue; }
            let msg: Value = match serde_json::from_str(line) { Ok(v) => v, Err(_) => continue };

            if !init_done && msg.get("result").is_some() && msg.get("method").is_none() {
                init_done = true;
                let mut params = json!({"cwd": workspace_for_task.display().to_string(), "mcpServers": []});
                if !model_for_task.is_empty() { params["model"] = json!(model_for_task); }
                let l = rpc_line("session/new", params, Some(id_counter)); id_counter += 1;
                send(&mut stdin, l).await;
                continue;
            }
            if init_done && !session_created && msg.get("result").is_some() && msg.get("method").is_none() {
                let session_id = msg["result"]["sessionId"].as_str().unwrap_or("").to_string();
                if session_id.is_empty() {
                    let _ = tx.send(format!("data: {}\n\n", json!({"error": {"message": "Devin ACP: session/new returned no sessionId", "type": "devin_cli_error"}}))).await;
                    let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                    finished = true; relog("error", &total_text);
                    break;
                }
                session_created = true;
                prompt_sent = true;
                let l = rpc_line("session/prompt", json!({"sessionId": session_id, "prompt": [{"type": "text", "text": prompt_for_task}]}), Some(id_counter));
                id_counter += 1;
                send(&mut stdin, l).await;
                continue;
            }
            if session_created && prompt_sent && msg.get("result").is_some() && msg.get("method").is_none() {
                if !role_emitted {
                    let text = extract_result_text(&msg["result"]);
                    if !text.is_empty() {
                        total_text = text.clone();
                        if tx.send(sse_chunk(&req_id, created, &model_req, json!({"role": "assistant", "content": ""}), None, None)).await.is_err() { break; }
                        role_emitted = true;
                        if tx.send(sse_chunk(&req_id, created, &model_req, json!({"content": text}), None, None)).await.is_err() { break; }
                    }
                    let stop = msg["result"]["stopReason"].as_str().unwrap_or("");
                    if !stop.is_empty() && stop != "cancelled" {
                        let pt = ((prompt_for_task.len() as f64) / 4.0).ceil() as i64;
                        let ct = ((total_text.len() as f64) / 4.0).ceil() as i64;
                        let usage = json!({"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct, "estimated": true});
                        let _ = tx.send(sse_chunk(&req_id, created, &model_req, json!({}), Some("stop"), Some(usage))).await;
                        let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                        finished = true; relog("ok", &total_text);
                        break;
                    }
                }
                continue;
            }
            if msg["method"] == "session/request_permission" && msg.get("id").is_some() {
                let options = msg["params"]["options"].as_array().cloned().unwrap_or_default();
                let allow = options.iter().find(|o| o["kind"].as_str().map(|k| k.to_lowercase().contains("allow")).unwrap_or(false))
                    .or_else(|| options.first());
                if let Some(allow) = allow {
                    let resp = json!({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": {"outcome": "selected", "optionId": allow["optionId"]}}});
                    send(&mut stdin, format!("{}\n", serde_json::to_string(&resp).unwrap_or_default()));
                }
                continue;
            }
            if msg["method"] == "_cognition.ai/agent_stopped" || msg["method"] == "$/agent_stopped" {
                let cause = msg["params"]["cause"].as_str().unwrap_or("");
                if cause == "error" {
                    let err = msg["params"]["errorMessage"].as_str().or_else(|| msg["params"]["message"].as_str())
                        .or_else(|| msg["params"]["error"].as_str()).unwrap_or("Devin agent error").to_string();
                    let hinted = if err == "An internal error occurred" {
                        format!("{err} (belum login? jalankan `devin auth login` di server lalu coba lagi)")
                    } else { err };
                    let _ = tx.send(format!("data: {}\n\n", json!({"error": {"message": hinted, "type": "devin_cli_error"}}))).await;
                    let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                    finished = true; relog("error", &total_text);
                } else {
                    let pt = ((prompt_for_task.len() as f64) / 4.0).ceil() as i64;
                    let ct = ((total_text.len() as f64) / 4.0).ceil() as i64;
                    let usage = json!({"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct, "estimated": true});
                    let _ = tx.send(sse_chunk(&req_id, created, &model_req, json!({}), Some("stop"), Some(usage))).await;
                    let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                    finished = true; relog("ok", &total_text);
                }
                break;
            }
            if msg["method"] == "session/update" || msg["method"] == "$/update" {
                let params = msg["params"].clone();
                let update = &params["update"];
                let ty = update["sessionUpdate"].as_str().or_else(|| params["type"].as_str()).unwrap_or("");
                let delta_text = match update.get("content").or_else(|| params.get("content")) {
                    Some(Value::String(s)) => s.clone(),
                    Some(c) => c["text"].as_str().unwrap_or("").to_string(),
                    None => params["delta"].as_str().or_else(|| params["text"].as_str()).unwrap_or("").to_string(),
                };
                if has_client_tools && !tool_use_emitted && (ty == "tool_call" || ty == "tool_call_update") {
                    let tc_id = update["toolCallId"].as_str().unwrap_or("").to_string();
                    if let Some(title) = update["title"].as_str() {
                        if let Some(rest) = title.strip_prefix("Calling mcp_") {
                            let mcp_name = format!("mcp_{}", rest.split_whitespace().next().unwrap_or(""));
                            let orig = from_mcp_name(&mcp_name);
                            if !tc_id.is_empty() && !orig.is_empty() && title.contains("from clientTools") {
                                pending_tools.insert(tc_id.clone(), orig);
                            }
                        }
                    }
                    if let Some(orig) = pending_tools.get(&tc_id).cloned() {
                        if update.get("rawInput").is_some() {
                            tool_use_emitted = true;
                            let args = update["rawInput"].clone();
                            let args_str = match &args { Value::String(s) => s.clone(), other => serde_json::to_string(other).unwrap_or_else(|_| "{}".into()) };
                            if !role_emitted {
                                let _ = tx.send(sse_chunk(&req_id, created, &model_req, json!({"role": "assistant", "content": Value::Null}), None, None)).await;
                                role_emitted = true;
                            }
                            let call_id = if tc_id.is_empty() { format!("call_{}", uuid::Uuid::new_v4().simple()) } else { tc_id.clone() };
                            let ch = sse_chunk(&req_id, created, &model_req, json!({"tool_calls": [{"index": 0, "id": call_id, "type": "function", "function": {"name": orig, "arguments": args_str}}]}), None, None);
                            let _ = tx.send(ch).await;
                            let pt = ((prompt_for_task.len() as f64) / 4.0).ceil() as i64;
                            let ct = ((total_text.len() as f64) / 4.0).ceil() as i64;
                            let usage = json!({"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct, "estimated": true});
                            let fin = sse_chunk(&req_id, created, &model_req, json!({}), Some("tool_calls"), Some(usage));
                            let _ = tx.send(fin).await;
                            let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                            finished = true; relog("ok", &total_text);
                            break;
                        }
                    }
                    continue;
                }
                match ty {
                    "agent_message_chunk" | "message_delta" | "text_delta" | "content_delta" => {
                        if !delta_text.is_empty() {
                            if !role_emitted {
                                let _ = tx.send(sse_chunk(&req_id, created, &model_req, json!({"role": "assistant", "content": ""}), None, None)).await;
                                role_emitted = true;
                            }
                            total_text.push_str(&delta_text);
                            if tx.send(sse_chunk(&req_id, created, &model_req, json!({"content": delta_text}), None, None)).await.is_err() { finished = true; break; }
                        }
                    }
                    "message_stop" | "stop" | "done" => {
                        let pt = ((prompt_for_task.len() as f64) / 4.0).ceil() as i64;
                        let ct = ((total_text.len() as f64) / 4.0).ceil() as i64;
                        let usage = json!({"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct, "estimated": true});
                        let _ = tx.send(sse_chunk(&req_id, created, &model_req, json!({}), Some("stop"), Some(usage))).await;
                        let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                        finished = true; relog("ok", &total_text);
                        break;
                    }
                    "error" => {
                        let e = params["message"].as_str().or_else(|| params["error"].as_str()).unwrap_or("Devin ACP error").to_string();
                        let _ = tx.send(format!("data: {}\n\n", json!({"error": {"message": e, "type": "devin_cli_error"}}))).await;
                        let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                        finished = true; relog("error", &total_text);
                        break;
                    }
                    _ => {}
                }
                continue;
            }
            if msg.get("error").is_some() {
                let code = msg["error"]["code"].to_string();
                let message = msg["error"]["message"].as_str().unwrap_or("Devin ACP error");
                let _ = tx.send(format!("data: {}\n\n", json!({"error": {"message": format!("Devin ACP error {code}: {message}"), "type": "devin_cli_error"}}))).await;
                let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                finished = true; relog("error", &total_text);
                break;
            }
        }
        if !finished {
            // stdout berakhir tanpa finish eksplisit
            if role_emitted {
                let pt = ((prompt_for_task.len() as f64) / 4.0).ceil() as i64;
                let ct = ((total_text.len() as f64) / 4.0).ceil() as i64;
                let usage = json!({"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct, "estimated": true});
                let _ = tx.send(sse_chunk(&req_id, created, &model_req, json!({}), Some("stop"), Some(usage))).await;
                let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                relog("ok", &total_text);
            } else {
                let _ = tx.send(format!("data: {}\n\n", json!({"error": {"message": "Devin CLI exited without response (belum login? jalankan `devin auth login`)", "type": "devin_cli_error"}}))).await;
                let _ = tx.send("data: [DONE]\n\n".to_string()).await;
                relog("error", &total_text);
            }
        }
        let _ = stdin.shutdown().await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await;
        let _ = child.kill().await;
        cleanup(&mcp_config_dir);
    });

    if client_stream {
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Some(s) => Some((Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(s)), rx)),
                None => None,
            }
        });
        let mut r = Response::new(Body::from_stream(stream));
        r.headers_mut().insert("content-type", "text/event-stream".parse().unwrap());
        r.headers_mut().insert("cache-control", "no-cache".parse().unwrap());
        r
    } else {
        let mut all = String::new();
        let mut rx = rx;
        while let Some(s) = rx.recv().await { all.push_str(&s); }
        match crate::opencode::assemble_openai_sse(&all, requested) {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": e, "type": "upstream_error", "attempts": [format!("devin-cli: {e}")]}}))).into_response(),
        }
    }
}

fn extract_result_text(result: &Value) -> String {
    if let Some(s) = result["content"].as_str() { return s.to_string(); }
    if let Some(s) = result["text"].as_str() { return s.to_string(); }
    if let Some(s) = result["message"]["content"].as_str() { return s.to_string(); }
    if let Some(msgs) = result["messages"].as_array() {
        return msgs.iter().filter(|m| m["role"] == "assistant")
            .map(|m| m["content"].as_str().unwrap_or("").to_string())
            .collect::<Vec<_>>().join("\n");
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_building_and_results() {
        let msgs: Vec<Value> = serde_json::from_str(r#"[
            {"role":"system","content":"SYS"},
            {"role":"user","content":"hi"},
            {"role":"assistant","content":null,"tool_calls":[{"id":"fc1","function":{"name":"mytool","arguments":"{}"}}]},
            {"role":"tool","tool_call_id":"fc1","content":"result-text"}
        ]"#).unwrap();
        let p = build_prompt_text(&msgs);
        assert!(p.contains("[System]\nSYS"));
        assert!(p.contains("[Tool call mytool id=fc1]"));
        assert!(p.contains("[Tool result id=fc1]\nresult-text"));
        let res = extract_client_tool_results(&msgs);
        assert_eq!(res.get("mcp_mytool").map(|s| s.as_str()), Some("result-text"));
        assert!(resolve_bin().is_empty() == false);
    }
}
