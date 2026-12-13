use serde_json::{json, Value};

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts.iter().map(|p| {
            p["text"].as_str().or_else(|| p["content"].as_str()).unwrap_or("").to_string()
        }).collect::<Vec<_>>().join(""),
        _ => String::new(),
    }
}

/// OpenAI internal -> Claude Messages request
pub fn openai_to_claude(req: &Value, model: &str) -> Value {
    let msgs = req["messages"].as_array().cloned().unwrap_or_default();
    let mut system = String::new();
    let mut out: Vec<Value> = vec![];
    for m in &msgs {
        match m["role"].as_str().unwrap_or("") {
            "system" | "developer" => {
                if !system.is_empty() { system.push('\n'); }
                system.push_str(&text_of(&m["content"]));
            }
            "tool" => {
                out.push(json!({"role":"user","content":[{"type":"tool_result","tool_use_id":m["tool_call_id"].as_str().unwrap_or(""),"content":text_of(&m["content"])}]}));
            }
            "assistant" => {
                let mut blocks: Vec<Value> = vec![];
                let t = text_of(&m["content"]);
                if !t.is_empty() { blocks.push(json!({"type":"text","text":t})); }
                if let Some(calls) = m["tool_calls"].as_array() {
                    for c in calls {
                        let args: Value = serde_json::from_str(c["function"]["arguments"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                        blocks.push(json!({"type":"tool_use","id":c["id"].as_str().unwrap_or(""),"name":c["function"]["name"].as_str().unwrap_or(""),"input":args}));
                    }
                }
                out.push(json!({"role":"assistant","content":blocks}));
            }
            _ => out.push(json!({"role":"user","content":text_of(&m["content"])})),
        }
    }
    let mut body = json!({
        "model": model,
        "system": system,
        "messages": out,
        "max_tokens": req["max_tokens"].as_i64().or_else(|| req["max_completion_tokens"].as_i64()).unwrap_or(4096),
        "temperature": req["temperature"],
        "stream": req["stream"].as_bool().unwrap_or(false),
    });
    // Tools: function -> {name, description, input_schema}; server tools (type!=function) diteruskan utuh
    if let Some(tools) = req["tools"].as_array() {
        let mut mapped: Vec<Value> = vec![];
        for tool in tools {
            let ty = tool["type"].as_str().unwrap_or("");
            if ty != "function" && !ty.is_empty() && tool["function"].is_null() {
                mapped.push(tool.clone());
                continue;
            }
            let fnobj = &tool["function"];
            let name = tool["name"].as_str().or_else(|| fnobj["name"].as_str()).unwrap_or("");
            if name.is_empty() { continue; }
            let desc = tool["description"].as_str().or_else(|| fnobj["description"].as_str()).unwrap_or("");
            let params = if tool["parameters"].is_object() { tool["parameters"].clone() }
                else if fnobj["parameters"].is_object() { fnobj["parameters"].clone() }
                else { json!({"type":"object","properties":{}}) };
            let mut nt = json!({"name": name, "input_schema": params});
            if !desc.is_empty() { nt["description"] = json!(desc); }
            mapped.push(nt);
        }
        if !mapped.is_empty() { body["tools"] = json!(mapped); }
    }
    // tool_choice: auto/none/required/function{name} -> {type:auto|none|any|tool}
    match &req["tool_choice"] {
        Value::String(s) if s == "auto" => body["tool_choice"] = json!({"type": "auto"}),
        Value::String(s) if s == "none" => body["tool_choice"] = json!({"type": "none"}),
        Value::String(s) if s == "required" => body["tool_choice"] = json!({"type": "any"}),
        Value::Object(o) if o["type"] == "function" => {
            let nm = o["function"]["name"].as_str().or_else(|| o["name"].as_str()).unwrap_or("");
            if !nm.is_empty() { body["tool_choice"] = json!({"type": "tool", "name": nm}); }
        }
        Value::Object(_) => body["tool_choice"] = req["tool_choice"].clone(),
        _ => {}
    }
    body
}

/// Claude Messages response -> OpenAI chat completion
pub fn claude_to_openai(resp: &Value, model: &str) -> Value {
    claude_to_openai_with_map(resp, model, None)
}

pub fn claude_to_openai_with_map(resp: &Value, model: &str, tool_map: Option<&std::collections::HashMap<String, String>>) -> Value {
    let mut text = String::new();
    let mut calls: Vec<Value> = vec![];
    if let Some(blocks) = resp["content"].as_array() {
        for b in blocks {
            match b["type"].as_str().unwrap_or("") {
                "text" => text.push_str(b["text"].as_str().unwrap_or("")),
                "tool_use" => calls.push(json!({
                    "id": b["id"].as_str().unwrap_or(""), "type": "function",
                    "function": {"name": crate::anthropic::decloak_name(b["name"].as_str().unwrap_or(""), tool_map), "arguments": serde_json::to_string(&b["input"]).unwrap_or_else(|_| "{}".into())}
                })),
                _ => {}
            }
        }
    }
    let mut msg = json!({"role":"assistant","content": if text.is_empty() { Value::Null } else { json!(text) }});
    if !calls.is_empty() { msg["tool_calls"] = json!(calls); }
    json!({
        "id": resp["id"].as_str().unwrap_or("chatcmpl-rust"), "object": "chat.completion",
        "model": model, "choices": [{"index":0,"message":msg,"finish_reason": resp["stop_reason"].as_str().map(|s| if s=="end_turn" {"stop"} else {s}).unwrap_or("stop")}],
        "usage": {
            "prompt_tokens": resp["usage"]["input_tokens"].as_i64().unwrap_or(0),
            "completion_tokens": resp["usage"]["output_tokens"].as_i64().unwrap_or(0),
        }
    })
}

/// OpenAI internal -> Gemini generateContent request
pub fn openai_to_gemini(req: &Value) -> Value {
    let msgs = req["messages"].as_array().cloned().unwrap_or_default();
    let mut system = String::new();
    let mut contents: Vec<Value> = vec![];
    for m in &msgs {
        match m["role"].as_str().unwrap_or("") {
            "system" | "developer" => { if !system.is_empty() { system.push('\n'); } system.push_str(&text_of(&m["content"])); }
            "assistant" => contents.push(json!({"role":"model","parts":[{"text": text_of(&m["content"])}]})),
            _ => contents.push(json!({"role":"user","parts":[{"text": text_of(&m["content"])}]})),
        }
    }
    let mut body = json!({"contents": contents});
    if !system.is_empty() { body["systemInstruction"] = json!({"parts":[{"text":system}]}); }
    let mut gc = json!({});
    if !req["temperature"].is_null() { gc["temperature"] = req["temperature"].clone(); }
    if let Some(mt) = req["max_tokens"].as_i64().or_else(|| req["max_completion_tokens"].as_i64()) { gc["maxOutputTokens"] = json!(mt); }
    if !gc.as_object().unwrap().is_empty() { body["generationConfig"] = gc; }
    body
}

/// Gemini response -> OpenAI chat completion
pub fn gemini_to_openai(resp: &Value, model: &str) -> Value {
    let cand = resp["candidates"].as_array().and_then(|a| a.first()).cloned().unwrap_or(json!({}));
    let mut text = String::new();
    if let Some(parts) = cand["content"]["parts"].as_array() {
        for p in parts { text.push_str(p["text"].as_str().unwrap_or("")); }
    }
    json!({
        "id": "chatcmpl-rust", "object": "chat.completion", "model": model,
        "choices": [{"index":0,"message":{"role":"assistant","content":text},"finish_reason":"stop"}],
        "usage": {
            "prompt_tokens": resp["usageMetadata"]["promptTokenCount"].as_i64().unwrap_or(0),
            "completion_tokens": resp["usageMetadata"]["candidatesTokenCount"].as_i64().unwrap_or(0),
        }
    })
}

/// Claude stream event (data payload) -> OpenAI chunk, bila ada teks delta.
pub fn claude_stream_chunk(payload: &Value, model: &str, id: &str) -> Option<Value> {
    if payload["type"] != "content_block_delta" { return None; }
    let text = payload["delta"]["text"].as_str()?;
    if text.is_empty() { return None; }
    Some(json!({
        "id": id, "object": "chat.completion.chunk", "model": model,
        "choices": [{"index":0,"delta":{"content":text},"finish_reason":null}]
    }))
}

/// Gemini stream chunk (satu item dari stream parsed) -> OpenAI chunk.
pub fn gemini_stream_chunk(payload: &Value, model: &str, id: &str) -> Option<Value> {
    let oai = gemini_to_openai(payload, model);
    let text = oai["choices"][0]["message"]["content"].as_str()?.to_string();
    if text.is_empty() { return None; }
    Some(json!({
        "id": id, "object": "chat.completion.chunk", "model": model,
        "choices": [{"index":0,"delta":{"content":text},"finish_reason":null}]
    }))
}

pub fn openai_chunk_done(model: &str, id: &str) -> Value {
    json!({"id":id,"object":"chat.completion.chunk","model":model,"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn claude_roundtrip_text_and_tools() {
        let req = json!({"messages":[
            {"role":"system","content":"S"},
            {"role":"user","content":"hi"},
            {"role":"assistant","content":null,"tool_calls":[{"id":"t1","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}}]},
            {"role":"tool","tool_call_id":"t1","content":"result"}
        ],"max_tokens":99});
        let c = openai_to_claude(&req, "claude-x");
        assert_eq!(c["system"], "S");
        assert_eq!(c["max_tokens"], 99);
        assert_eq!(c["messages"][1]["content"][0]["type"], "tool_use");
        let resp = json!({"id":"m1","content":[{"type":"text","text":"yo"},{"type":"tool_use","id":"t2","name":"g","input":{"b":2}}],"stop_reason":"tool_use","usage":{"input_tokens":3,"output_tokens":4}});
        let oai = claude_to_openai(&resp, "claude-x");
        assert_eq!(oai["choices"][0]["message"]["content"], "yo");
        assert_eq!(oai["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "g");
        assert_eq!(oai["usage"]["prompt_tokens"], 3);
    }
    #[test]
    fn gemini_roundtrip() {
        let req = json!({"messages":[{"role":"system","content":"S"},{"role":"user","content":"hi"}],"temperature":0.5,"max_tokens":10});
        let g = openai_to_gemini(&req);
        assert_eq!(g["contents"][0]["role"], "user");
        assert_eq!(g["systemInstruction"]["parts"][0]["text"], "S");
        assert_eq!(g["generationConfig"]["maxOutputTokens"], 10);
        let resp = json!({"candidates":[{"content":{"parts":[{"text":"hello"}]}}],"usageMetadata":{"promptTokenCount":2,"candidatesTokenCount":3}});
        let oai = gemini_to_openai(&resp, "gemini-x");
        assert_eq!(oai["choices"][0]["message"]["content"], "hello");
        assert_eq!(oai["usage"]["completion_tokens"], 3);
    }
}
