use serde_json::Value;

static REGISTRY_JSON: &str = include_str!("../providers.json");

pub fn all_providers() -> Vec<Value> {
    serde_json::from_str(REGISTRY_JSON).unwrap_or_default()
}

pub fn find_provider(id: &str) -> Option<Value> {
    all_providers().into_iter().find(|p| p["id"] == id || p["alias"] == id)
}

/// Kanonikalisasi id/alias provider ke id resminya ("mvibe" -> "mistral-oauth"),
/// supaya lookup koneksi memakai provider id yang konsisten dengan DB.
pub fn canonical_provider(id: &str) -> String {
    match find_provider(id) {
        Some(p) => p["id"].as_str().unwrap_or(id).to_string(),
        None => id.to_string(),
    }
}

/// Deteksi format upstream dari baseUrl/override eksplisit.
/// "openai" | "claude" | "gemini"
pub fn detect_format(base_url: &str, provider_id: &str) -> String {
    let b = base_url.to_lowercase();
    let p = provider_id.to_lowercase();
    if p == "capy" {
        "capy".into()
    } else if p == "mimo-free" {
        "mimo-free".into()
    } else if p == "devin-cli" {
        "devin".into()
    } else if p == "opencode" || p == "oc" {
        "opencode".into()
    } else if p == "codex" || b.contains("/backend-api/codex") {
        "codex".into()
    } else if b.contains("anthropic.com") || p.contains("anthropic") || p.contains("claude") {
        "claude".into()
    } else if b.contains("generativelanguage") || b.contains("googleapis.com") || p == "gemini" || p == "google" {
        "gemini".into()
    } else {
        "openai".into()
    }
}

/// Normalisasi baseUrl registry (sering berupa URL chat/completions penuh)
/// menjadi base untuk endpoint turunannya.
pub fn base_of(full: &str) -> String {
    let mut s = full.trim_end_matches('/').to_string();
    for suf in ["/chat/completions", "/v1/messages", ":generateContent", ":streamGenerateContent"] {
        if let Some(pos) = s.find(suf) { s.truncate(pos); s = s.trim_end_matches('/').to_string(); }
    }
    if s.ends_with("/v1") {
        // pertahankan /v1
    }
    s
}

pub fn chat_url(base: &str, format: &str, upstream_model: &str) -> String {
    let b = base.trim_end_matches('/');
    match format {
        "codex" => {
            if b.ends_with("/responses") { b.to_string() } else { format!("{b}/responses") }
        }
        "claude" => {
            if b.ends_with("/v1") { format!("{b}/messages") } else { format!("{b}/v1/messages") }
        }
        "gemini" => format!("{b}/v1beta/models/{upstream_model}:generateContent"),
        _ => {
            if b.ends_with("/chat/completions") { b.to_string() }
            else if b.ends_with("/v1") { format!("{b}/chat/completions") }
            else { format!("{b}/v1/chat/completions") }
        }
    }
}

pub fn models_url(base: &str, format: &str) -> String {
    let b = base_of(base);
    match format {
        "gemini" => format!("{b}/v1beta/models"),
        "claude" => {
            if b.ends_with("/v1") { format!("{b}/models") } else { format!("{b}/v1/models") }
        }
        _ => {
            if b.ends_with("/v1") { format!("{b}/models") } else { format!("{b}/v1/models") }
        }
    }
}
