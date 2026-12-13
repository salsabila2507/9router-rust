mod chat;
mod dashboard;
mod db;
mod anthropic;
mod capy;
mod devin;
mod mimo;
mod glm;
mod codex;
mod mistral;
mod opencode;
mod systemone;
mod registry;
mod translate;

use axum::{
    routing::{delete, get, post},
    Router,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(20127);
    let data_dir = std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into());
    std::fs::create_dir_all(&data_dir)?;
    let db_path = std::env::var("DATABASE_PATH").unwrap_or_else(|_| format!("{data_dir}/9router.db"));
    let database = Arc::new(db::Db::open(&db_path)?);

    let state = chat::AppState {
        db: database,
        client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(600))
            .build()?,
        limiter: Arc::new(Mutex::new(HashMap::new())),
        model_cache: Arc::new(Mutex::new(HashMap::new())),
        pkce_sessions: Arc::new(Mutex::new(HashMap::new())),
        model_rate: Arc::new(Mutex::new(HashMap::new())),
        inflight: Arc::new(Mutex::new(HashMap::new())),
        conn_health: Arc::new(Mutex::new(HashMap::new())),
        rr_counters: Arc::new(Mutex::new(HashMap::new())),
        sticky_current: Arc::new(Mutex::new(HashMap::new())),
        combo_rr: Arc::new(Mutex::new(HashMap::new())),
        combo_sticky: Arc::new(Mutex::new(std::collections::HashMap::new())),
        opencode_sessions: Arc::new(Mutex::new(std::collections::HashMap::new())),
        opencode_translated: Arc::new(Mutex::new(std::collections::HashMap::new())),
        lb_errors: Arc::new(Mutex::new(HashMap::new())),
        pick_lock: Arc::new(Mutex::new(())),
        last_used_overlay: Arc::new(Mutex::new(HashMap::new())),
        stamp_last: Arc::new(Mutex::new(0)),
        login_attempts: Arc::new(Mutex::new(std::collections::HashMap::new())),
    };

    // Listener callback OIDC loopback (port 8766): menerima redirect browser
    // bila user meneruskan port ini (mis. ssh -L 8766:localhost:8766).
    // Tanpa tunnel pun flow tetap jalan lewat paste-callback di dashboard.
    let cb_state = state.clone();
    tokio::spawn(async move {
        let cb_app = Router::new()
            .route("/callback", get(dashboard::mistral_callback))
            .with_state(cb_state);
        match tokio::net::TcpListener::bind(("127.0.0.1", mistral::CALLBACK_PORT)).await {
            Ok(l) => {
                eprintln!("mistral OIDC callback listener on http://127.0.0.1:{}", mistral::CALLBACK_PORT);
                let _ = axum::serve(l, cb_app).await;
            }
            Err(e) => eprintln!("mistral callback listener unavailable ({e}); paste-callback flow tetap tersedia"),
        }
    });

// Listener callback Codex di port tetap 1455 (redirect resmi CLI)
    let cx_state = state.clone();
    tokio::spawn(async move {
        let cx_app = Router::new()
            .route("/auth/callback", get(dashboard::codex_callback))
            .with_state(cx_state);
        match tokio::net::TcpListener::bind(("127.0.0.1", codex::CALLBACK_PORT)).await {
            Ok(l) => {
                eprintln!("codex OIDC callback listener on http://127.0.0.1:{}/auth/callback", codex::CALLBACK_PORT);
                let _ = axum::serve(l, cx_app).await;
            }
            Err(e) => eprintln!("codex callback listener unavailable ({e}); paste-callback flow tetap tersedia"),
        }
    });

    // Listener callback Anthropic di port 8080 (redirect default web upstream)
    let anth_state = state.clone();
    tokio::spawn(async move {
        let anth_app = Router::new()
            .route("/callback", get(dashboard::anthropic_callback))
            .with_state(anth_state);
        match tokio::net::TcpListener::bind(("127.0.0.1", anthropic::CALLBACK_PORT)).await {
            Ok(l) => {
                eprintln!("anthropic OIDC callback listener on http://127.0.0.1:{}/callback", anthropic::CALLBACK_PORT);
                let _ = axum::serve(l, anth_app).await;
            }
            Err(e) => eprintln!("anthropic callback listener unavailable ({e}); paste-callback flow tetap tersedia"),
        }
    });

    let app = Router::new()
        // OpenAI-compatible API
        .route("/v1/chat/completions", post(chat::chat_completions))
        .route("/v1/images/generations", post(chat::images_generations))
        .route("/v1/embeddings", post(chat::embeddings_ep))
        .route("/v1/audio/speech", post(chat::audio_speech))
        .route("/v1/audio/transcriptions", post(chat::audio_transcriptions))
        .route("/v1/messages", post(chat::claude_messages))
        .route("/v1/models", get(chat::list_models))
        .route("/health", get(|| async { "ok" }))
        // Dashboard API
        .route("/api/auth/login", post(dashboard::login))
        .route("/api/providers", get(dashboard::list_providers))
        .route("/api/connections", get(dashboard::list_connections).post(dashboard::create_connection))
        .route("/api/connections/{id}", delete(dashboard::delete_connection))
        .route("/api/nodes", get(dashboard::list_nodes).post(dashboard::create_node))
        .route("/api/nodes/{id}", delete(dashboard::delete_node))
        .route("/api/combos", get(dashboard::list_combos).post(dashboard::create_combo))
        .route("/api/combos/{id}", delete(dashboard::delete_combo))
        .route("/api/api-keys", get(dashboard::list_api_keys).post(dashboard::create_api_key))
        .route("/api/api-keys/{id}", axum::routing::patch(dashboard::update_api_key).delete(dashboard::delete_api_key))
        .route("/api/injections", get(dashboard::list_injections).post(dashboard::create_injection))
        .route("/api/injections/{id}", delete(dashboard::delete_injection))
        .route("/api/settings", get(dashboard::get_settings).put(dashboard::put_settings))
        .route("/api/usage", get(dashboard::usage))
        .route("/api/test-connection", post(dashboard::test_connection))
        .route("/api/models", get(dashboard::list_models_dashboard))
        .route("/api/model-overrides", get(dashboard::list_model_overrides).put(dashboard::put_model_override).delete(dashboard::delete_model_override))
        .route("/api/backup", get(dashboard::export_backup))
        .route("/api/backup/import", post(dashboard::import_backup))
        .route("/api/prompt-templates", get(dashboard::prompt_templates))
        .route("/api/proxy-pools", get(dashboard::list_pools).post(dashboard::create_pool))
        .route("/api/proxy-pools/{id}", delete(dashboard::delete_pool))
        .route("/api/proxy-pools/{id}/test", post(dashboard::test_pool))
        .route("/api/spam-ranking", get(dashboard::spam_ranking))
        .route("/api/blocked-ips", post(dashboard::set_blocked_ip))
        .route("/api/test-chat", post(dashboard::test_chat))
        .route("/oauth/mistral/callback", get(dashboard::mistral_callback))
        .route("/api/oauth/mistral/auth-url", get(dashboard::mistral_auth_url))
        .route("/api/oauth/mistral/exchange", post(dashboard::mistral_exchange_paste))
        .route("/api/oauth/codex/auth-url", get(dashboard::codex_auth_url))
        .route("/api/oauth/codex/exchange", post(dashboard::codex_exchange_paste))
        .route("/api/connections/{id}/codex/refresh", post(dashboard::codex_refresh_conn))
        .route("/oauth/codex/callback", get(dashboard::codex_callback))
        .route("/api/oauth/anthropic/auth-url", get(dashboard::anthropic_auth_url))
        .route("/api/oauth/anthropic/exchange", post(dashboard::anthropic_exchange_paste))
        .route("/api/connections/{id}/anthropic/refresh", post(dashboard::anthropic_refresh_conn))
        .route("/oauth/anthropic/callback", get(dashboard::anthropic_callback))
        .route("/api/oauth/glm/device-code", get(dashboard::glm_device_code))
        .route("/api/oauth/glm/poll", post(dashboard::glm_poll))
        .route("/api/connections/{id}/glm/remint", post(dashboard::glm_remint))
        .route("/api/oauth/mistral/device-code", get(dashboard::mistral_device_code))
        .route("/api/oauth/mistral/poll", post(dashboard::mistral_poll))
        .route("/api/connections/{id}/mistral/refresh", post(dashboard::mistral_refresh_conn))
        // Dashboard statis
        .route("/", get(|| async { axum::response::Html(include_str!("../static/index.html")) }))
        .with_state(state);

    let addr = format!("0.0.0.0:{port}");
    eprintln!("9router-rust listening on http://{addr} (db: {db_path})");
    if std::env::var("JWT_SECRET").is_err() {
        eprintln!("WARNING: JWT_SECRET not set — dashboard tokens use a built-in default secret. Set JWT_SECRET before exposing!");
    }
    if std::env::var("INITIAL_PASSWORD").is_err() {
        eprintln!("WARNING: INITIAL_PASSWORD not set, dashboard password defaults to '123456' — set it before exposing!");
    }

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
    Ok(())
}
