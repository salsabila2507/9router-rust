//! ZAI GLM Coding — port dari upstream (providers/glm.js + oauth/providers/glm.js):
//! - OAuth = ZCode CLI polling flow (tanpa PKCE/callback): init mints poll token,
//!   browser authorize_url, poll sampai ready, lalu Z.AI OAuth token ditukar
//!   business JWT → coding-plan API key ("apiKey.secretKey") yang long-lived.
//!   Tidak ada grant refresh_token — expiry berarti re-login.
//! - Executor: endpoint OpenAI coding-plan dengan Bearer plan key.

use crate::db::Db;
use serde_json::{json, Value};

pub const PROVIDER_ID: &str = "glm";
pub const CLI_INIT_URL: &str = "https://zcode.z.ai/api/v1/oauth/cli/init";
pub const CLI_POLL_URL: &str = "https://zcode.z.ai/api/v1/oauth/cli/poll";
pub const BUSINESS_LOGIN_URL: &str = "https://api.z.ai/api/auth/z/login";
pub const API_BASE_URL: &str = "https://api.z.ai";
pub const PLAN_API_KEY_NAME: &str = "zcode-api-key";
pub const OPENAI_BASE_URL: &str = "https://api.z.ai/api/coding/paas/v4/chat/completions";
pub const ZCODE_VERSION: &str = "3.2.2";
pub const PAT_REFRESH_LEAD_MS: i64 = 120_000;

#[derive(Debug, Clone)]
pub struct Minted {
    pub token: String,
    pub expires_at_ms: Option<i64>,
    pub api_key_id: String,
    pub organization_id: String,
    pub project_id: String,
    pub via_pat: bool,
}

pub fn init_body() -> Value {
    json!({"provider": "zai"})
}

pub fn poll_url(flow_id: &str) -> String {
    format!("{CLI_POLL_URL}/{}", urlencode(flow_id))
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn is_success_code(code: &Value) -> bool {
    if code.is_null() { return true; }
    if let Some(n) = code.as_i64() { return n == 0 || n == 200; }
    if let Some(s) = code.as_str() { return s == "0" || s == "200"; }
    true
}

/// fetchBusinessJson upstream: {code,msg,data}, code 200/0/absent = sukses, kembalikan data.
async fn fetch_business_json(client: &reqwest::Client, url: &str, bearer: Option<&str>, body: Option<Value>, label: &str) -> Result<Value, String> {
    let mut rb = client.request(if body.is_some() { reqwest::Method::POST } else { reqwest::Method::GET }, url)
        .header("Content-Type", "application/json");
    if let Some(b) = bearer { rb = rb.bearer_auth(b); }
    if let Some(body) = body { rb = rb.json(&body); }
    let resp = rb.send().await.map_err(|e| format!("Z.ai {label} request failed: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Z.ai {label} request failed (HTTP {status}): {}", crate::mistral::trunc(&text, 200)));
    }
    let payload: Value = serde_json::from_str(&text).map_err(|_| format!("Z.ai {label} response is not valid JSON"))?;
    if !is_success_code(&payload["code"]) || payload["success"].as_bool() == Some(false) {
        let msg = payload["msg"].as_str().unwrap_or("business error");
        return Err(msg.to_string());
    }
    Ok(if payload.get("data").is_some() && !payload["data"].is_null() { payload["data"].clone() } else { payload })
}

fn is_default_name(name: &str) -> bool {
    let n = name.trim().to_lowercase();
    n.contains("默认机构") || n.contains("默认项目") || n == "default"
}

/// pickOrgAndProject upstream: org "default/默认机构" pertama, proyek non-team
/// (projectType != "2") bernama default bila ada, selainnya entri pertama.
pub fn pick_org_and_project(customer: &Value) -> Option<(String, String)> {
    let orgs = customer["organizations"].as_array()?;
    let mut personal: Vec<Value> = vec![];
    for org in orgs {
        let projects: Vec<&Value> = org["projects"].as_array().map(|a| a.iter().filter(|p| {
            p["projectType"].as_str().map(|s| s.trim() != "2").unwrap_or(true)
        }).collect()).unwrap_or_default();
        if org["organizationId"].as_str().map(|s| !s.is_empty()).unwrap_or(false) && !projects.is_empty() {
            personal.push(json!({"org": org, "projects": projects}));
        }
    }
    if personal.is_empty() { return None; }
    let chosen = personal.iter()
        .find(|e| is_default_name(e["org"]["organizationName"].as_str().unwrap_or("")))
        .unwrap_or(&personal[0])
        .clone();
    let projects = chosen["projects"].as_array()?;
    let project = projects.iter().find(|p| is_default_name(p["projectName"].as_str().unwrap_or(""))).unwrap_or(&projects[0]);
    let org_id = chosen["org"]["organizationId"].as_str()?;
    let proj_id = project["projectId"].as_str()?;
    if org_id.is_empty() || proj_id.is_empty() { return None; }
    Some((org_id.to_string(), proj_id.to_string()))
}

/// businessLogin: POST {"token": zaiAccessToken} -> data.access_token (business JWT)
async fn exchange_business_token(client: &reqwest::Client, zai_token: &str) -> Result<String, String> {
    let payload = fetch_business_json(client, BUSINESS_LOGIN_URL, None, Some(json!({"token": zai_token})), "business login").await?;
    let token = payload["access_token"].as_str().or_else(|| payload["accessToken"].as_str()).unwrap_or("").trim().to_string();
    if token.is_empty() {
        return Err("Z.ai business login response is missing access_token".into());
    }
    Ok(token)
}

/// Satu percobaan copy secret: sukses hanya bila secretKey terisi.
async fn try_copy(client: &reqwest::Client, url: &str, business: &str, method_post: bool, body: Option<Value>) -> Option<String> {
    let mut rb = client.request(if method_post { reqwest::Method::POST } else { reqwest::Method::GET }, url)
        .bearer_auth(business)
        .header("Content-Type", "application/json");
    if let Some(b) = body { rb = rb.json(&b); }
    let resp = rb.send().await.ok()?;
    if !resp.status().is_success() { return None; }
    let v: Value = resp.json().await.ok()?;
    if !is_success_code(&v["code"]) || v["success"].as_bool() == Some(false) { return None; }
    let data = if v.get("data").is_some() && !v["data"].is_null() { &v["data"] } else { &v };
    let secret = data["secretKey"].as_str().or_else(|| data["secret_key"].as_str()).unwrap_or("").trim().to_string();
    if secret.is_empty() { None } else { Some(secret) }
}

/// business JWT -> coding-plan key "apiKey.secretKey".
/// Langkah copy dicoba dalam beberapa bentuk (GET/POST, host api/chat, field id)
/// karena endpoint copy di API bisnis berubah-ubah antar versi.
/// Issue PAT langsung ke key yang sudah diketahui lokasinya (tanpa list ulang).
pub async fn issue_pat(client: &reqwest::Client, business: &str, org_id: &str, proj_id: &str, api_key_id: &str) -> Result<Minted, String> {
    let url = format!("{API_BASE_URL}/api/biz/v1/organization/{org_id}/projects/{proj_id}/api_keys/{}/access_tokens", urlencode(api_key_id));
    let resp = client.post(&url)
        .bearer_auth(business)
        .header("Content-Type", "application/json")
        .json(&json!({"clientType": "zcode", "clientVersion": ZCODE_VERSION}))
        .send().await.map_err(|e| format!("PAT issue failed: {e}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| format!("PAT issue bad JSON: {e}"))?;
    if !is_success_code(&v["code"]) || v["success"].as_bool() == Some(false) {
        return Err(format!("PAT issue HTTP {status}: {}", v["msg"].as_str().unwrap_or("")));
    }
    let data = &v["data"];
    if data["enable"].as_bool() == Some(false) {
        return Err("project_token_disabled".into());
    }
    let token = data["accessToken"].as_str().unwrap_or("").trim().to_string();
    if token.is_empty() {
        return Err("project_token_invalid_response".into());
    }
    let exp_raw = data["expiresAt"].as_i64().unwrap_or(0);
    let exp_ms = if exp_raw > 1_000_000_000_000 { Some(exp_raw) } else if exp_raw > 0 { Some(exp_raw * 1000) } else { None };
    Ok(Minted { token, expires_at_ms: exp_ms, api_key_id: api_key_id.to_string(), organization_id: org_id.to_string(), project_id: proj_id.to_string(), via_pat: true })
}

pub async fn resolve_coding_plan_key(client: &reqwest::Client, zai_token: &str) -> Result<(Minted, String), String> {
    let business = exchange_business_token(client, zai_token).await?;
    match mint_pat(client, &business).await {
        Ok(m) => Ok((m, business)),
        Err(pat_err) => {
            // Fallback alur lama (copy secret) untuk akun yang PAT-nya belum tersedia
            match mint_with_business(client, &business).await {
                Ok(key) => Ok((Minted { token: key, expires_at_ms: None, api_key_id: String::new(), organization_id: String::new(), project_id: String::new(), via_pat: false }, business)),
                Err(copy_err) => Err(format!("PAT: {pat_err}; copy: {copy_err}")),
            }
        }
    }
}

/// Alur baru ZCode: customerInfo -> lokasi key -> POST access_tokens (PAT).
pub async fn mint_pat(client: &reqwest::Client, business: &str) -> Result<Minted, String> {
    let customer = fetch_business_json(client, &format!("{API_BASE_URL}/api/biz/customer/getCustomerInfo"), Some(business), None, "customer info").await?;
    let (org_id, proj_id) = pick_org_and_project(&customer)
        .ok_or_else(|| "Unable to resolve Z.ai organization and project for the coding plan".to_string())?;
    let list_url = format!("{API_BASE_URL}/api/biz/v1/organization/{org_id}/projects/{proj_id}/api_keys");
    let keys = fetch_business_json(client, &list_url, Some(business), None, "api keys").await.unwrap_or(json!([]));
    let mut entry: Option<Value> = keys.as_array().and_then(|a| a.iter().find(|i| i["name"] == PLAN_API_KEY_NAME).cloned());
    if entry.is_none() {
        entry = Some(fetch_business_json(client, &list_url, Some(business), Some(json!({"name": PLAN_API_KEY_NAME, "usageScene": 1})), "api key create").await?);
    }
    let entry = entry.ok_or_else(|| "Z.ai api_keys response is missing apiKey".to_string())?;
    let api_key_id = entry["apiKey"].as_str().unwrap_or("").trim().to_string();
    if api_key_id.is_empty() {
        return Err("Z.ai api_keys response is missing apiKey".into());
    }
    issue_pat(client, business, &org_id, &proj_id, &api_key_id).await
}

pub async fn mint_with_business(client: &reqwest::Client, business: &str) -> Result<String, String> {
    let customer = fetch_business_json(client, &format!("{API_BASE_URL}/api/biz/customer/getCustomerInfo"), Some(business), None, "customer info").await?;
    let (org_id, proj_id) = pick_org_and_project(&customer)
        .ok_or_else(|| "Unable to resolve Z.ai organization and project for the coding plan".to_string())?;
    let list_url = format!("{API_BASE_URL}/api/biz/v1/organization/{org_id}/projects/{proj_id}/api_keys");
    let keys = fetch_business_json(client, &list_url, Some(business), None, "api keys").await.unwrap_or(json!([]));
    let mut entry: Option<Value> = keys.as_array().and_then(|a| a.iter().find(|i| i["name"] == PLAN_API_KEY_NAME).cloned());
    if entry.is_none() {
        entry = Some(fetch_business_json(client, &list_url, Some(business), Some(json!({"name": PLAN_API_KEY_NAME})), "api key create").await?);
    }
    let entry = entry.ok_or_else(|| "Z.ai api_keys response is missing apiKey".to_string())?;
    let api_key = entry["apiKey"].as_str().unwrap_or("").trim().to_string();
    if api_key.is_empty() {
        return Err("Z.ai api_keys response is missing apiKey".into());
    }
    let inline_secret = entry["secretKey"].as_str().or_else(|| entry["secret_key"].as_str()).unwrap_or("").trim().to_string();
    if !inline_secret.is_empty() {
        return Ok(format!("{api_key}.{inline_secret}"));
    }
    let entry_id = ["id", "apiKeyId", "keyId", "key_id"].iter()
        .find_map(|f| entry[f].as_str().filter(|s| !s.is_empty() && *s != api_key))
        .unwrap_or("").to_string();
    let mut attempts: Vec<(String, bool, Option<Value>)> = vec![
        (format!("{list_url}/copy/{}", urlencode(&api_key)), false, None),
        (format!("{list_url}/copy/{}", urlencode(&api_key)), true, Some(json!({}))),
        (format!("{list_url}/copy"), true, Some(json!({"apiKey": api_key}))),
    ];
    if !entry_id.is_empty() {
        attempts.insert(1, (format!("{list_url}/copy/{}", urlencode(&entry_id)), false, None));
    }
    attempts.push((format!("https://chat.z.ai/api/biz/v1/organization/{org_id}/projects/{proj_id}/api_keys/copy/{}", urlencode(&api_key)), false, None));
    let mut last_url = String::new();
    for (url, is_post, body) in &attempts {
        if let Some(secret) = try_copy(client, url, business, *is_post, body.clone()).await {
            return Ok(format!("{api_key}.{secret}"));
        }
        last_url = url.clone();
    }
    Err(format!("Z.ai api key copy failed on all variants (last: {last_url})"))
}

pub enum PollOutcome {
    Pending,
    Ready { plan_key: String, pat_expires_at: Option<i64>, pat_api_key_id: String, pat_org: String, pat_proj: String, business_token: String, jwt_token: String, zai_refresh: String, zai_token: String, user: Value },
    Partial { zai_token: String, jwt_token: String, business_token: String, zai_refresh: String, user: Value, error: String },
    Fatal(String),
}

/// Poll sekali. Mengembalikan Ready dengan coding-plan key yang sudah ditukar penuh.
pub async fn poll_once(client: &reqwest::Client, poll_token: &str, flow_id: &str) -> PollOutcome {
    let resp = match client.get(&poll_url(flow_id)).bearer_auth(poll_token).send().await {
        Ok(r) => r,
        Err(e) => return PollOutcome::Fatal(format!("ZCode poll failed: {e}")),
    };
    if !resp.status().is_success() {
        return PollOutcome::Fatal(format!("ZCode poll failed (HTTP {})", resp.status()));
    }
    let payload: Value = match resp.json().await { Ok(v) => v, Err(_) => return PollOutcome::Fatal("ZCode poll bad JSON".into()) };
    if !is_success_code(&payload["code"]) {
        return PollOutcome::Fatal(payload["msg"].as_str().unwrap_or("ZCode poll failed").to_string());
    }
    let data = payload["data"].clone();
    match data["status"].as_str().unwrap_or("") {
        "pending" => PollOutcome::Pending,
        "failed" => PollOutcome::Fatal("ZCode authorization failed or was cancelled".into()),
        "ready" => {
            let provider_data = data["zai"].clone();
            let zai_token = provider_data["access_token"].as_str()
                .or_else(|| provider_data["accessToken"].as_str())
                .or_else(|| data["accessToken"].as_str())
                .or_else(|| data["access_token"].as_str())
                .unwrap_or("").to_string();
            if zai_token.is_empty() {
                return PollOutcome::Fatal("ZCode poll response missing access token".into());
            }
            let jwt_token_r = data["token"].as_str().unwrap_or("").to_string();
            let zai_refresh_r = provider_data["refresh_token"].as_str()
                .or_else(|| provider_data["refreshToken"].as_str())
                .or_else(|| data["refresh_token"].as_str())
                .or_else(|| data["refreshToken"].as_str())
                .unwrap_or("").to_string();
            let user_r = data["user"].clone();
            match resolve_coding_plan_key(client, &zai_token).await {
                Ok((minted, business)) => PollOutcome::Ready {
                    plan_key: minted.token,
                    pat_expires_at: minted.expires_at_ms,
                    pat_api_key_id: minted.api_key_id,
                    pat_org: minted.organization_id,
                    pat_proj: minted.project_id,
                    business_token: business,
                    jwt_token: jwt_token_r,
                    zai_refresh: zai_refresh_r,
                    zai_token: zai_token.clone(),
                    user: user_r,
                },
                Err(e) => {
                    let business = exchange_business_token(client, &zai_token).await.unwrap_or_default();
                    PollOutcome::Partial { zai_token, jwt_token: jwt_token_r, business_token: business, zai_refresh: zai_refresh_r, user: user_r, error: e }
                },
            }
        }
        other => {
            let _ = other;
            PollOutcome::Pending
        }
    }
}

/// mapTokens upstream: accessToken = coding-plan key, refreshToken null,
/// psd {authMethod:"cli_poll", username, userId, zcodeJwtToken, zaiBusinessToken, zaiRefreshToken?}
pub fn map_tokens(plan_key: &str, jwt_token: &str, business_token: &str, zai_refresh: &str, user: &Value) -> (Value, String) {
    let email = user["email"].as_str().unwrap_or("").to_string();
    let mut psd = json!({"authMethod": "cli_poll"});
    if let Some(n) = user["name"].as_str().filter(|s| !s.is_empty()) { psd["username"] = json!(n); }
    if let Some(u) = user["user_id"].as_str().filter(|s| !s.is_empty()) { psd["userId"] = json!(u); }
    if !jwt_token.is_empty() { psd["zcodeJwtToken"] = json!(jwt_token); }
    if !business_token.is_empty() { psd["zaiBusinessToken"] = json!(business_token); }
    if !zai_refresh.is_empty() { psd["zaiRefreshToken"] = json!(zai_refresh); }
    let data = json!({
        "accessToken": plan_key,
        "refreshToken": Value::Null,
        "providerSpecificData": psd,
    });
    (data, email)
}

/// Tidak ada grant refresh_token untuk ZAI. Token plan-key lama dipakai apa adanya;
/// token PAT (dari mint_with_business jalur baru) di-remint pakai business token
/// tersimpan bila mendekati expiry atau dipaksa (401).
pub async fn ensure_fresh_glm(db: &Db, client: &reqwest::Client, conn: &Value, force: bool) -> Result<Value, String> {
    let plain = {
        let mut c = conn.clone();
        c["data"] = crate::mistral::decrypt_data(&c["data"]);
        c
    };
    if plain["data"]["requiresRelogin"].as_bool().unwrap_or(false) {
        return Err("glm: koneksi perlu re-login (tidak ada refresh grant)".into());
    }
    let psd = &plain["data"]["providerSpecificData"];
    let pat_key_id = psd["patApiKeyId"].as_str().unwrap_or("").to_string();
    if pat_key_id.is_empty() {
        // plan key klasik apiKey.secretKey — tanpa expiry pendek, pakai apa adanya
        return Ok(plain);
    }
    let exp = plain["data"]["expiresAt"].as_i64().unwrap_or(0);
    let now = crate::mistral::now_ms();
    if !force && exp > now + PAT_REFRESH_LEAD_MS {
        return Ok(plain);
    }
    // remint PAT: business token tersimpan, atau tukar ulang dari zaiAccessToken
    let mut business = psd["zaiBusinessToken"].as_str().unwrap_or("").to_string();
    if business.is_empty() {
        let zai_token = psd["zaiAccessToken"].as_str().unwrap_or("").to_string();
        if zai_token.is_empty() {
            return Err("glm: token bisnis tidak tersedia — re-login diperlukan".into());
        }
        business = exchange_business_token(client, &zai_token).await?;
    }
    let org = psd["patOrganizationId"].as_str().unwrap_or("").to_string();
    let proj = psd["patProjectId"].as_str().unwrap_or("").to_string();
    let minted = if org.is_empty() || proj.is_empty() {
        // lokasi tidak tersimpan: mint penuh dari business token
        let (m, _b) = (mint_pat(client, &business).await?, business.clone());
        m
    } else {
        issue_pat(client, &business, &org, &proj, &pat_key_id).await?
    };
    let mut c = plain;
    c["data"]["accessToken"] = json!(minted.token);
    if let Some(e) = minted.expires_at_ms { c["data"]["expiresAt"] = json!(e); }
    c["data"]["providerSpecificData"]["zaiBusinessToken"] = json!(business);
    if let Some(o) = c["data"].as_object_mut() { o.remove("requiresMint"); }
    Ok(persist(db, &c))
}

fn persist(db: &Db, conn_plain: &Value) -> Value {
    let mut stored = conn_plain.clone();
    stored["data"] = crate::mistral::encrypt_data(&conn_plain["data"]);
    if let Ok(v) = db.upsert_connection(conn_plain["id"].as_str().unwrap_or(""), &stored) {
        let mut plain = v;
        let dec = crate::mistral::decrypt_data(&plain["data"]);
        plain["data"] = dec;
        plain
    } else {
        conn_plain.clone()
    }
}

pub fn relative_expires_in(expires_at: &Value, now_ms: i64) -> i64 {
    if let Some(n) = expires_at.as_i64() {
        let ms = if n > 1_000_000_000_000 { n } else { n * 1000 };
        let secs = (ms - now_ms) / 1000;
        if secs > 0 { return secs; }
    }
    300
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_url_and_init_body() {
        assert_eq!(init_body(), json!({"provider": "zai"}));
        assert_eq!(poll_url("flow/1"), "https://zcode.z.ai/api/v1/oauth/cli/poll/flow%2F1");
        assert_eq!(relative_expires_in(&json!(1_700_000_600), 1_700_000_000_000), 600);
        assert_eq!(relative_expires_in(&json!(null), 1_700_000_000_000), 300);
    }

    #[test]
    fn pick_org_project_prefers_default() {
        let customer = json!({"organizations": [
            {"organizationId":"org1","organizationName":"Team","projects":[{"projectId":"p-team","projectType":"2","projectName":"TP"},{"projectId":"p1","projectType":"1","projectName":"Proj1"}]},
            {"organizationId":"org2","organizationName":"默认机构","projects":[{"projectId":"p2","projectType":"1","projectName":"默认项目"}]}
        ]});
        let got = pick_org_and_project(&customer).unwrap();
        assert_eq!(got, ("org2".to_string(), "p2".to_string()));
        // tanpa nama default -> entri pertama yang valid
        let c2 = json!({"organizations":[{"organizationId":"o1","organizationName":"X","projects":[{"projectId":"px","projectType":"1"}]}]});
        assert_eq!(pick_org_and_project(&c2), Some(("o1".to_string(), "px".to_string())));
    }

    #[test]
    fn map_tokens_shape() {
        let user = json!({"name":"Budi","email":"b@x.y","user_id":"u1"});
        let (data, email) = map_tokens("keyid.secretkey", "jwt", "biz", "rfr", &user);
        assert_eq!(email, "b@x.y");
        assert_eq!(data["accessToken"], "keyid.secretkey");
        assert!(data["refreshToken"].is_null());
        assert_eq!(data["providerSpecificData"]["authMethod"], "cli_poll");
        assert_eq!(data["providerSpecificData"]["zaiRefreshToken"], "rfr");
    }
}
