use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::sync::Mutex;
use uuid::Uuid;

pub struct Db(pub Mutex<Connection>);

pub fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}
pub fn new_id() -> String { Uuid::new_v4().to_string() }

impl Db {
    pub fn open(path: &str) -> anyhow::Result<Db> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
        )?;
        let db = Db(Mutex::new(conn));
        db.migrate()?;
        db.encrypt_legacy_secrets();
        Ok(db)
    }

    fn migrate(&self) -> anyhow::Result<()> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Tabel kompatibel skema asli (src/lib/db/schema.js v9), additive saja.
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS _meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS providerConnections(id TEXT PRIMARY KEY, provider TEXT NOT NULL, authType TEXT NOT NULL, name TEXT, email TEXT, priority INTEGER, isActive INTEGER DEFAULT 1, data TEXT NOT NULL, createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS providerNodes(id TEXT PRIMARY KEY, type TEXT, name TEXT, data TEXT NOT NULL, createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS apiKeys(id TEXT PRIMARY KEY, key TEXT UNIQUE NOT NULL, name TEXT, machineId TEXT, isActive INTEGER DEFAULT 1, createdAt TEXT NOT NULL, accessRestricted INTEGER DEFAULT 0, accessAllow TEXT, expiresAt TEXT, keyEnc TEXT, limits TEXT, quota TEXT);
             CREATE TABLE IF NOT EXISTS combos(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT, models TEXT NOT NULL, prompt TEXT, contextWindowMode TEXT, contextWindow INTEGER, createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS kv(scope TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(scope,key));
             CREATE TABLE IF NOT EXISTS usageHistory(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, provider TEXT, model TEXT, connectionId TEXT, apiKey TEXT, endpoint TEXT, promptTokens INTEGER DEFAULT 0, completionTokens INTEGER DEFAULT 0, cost REAL DEFAULT 0, status TEXT, tokens TEXT, meta TEXT, requestId TEXT);
             CREATE TABLE IF NOT EXISTS promptInjections(id TEXT PRIMARY KEY, targetType TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT 'prepend', position TEXT NOT NULL DEFAULT 'prepend', content TEXT NOT NULL DEFAULT '', turns TEXT, enabled INTEGER DEFAULT 1, createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS modelOverrides(model TEXT PRIMARY KEY, data TEXT NOT NULL, updatedAt TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS proxyPools(id TEXT PRIMARY KEY, name TEXT, url TEXT NOT NULL, isActive INTEGER DEFAULT 1, createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_pc_provider ON providerConnections(provider,isActive);
             CREATE INDEX IF NOT EXISTS idx_uh_ts ON usageHistory(timestamp DESC);",
        )?;
        // migrasi aditif: kolom latensi usage (abaikan bila sudah ada)
        let _ = c.execute("ALTER TABLE usageHistory ADD COLUMN latencyMs INTEGER DEFAULT 0", []);
        let _ = c.execute("ALTER TABLE usageHistory ADD COLUMN ip TEXT", []);
        let _ = c.execute("ALTER TABLE combos ADD COLUMN strategy TEXT", []);
        Ok(())
    }

    // ---------- settings ----------
    pub fn get_settings(&self) -> Value {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let r: Result<Option<String>, rusqlite::Error> = c
            .query_row("SELECT data FROM settings WHERE id=1", [], |r| r.get(0))
            .optional();
        match r {
            Ok(Some(s)) => serde_json::from_str::<Value>(&s).unwrap_or(json!({})),
            _ => json!({}),
        }
    }
    pub fn put_settings(&self, v: &Value) -> anyhow::Result<()> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.execute(
            "INSERT INTO settings(id,data) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            params![serde_json::to_string(v)?],
        )?;
        Ok(())
    }

    // ---------- provider connections ----------
    pub fn list_connections(&self, provider: Option<&str>) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut sql = String::from("SELECT id,provider,authType,name,email,priority,isActive,data,createdAt,updatedAt FROM providerConnections");
        if provider.is_some() { sql.push_str(" WHERE provider=?1"); }
        sql.push_str(" ORDER BY provider, priority, createdAt");
        let mut st = c.prepare(&sql).unwrap();
        let rows = if provider.is_some() {
            st.query_map(params![provider.unwrap()], row_conn).unwrap().collect::<Result<Vec<_>,_>>().unwrap_or_default()
        } else {
            st.query_map([], row_conn).unwrap().collect::<Result<Vec<_>,_>>().unwrap_or_default()
        };
        rows
    }
    pub fn get_connection(&self, id: &str) -> Option<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.query_row("SELECT id,provider,authType,name,email,priority,isActive,data,createdAt,updatedAt FROM providerConnections WHERE id=?1",
            params![id], row_conn).optional().ok().flatten()
    }
    pub fn active_connections(&self, provider: &str) -> Vec<Value> {
        self.list_connections(Some(provider)).into_iter().filter(|v| v["isActive"].as_i64().unwrap_or(1) == 1).collect()
    }
    pub fn upsert_connection(&self, id: &str, v: &Value) -> anyhow::Result<Value> {
        let now = now_iso();
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let exists: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM providerConnections WHERE id=?1)", params![id], |r| r.get(0)).unwrap_or(false);
        let created = if exists {
            c.query_row("SELECT createdAt FROM providerConnections WHERE id=?1", params![id], |r| r.get::<_,String>(0)).unwrap_or_else(|_| now.clone())
        } else { now.clone() };
        c.execute("INSERT INTO providerConnections(id,provider,authType,name,email,priority,isActive,data,createdAt,updatedAt) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,authType=excluded.authType,name=excluded.name,email=excluded.email,priority=excluded.priority,isActive=excluded.isActive,data=excluded.data,updatedAt=excluded.updatedAt",
            params![id, v["provider"].as_str().unwrap_or(""), v["authType"].as_str().unwrap_or("apikey"),
                v["name"].as_str(), v["email"].as_str(), v["priority"].as_i64().unwrap_or(0),
                v["isActive"].as_i64().unwrap_or(1), serde_json::to_string(&v["data"]).unwrap_or_else(|_| "{}".into()),
                created, now])?;
        drop(c);
        Ok(self.get_connection(id).unwrap_or(json!({})))
    }
    pub fn delete_connection(&self, id: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("DELETE FROM providerConnections WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---------- custom provider nodes ----------
    pub fn list_nodes(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT id,type,name,data,createdAt,updatedAt FROM providerNodes ORDER BY createdAt").unwrap();
        st.query_map([], |r| Ok(json!({
            "id": r.get::<_,String>(0)?, "type": r.get::<_,Option<String>>(1)?, "name": r.get::<_,Option<String>>(2)?,
            "data": serde_json::from_str::<Value>(&r.get::<_,String>(3)?).unwrap_or(json!({})),
            "createdAt": r.get::<_,String>(4)?, "updatedAt": r.get::<_,String>(5)?,
        }))).unwrap().filter_map(|r| r.ok()).collect()
    }
    pub fn get_node(&self, id: &str) -> Option<Value> {
        self.list_nodes().into_iter().find(|v| v["id"] == id)
    }
    pub fn upsert_node(&self, id: &str, v: &Value) -> anyhow::Result<Value> {
        let now = now_iso();
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let exists: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM providerNodes WHERE id=?1)", params![id], |r| r.get(0)).unwrap_or(false);
        let created = if exists { c.query_row("SELECT createdAt FROM providerNodes WHERE id=?1", params![id], |r| r.get::<_,String>(0)).unwrap_or_else(|_| now.clone()) } else { now.clone() };
        c.execute("INSERT INTO providerNodes(id,type,name,data,createdAt,updatedAt) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(id) DO UPDATE SET type=excluded.type,name=excluded.name,data=excluded.data,updatedAt=excluded.updatedAt",
            params![id, v["type"].as_str(), v["name"].as_str(), serde_json::to_string(&v["data"]).unwrap_or_else(|_| "{}".into()), created, now])?;
        drop(c);
        Ok(self.get_node(id).unwrap_or(json!({})))
    }
    pub fn delete_node(&self, id: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("DELETE FROM providerNodes WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---------- api keys ----------
    pub fn list_api_keys(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT id,key,name,isActive,createdAt,expiresAt,limits,quota FROM apiKeys ORDER BY createdAt").unwrap();
        st.query_map([], row_key).unwrap().filter_map(|r| r.ok()).collect()
    }
    pub fn find_api_key(&self, key: &str) -> Option<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.query_row("SELECT id,key,name,isActive,createdAt,expiresAt,limits,quota FROM apiKeys WHERE key=?1", params![key], row_key).optional().ok().flatten()
    }
    pub fn has_api_keys(&self) -> bool {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.query_row("SELECT EXISTS(SELECT 1 FROM apiKeys)", [], |r| r.get::<_,bool>(0)).unwrap_or(false)
    }
    pub fn create_api_key(&self, name: &str) -> anyhow::Result<Value> {
        let key = format!("sk-9r-{}", Uuid::new_v4().simple());
        let id = new_id(); let now = now_iso();
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("INSERT INTO apiKeys(id,key,name,createdAt) VALUES(?1,?2,?3,?4)", params![id, key, name, now])?;
        Ok(self.find_api_key(&key).unwrap())
    }
    pub fn update_api_key(&self, id: &str, v: &Value) -> anyhow::Result<Option<Value>> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.execute("UPDATE apiKeys SET name=COALESCE(?2,name), isActive=COALESCE(?3,isActive), limits=COALESCE(?4,limits), quota=COALESCE(?5,quota), expiresAt=COALESCE(?6,expiresAt) WHERE id=?1",
            params![id, v["name"].as_str(), v["isActive"].as_i64(), v["limits"].as_str(), v["quota"].as_str(), v["expiresAt"].as_str()])?;
        drop(c);
        // cari ulang (key plaintext ikut untuk dashboard pemilik)
        let c2 = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Ok(c2.query_row("SELECT id,key,name,isActive,createdAt,expiresAt,limits,quota FROM apiKeys WHERE id=?1", params![id], row_key).optional().ok().flatten())
    }
    pub fn delete_api_key(&self, id: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("DELETE FROM apiKeys WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---------- combos ----------
    pub fn list_combos(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT id,name,kind,models,prompt,contextWindowMode,contextWindow,createdAt,updatedAt,strategy FROM combos ORDER BY name").unwrap();
        st.query_map([], row_combo).unwrap().filter_map(|r| r.ok()).collect()
    }
    pub fn get_combo(&self, name: &str) -> Option<Value> {
        self.list_combos().into_iter().find(|v| v["name"] == name)
    }
    pub fn upsert_combo(&self, v: &Value) -> anyhow::Result<Value> {
        let now = now_iso();
        let id = v["id"].as_str().map(|s| s.to_string()).filter(|s| !s.is_empty()).unwrap_or_else(new_id);
        let name = v["name"].as_str().unwrap_or("").to_string();
        let models = v["models"].clone();
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let exists: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM combos WHERE id=?1)", params![id], |r| r.get(0)).unwrap_or(false);
        let created = if exists { c.query_row("SELECT createdAt FROM combos WHERE id=?1", params![id], |r| r.get::<_,String>(0)).unwrap_or_else(|_| now.clone()) } else { now.clone() };
        c.execute("INSERT INTO combos(id,name,kind,models,prompt,contextWindowMode,contextWindow,createdAt,updatedAt,strategy) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(id) DO UPDATE SET name=excluded.name,kind=excluded.kind,models=excluded.models,prompt=excluded.prompt,contextWindowMode=excluded.contextWindowMode,contextWindow=excluded.contextWindow,updatedAt=excluded.updatedAt,strategy=excluded.strategy",
            params![id, name, v["kind"].as_str(), serde_json::to_string(&models).unwrap(), v["prompt"].as_str(),
                v["contextWindowMode"].as_str(), v["contextWindow"].as_i64(), created, now, v["strategy"].as_str()])?;
        drop(c);
        Ok(self.get_combo(&name).unwrap_or(json!({})))
    }
    pub fn delete_combo(&self, id: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("DELETE FROM combos WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---------- injections ----------
    pub fn list_injections(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT id,targetType,target,mode,position,content,turns,enabled,createdAt,updatedAt FROM promptInjections ORDER BY targetType,target").unwrap();
        st.query_map([], |r| Ok(json!({
            "id": r.get::<_,String>(0)?, "targetType": r.get::<_,String>(1)?, "target": r.get::<_,String>(2)?,
            "mode": r.get::<_,String>(3)?, "position": r.get::<_,String>(4)?, "content": r.get::<_,String>(5)?,
            "turns": serde_json::from_str::<Value>(&r.get::<_,String>(6).unwrap_or_else(|_| "[]".into())).unwrap_or(json!([])),
            "enabled": r.get::<_,i64>(7)?, "createdAt": r.get::<_,String>(8)?, "updatedAt": r.get::<_,String>(9)?,
        }))).unwrap().filter_map(|r| r.ok()).collect()
    }
    pub fn upsert_injection(&self, v: &Value) -> anyhow::Result<Value> {
        let now = now_iso();
        let id = v["id"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(new_id);
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "INSERT INTO promptInjections(id,targetType,target,mode,position,content,turns,enabled,createdAt,updatedAt) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(id) DO UPDATE SET targetType=excluded.targetType,target=excluded.target,mode=excluded.mode,position=excluded.position,content=excluded.content,turns=excluded.turns,enabled=excluded.enabled,updatedAt=excluded.updatedAt",
            params![id, v["targetType"].as_str().unwrap_or("global"), v["target"].as_str().unwrap_or(""),
                v["mode"].as_str().unwrap_or("system"), v["position"].as_str().unwrap_or("prepend"),
                v["content"].as_str().unwrap_or(""), serde_json::to_string(&v["turns"]).unwrap_or_else(|_| "[]".into()),
                v["enabled"].as_i64().unwrap_or(1), now, now])?;
        Ok(json!({"id": id}))
    }
    pub fn delete_injection(&self, id: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("DELETE FROM promptInjections WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---------- usage ----------
    pub fn log_usage(&self, provider: &str, model: &str, conn: &str, api_key: &str, endpoint: &str, pt: i64, ct: i64, status: &str, req_id: &str) {
        self.log_usage_latency(provider, model, conn, api_key, endpoint, pt, ct, status, req_id, 0);
    }
    pub fn log_usage_latency(&self, provider: &str, model: &str, conn: &str, api_key: &str, endpoint: &str, pt: i64, ct: i64, status: &str, req_id: &str, latency_ms: i64) {
        self.log_usage_full(provider, model, conn, api_key, endpoint, pt, ct, status, req_id, latency_ms, "");
    }
    pub fn log_usage_full(&self, provider: &str, model: &str, conn: &str, api_key: &str, endpoint: &str, pt: i64, ct: i64, status: &str, req_id: &str, latency_ms: i64, ip: &str) {
        let _ = self.0.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "INSERT INTO usageHistory(timestamp,provider,model,connectionId,apiKey,endpoint,promptTokens,completionTokens,status,requestId,latencyMs,ip) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![now_iso(), provider, model, conn, api_key, endpoint, pt, ct, status, req_id, latency_ms.max(0), if ip.is_empty() { None } else { Some(ip) }]);
    }
    pub fn usage_by_ip(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = match c.prepare("SELECT ip, COUNT(*) AS reqs, COALESCE(SUM(promptTokens+completionTokens),0) AS toks FROM usageHistory WHERE ip IS NOT NULL GROUP BY ip ORDER BY reqs DESC LIMIT 50") { Ok(s) => s, Err(_) => return vec![] };
        st.query_map([], |r| Ok(json!({
            "ip": r.get::<_,Option<String>>(0)?, "requests": r.get::<_,i64>(1)?, "tokens": r.get::<_,i64>(2)?,
        }))).unwrap().filter_map(|r| r.ok()).collect()
    }
    // ---------- proxy pools ----------
    pub fn list_pools(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT id,name,url,isActive,createdAt,updatedAt FROM proxyPools ORDER BY createdAt").unwrap();
        st.query_map([], |r| Ok(json!({
            "id": r.get::<_,String>(0)?, "name": r.get::<_,Option<String>>(1)?, "url": r.get::<_,String>(2)?,
            "isActive": r.get::<_,Option<i64>>(3)?.unwrap_or(1), "createdAt": r.get::<_,String>(4)?, "updatedAt": r.get::<_,String>(5)?,
        }))).unwrap().filter_map(|r| r.ok()).collect()
    }
    pub fn get_pool(&self, id: &str) -> Option<Value> {
        self.list_pools().into_iter().find(|v| v["id"] == id)
    }
    pub fn upsert_pool(&self, v: &Value) -> anyhow::Result<Value> {
        let now = now_iso();
        let id = v["id"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(new_id);
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let exists: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM proxyPools WHERE id=?1)", params![id], |r| r.get(0)).unwrap_or(false);
        let created = if exists { c.query_row("SELECT createdAt FROM proxyPools WHERE id=?1", params![id], |r| r.get::<_,String>(0)).unwrap_or_else(|_| now.clone()) } else { now.clone() };
        c.execute("INSERT INTO proxyPools(id,name,url,isActive,createdAt,updatedAt) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,isActive=excluded.isActive,updatedAt=excluded.updatedAt",
            params![id, v["name"].as_str(), v["url"].as_str().unwrap_or(""), v["isActive"].as_i64().unwrap_or(1), created, now])?;
        drop(c);
        Ok(self.get_pool(&id).unwrap_or(json!({})))
    }
    pub fn delete_pool(&self, id: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("DELETE FROM proxyPools WHERE id=?1", params![id])?;
        Ok(())
    }
    /// Enkripsi field rahasia plaintext lama (koneksi & node) sekali jalan saat boot.
    fn encrypt_legacy_secrets(&self) {
        for table in ["providerConnections", "providerNodes"] {
            let rows: Vec<(String, String)> = {
                let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
                let sql = format!("SELECT id,data FROM {table}");
                let mut out: Vec<(String, String)> = vec![];
                if let Ok(mut st) = c.prepare(&sql) {
                    if let Ok(m) = st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))) {
                        out = m.filter_map(|r| r.ok()).collect();
                    }
                }
                out
            };
            for (id, data_str) in rows {
                if let Ok(data) = serde_json::from_str::<Value>(&data_str) {
                    let enc = crate::mistral::encrypt_data(&data);
                    if enc != data {
                        let sql = format!("UPDATE {table} SET data=?1 WHERE id=?2");
                        let _ = self.0.lock().unwrap_or_else(|e| e.into_inner()).execute(&sql, params![serde_json::to_string(&enc).unwrap_or_default(), id]);
                    }
                }
            }
        }
    }
    pub fn usage_by_provider(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT provider, COUNT(*) AS reqs, COALESCE(SUM(promptTokens+completionTokens),0) AS toks, COALESCE(AVG(latencyMs),0) AS avg_ms FROM usageHistory GROUP BY provider ORDER BY toks DESC").unwrap();
        st.query_map([], |r| Ok(json!({
            "provider": r.get::<_,Option<String>>(0)?, "requests": r.get::<_,i64>(1)?,
            "tokens": r.get::<_,i64>(2)?, "avgLatencyMs": (r.get::<_,f64>(3)?).round() as i64,
        }))).unwrap().filter_map(|r| r.ok()).collect()
    }
    // ---------- model overrides ----------
    pub fn list_model_overrides(&self) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT model,data,updatedAt FROM modelOverrides ORDER BY model").unwrap();
        st.query_map([], |r| Ok(json!({
            "model": r.get::<_,String>(0)?,
            "data": serde_json::from_str::<Value>(&r.get::<_,String>(1)?).unwrap_or(json!({})),
            "updatedAt": r.get::<_,String>(2)?,
        }))).unwrap().filter_map(|r| r.ok()).collect()
    }
    pub fn get_model_overrides(&self) -> std::collections::HashMap<String, Value> {
        self.list_model_overrides().into_iter()
            .map(|v| (v["model"].as_str().unwrap_or("").to_string(), v["data"].clone())).collect()
    }
    pub fn upsert_model_override(&self, model: &str, data: &Value) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "INSERT INTO modelOverrides(model,data,updatedAt) VALUES(?1,?2,?3) ON CONFLICT(model) DO UPDATE SET data=excluded.data, updatedAt=excluded.updatedAt",
            params![model, serde_json::to_string(data)?, now_iso()])?;
        Ok(())
    }
    pub fn delete_model_override(&self, model: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).execute("DELETE FROM modelOverrides WHERE model=?1", params![model])?;
        Ok(())
    }
    // ---------- backup ----------
    pub fn export_backup(&self) -> Value {
        json!({
            "version": 1,
            "exportedAt": now_iso(),
            "settings": self.get_settings(),
            "connections": self.list_connections(None),
            "nodes": self.list_nodes(),
            "combos": self.list_combos(),
            "apiKeys": self.list_api_keys(),
            "injections": self.list_injections(),
            "modelOverrides": self.list_model_overrides(),
        })
    }
    pub fn import_backup(&self, b: &Value) -> anyhow::Result<Value> {
        let mut counts = json!({});
        if let Some(s) = b["settings"].as_object() { self.put_settings(&Value::Object(s.clone()))?; }
        let mut n = 0;
        if let Some(arr) = b["connections"].as_array() {
            for c in arr { if self.upsert_connection(c["id"].as_str().unwrap_or(""), c).is_ok() { n += 1; } }
        }
        counts["connections"] = json!(n);
        let mut n = 0;
        if let Some(arr) = b["nodes"].as_array() {
            for c in arr { if self.upsert_node(c["id"].as_str().unwrap_or(""), c).is_ok() { n += 1; } }
        }
        counts["nodes"] = json!(n);
        let mut n = 0;
        if let Some(arr) = b["combos"].as_array() {
            for c in arr { if self.upsert_combo(c).is_ok() { n += 1; } }
        }
        counts["combos"] = json!(n);
        let mut n = 0;
        if let Some(arr) = b["injections"].as_array() {
            for c in arr { if self.upsert_injection(c).is_ok() { n += 1; } }
        }
        counts["injections"] = json!(n);
        let mut n = 0;
        if let Some(arr) = b["modelOverrides"].as_array() {
            for c in arr {
                let m = c["model"].as_str().unwrap_or("");
                if !m.is_empty() && self.upsert_model_override(m, &c["data"]).is_ok() { n += 1; }
            }
        }
        counts["modelOverrides"] = json!(n);
        let mut n = 0;
        if let Some(arr) = b["apiKeys"].as_array() {
            for k in arr {
                if let Some(key) = k["key"].as_str() {
                    if self.find_api_key(key).is_none() {
                        let id = k["id"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(new_id);
                        let now = now_iso();
                        let _ = self.0.lock().unwrap_or_else(|e| e.into_inner()).execute(
                            "INSERT OR IGNORE INTO apiKeys(id,key,name,isActive,createdAt,limits,quota,expiresAt) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                            params![id, key, k["name"].as_str(), k["isActive"].as_i64().unwrap_or(1), k["createdAt"].as_str().unwrap_or(&now),
                                k["limits"].to_string(), k["quota"].to_string(), k["expiresAt"].as_str()]);
                        n += 1;
                    }
                }
            }
        }
        counts["apiKeys"] = json!(n);
        Ok(counts)
    }
    pub fn usage_summary(&self) -> Value {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let total: i64 = c.query_row("SELECT COALESCE(SUM(promptTokens+completionTokens),0) FROM usageHistory", [], |r| r.get(0)).unwrap_or(0);
        let reqs: i64 = c.query_row("SELECT COUNT(*) FROM usageHistory", [], |r| r.get(0)).unwrap_or(0);
        json!({"totalTokens": total, "totalRequests": reqs})
    }
    pub fn recent_usage(&self, limit: i64) -> Vec<Value> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = c.prepare("SELECT timestamp,provider,model,promptTokens,completionTokens,status FROM usageHistory ORDER BY id DESC LIMIT ?1").unwrap();
        st.query_map(params![limit], |r| Ok(json!({
            "timestamp": r.get::<_,String>(0)?, "provider": r.get::<_,Option<String>>(1)?, "model": r.get::<_,Option<String>>(2)?,
            "promptTokens": r.get::<_,i64>(3)?, "completionTokens": r.get::<_,i64>(4)?, "status": r.get::<_,Option<String>>(5)?,
        }))).unwrap().filter_map(|r| r.ok()).collect()
    }
    pub fn key_tokens_since(&self, api_key: &str, since_iso: &str) -> i64 {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.query_row("SELECT COALESCE(SUM(promptTokens+completionTokens),0) FROM usageHistory WHERE apiKey=?1 AND timestamp>=?2", params![api_key, since_iso], |r| r.get(0)).unwrap_or(0)
    }
}

fn row_conn(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_,String>(0)?, "provider": r.get::<_,String>(1)?, "authType": r.get::<_,String>(2)?,
        "name": r.get::<_,Option<String>>(3)?, "email": r.get::<_,Option<String>>(4)?,
        "priority": r.get::<_,Option<i64>>(5)?, "isActive": r.get::<_,Option<i64>>(6)?.unwrap_or(1),
        "data": serde_json::from_str::<Value>(&r.get::<_,String>(7)?).unwrap_or(json!({})),
        "createdAt": r.get::<_,String>(8)?, "updatedAt": r.get::<_,String>(9)?,
    }))
}
fn row_key(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_,String>(0)?, "key": r.get::<_,String>(1)?, "name": r.get::<_,Option<String>>(2)?,
        "isActive": r.get::<_,Option<i64>>(3)?.unwrap_or(1), "createdAt": r.get::<_,String>(4)?,
        "expiresAt": r.get::<_,Option<String>>(5)?,
        "limits": serde_json::from_str::<Value>(&r.get::<_,Option<String>>(6)?.unwrap_or_else(|| "{}".into())).unwrap_or(json!({})),
        "quota": serde_json::from_str::<Value>(&r.get::<_,Option<String>>(7)?.unwrap_or_else(|| "{}".into())).unwrap_or(json!({})),
    }))
}
fn row_combo(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_,String>(0)?, "name": r.get::<_,String>(1)?, "kind": r.get::<_,Option<String>>(2)?,
        "models": serde_json::from_str::<Value>(&r.get::<_,String>(3)?).unwrap_or(json!([])),
        "prompt": r.get::<_,Option<String>>(4)?, "contextWindowMode": r.get::<_,Option<String>>(5)?,
        "contextWindow": r.get::<_,Option<i64>>(6)?, "createdAt": r.get::<_,String>(7)?, "updatedAt": r.get::<_,String>(8)?,
        "strategy": r.get::<_,Option<String>>(9).unwrap_or(None),
    }))
}
