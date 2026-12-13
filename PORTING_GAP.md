# Porting gap audit — 9router-pro (JS) → Rust

Target: paritas fitur penuh. Dokumen ini dicatat dari audit kode asli
(`giienew/9router-pro`) dan README Pro-nya. Status per fitur:

## Sudah terport (backend + UI, teruji live)

- [x] Registry 153 provider (id/alias/authType/category/baseUrl + seed model) digenerate dari `open-sse/providers/registry/*`
- [x] Executor OpenAI-compatible generik (API-key & custom nodes, multi-koneksi per provider, prioritas) + `x-api-key` authStyle
- [x] Translator OpenAI ⇄ Claude ⇄ Gemini (request/response/streaming, tool calls dasar)
- [x] `/v1/chat/completions`, `/v1/messages`, `/v1/models`, `/v1` auth via API key dashboard
- [x] Combo fallback berurutan (+ contextWindowMode min/max/custom) , bare-model resolution, alias provider (`mvibe` → `mistral-oauth`)
- [x] Prompt Injection: global / per-API-key / per-model / per-combo; mode system prepend-append & chat-script; toggle aktif
- [x] Template bawaan: mekanisme + UI "Pakai" (isi template jailbreak upstream **tidak** disalin verbatim — diganti template netral; lihat catatan etika di README)
- [x] Per-key token quota (24h/7d/30d/all-time per jendela jam) + Key Limits (rpm/rpd/max-concurrent, 429+Retry-After)
- [x] Per-model rate limit khusus custom provider (default 120/60s per key+provider+model, failover ke member berikutnya; bisa diatur di settings)
- [x] Custom headers per koneksi (executor mengirim, UI form JSON)
- [x] Model editor/override: context window & max output per model, terbit di `/v1/models` (`context_length`, `max_completion_tokens`)
- [x] Test koneksi per koneksi/custom node + halaman Models + playground test per model (stream & non-stream) + Tes Semua + leaderboard latensi
- [x] Usage tracking + latensi + breakdown per provider (request/token/rata-rata respons) + monitoring ringkas di Overview
- [x] Backup export/import JSON (connections/nodes/combos/keys/injections/overrides/settings)
- [x] Settings JSON (GET/PUT) + UI editor
- [x] Mistral Vibe penuh: OIDC auth-code+PKCE (utama) & device-code (fallback), tenant discovery, seat attribution, strict body, refresh dedupe + 401-retry, AES-256-GCM at-rest, masking, test via `/v1/models`
- [x] Dashboard neo-brutalism: Overview, Providers (terhubung di atas, semua model terlihat), Custom, OAuth, Models, Test Model, Combos, API Keys, Injection (+template), Usage, Settings (+backup)
- [x] Skema SQLite nama tabel kompatibel asli + kolom tambahan aditif (`limits`, `quota`, `modelOverrides`, `latencyMs`, `promptInjections`)

## Belum terport (sisa pekerjaan — urut dampak)

### Belum ada backend-nya sama sekali
- [x] Codex: executor Responses API (transform chat→responses persis executor asli: instructions default, developer role, strip server-ids, flat function tools, reasoning effort, allowlist, lite models via input-prefix; forceStream dengan perakitan SSE untuk client non-stream; peek error kapasitas/overload + retry) + OAuth auth-code/PKCE port 1455 + refresh JSON lead 10m/max-age 8d terdedup + header ChatGPT-Account-ID/originator/UA codex_cli_rs
- [x] Anthropic/Claude OAuth: auth-code+PKCE (port 8080, split `#state`, exchange JSON), refresh JSON lead 4 jam terdedup, executor Bearer+beta headers+`?beta=true`, tools diteruskan + cloak `_ide`/decoy tools + decloak (non-stream & stream tool_use), test-connection via profile endpoint. Belum: fingerprint penuh finalizeClaudeRequest (billing header CCH bertanda tangan, identity prompt asli, metadata user_id akun asli) — ditandai sebagai fidelity item tersisa
- [x] ZAI GLM: ZCode polling OAuth (init→authorize→poll→business token→Project Access Token via `POST .../api_keys/{id}/access_tokens`, jalur copy-secret lama sebagai fallback), PAT di-remint otomatis pakai business token tersimpan, kredensial terenkripsi (termasuk psd), executor coding-plan OpenAI Bearer (dual-auth: API key manual juga jalan). Catatan live: akun tanpa paket coding membalas `429 Insufficient balance` — auth-nya lolos, saldonya yang tidak ada
- [x] OpenCode Free lane: virtual connection no-auth (`Bearer public`, sama seperti `FREE_PROVIDERS`+`noAuth` upstream), routing per model (muse-spark→Responses, union-alpha→Messages, lain→chat completions), selalu-stream upstream + perakitan non-stream, fingerprint tools `read`/`shell` verbatim + marker `<env>` + rename/decloak tool klien, session `ses_...` stabil per identitas, reasoning-content placeholder, retry 429 overload (kuota tidak pernah di-retry), katalog live `/inference/v1/models` terfilter chat di `/v1/models`. Sisa: impersonasi TLS BoringSSL (cipher-list JA4) belum ada padanannya di rustls — dari IP ini free lane menjawab `429 FreeUsageLimitError`/`Model is unavailable` sama seperti probe curl mentah; butuh client TLS setara wreq-js/Bun untuk lolos gerbangnya
- [x] Devin CLI: executor ACP via subprocess binary `devin` resmi (initialize protocolVersion numerik 1, session/new, session/prompt, permission auto-approve, client-tools bridge via MCP stdio node, kill setelah finish), virtual no-auth (kredensial dari `devin auth login` lokal di server), katalog seed 35 model di `/v1/models`. Terverifikasi live streaming & non-stream setelah login
- [x] MiMo Code Free: bootstrap JWT (fingerprint mesin) + marker sistem anti-abuse + session affinity per proses, executor OpenAI dengan retry 401/403 re-bootstrap. Channel free Xiaomi sudah berakhir upstream (bootstrap 404 saat diverifikasi) — executor tetap diport apa adanya seperti upstream yang menandainya hidden
- [ ] Executor/OAuth per-provider lain: Gemini CLI, Kiro (EventStream), Cursor (protobuf), Antigravity, Copilot, Windsurf, dll (`open-sse/executors/*` ±50 file)
- [ ] Web-cookie executors: chatgpt-web, gemini-web, deepseek-web, perplexity-web, grok-web, muse-web, dsb.
- [ ] Alur OAuth per provider (authorization-code/PKCE/device per provider, token refresh terjadwal, import langganan) — baru Mistral Vibe yang lengkap
- [x] Media passthrough: `/v1/images/generations`, `/v1/embeddings`, `/v1/audio/speech` (bytes), `/v1/audio/transcriptions` (multipart) — generik OpenAI-compatible + header Mistral; catatan live: token seat Mistral hanya diterima di chat completions (embeddings/audio dibalas 401/402 upstream), image jerouter sedang down di sisi mereka
- [ ] Video generation & search providers (endpoint khusus belum ada)
- [x] Proxy pools: CRUD + test per pool + proxy per koneksi (single pool / proxyUrl langsung) dipakai executor
- [ ] Rotasi multi-pool per provider (random/round-robin/subset) + health-check massal + cleanup
- [x] Strategi seleksi koneksi persis asli (`src/sse/services/auth.js`): `fallbackStrategy` global/per-provider (`settings.providerStrategies`), default **balanced**; round-robin sticky (`stickyRoundRobinLimit` default 3, `lastUsedAt`+`consecutiveUseCount` persisten per koneksi), sticky-random, least-busy (in-flight×10 + error 5m×4, tie LRU), balanced windowed-LRU (window 32, tier sehat dulu, probation suspect 1 jam), fill-first
- [x] Strategi combo persis asli (`settings.comboStrategies[nama].fallbackStrategy` + `comboStickyRoundRobinLimit` default 1, state {index, consecutiveUseCount} per combo di-reset saat settings berubah): fallback & round-robin
- [x] Strategi combo `smart` persis asli: resolusi strategi (specific > global `comboStrategy` > auto-pair injection > fallback), System One router (default `oc/jev-1.13-free`, timeout 8s, fail-open), confidence threshold (policy smart/strict/per-turn/custom/smart-switch-70/90), sticky sesi 2 jam (maks 5000), orderModelsByChoice (probabilitas desc)
- [ ] Strategi combo `fusion` (panel), `capacity` (urut kapasitas), auto-switch capability (vision/pdf/search float ke depan), member pins per koneksi, first-response grace
- [ ] Anti-flaky guard penuh (retry lintas akun untuk body kosong/JSON terpotong di semua format) — saat ini versi ringan khusus OpenAI
- [ ] RTK / Headroom token saver (kompresi tool_result)
- [ ] MITM (`src/mitm`, alias cache), tunnel/cloud sync, pxpipe
- [x] Spam ranking per IP dari usage + IP blacklist 403 di /v1 (login dashboard tidak terpengaruh), UI di Usage
- [ ] Security-log, login lockout & session revoke (admin center)
- [ ] Cloudflare Workers AI provider (53 model + pricing)
- [ ] MCP gateway & plugin (`src/app/api/mcp/*`), cli-tools settings writers (±20 tool), notifications/webhooks, pricing catalog, tags
- [ ] `/v1beta` API, shutdown/version endpoints, cache endpoints
- [ ] i18n dashboard 34 bahasa (UI Rust saat ini Bahasa Indonesia)
- [x] Enkripsi at-rest AES-256-GCM untuk semua field kredensial (apiKey/accessToken/refreshToken/idToken) di koneksi & node, migrasi otomatis data lama saat boot, masking di semua respons dashboard
- [ ] Test suite upstream (±5.198 unit test) — Rust saat ini 13 unit test

### Ada backend-nya, UI/UX-nya belum selengkap asli
- [ ] Capability toggles per model (9 toggle on/off/inherit) — override saat ini context/output saja
- [ ] Bulk add koneksi, bulk proxy, import OAuth massal
- [ ] Provider icons auto-detect dari favicon endpoint; Test All per section sudah ada per-koneksi (belum per-section massal)
- [ ] Combo seat context saat runtime (truncation) — baru metadata mode-nya
- [ ] Pricing/biaya per request di usage (baru token & latensi)

## Cara verifikasi tiap batch
`cargo test --release` + smoke live terhadap server yang jalan:
login → CRUD terkait → panggil `/v1/chat/completions` atau `/api/test-chat` → cek `/api/usage`.
