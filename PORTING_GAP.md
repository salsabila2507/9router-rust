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
- [ ] Executor/OAuth per-provider di luar pola HTTP generik: Codex (Responses API + OAuth), Claude Code, Gemini CLI, Kiro (EventStream), Cursor (protobuf), Antigravity, Copilot, Windsurf, dll (`open-sse/executors/*` ±50 file)
- [ ] Web-cookie executors: chatgpt-web, gemini-web, deepseek-web, perplexity-web, grok-web, muse-web, dsb.
- [ ] Alur OAuth per provider (authorization-code/PKCE/device per provider, token refresh terjadwal, import langganan) — baru Mistral Vibe yang lengkap
- [ ] Media: image generation (`/v1/images/*`), TTS (`/v1/audio/*`), STT, video, embeddings khusus provider, search providers
- [ ] Proxy pools: CRUD, rotasi per-provider (random/round-robin/subset), health-check massal + cleanup
- [ ] Balanced fallback tingkat lanjut: health-tier (clean→suspect→cooldown), least-recently-used spread, least-busy strategy yang bisa dipilih
- [ ] Anti-flaky guard penuh (retry lintas akun untuk body kosong/JSON terpotong di semua format) — saat ini versi ringan khusus OpenAI
- [ ] RTK / Headroom token saver (kompresi tool_result)
- [ ] MITM (`src/mitm`, alias cache), tunnel/cloud sync, pxpipe
- [ ] Spam/abuse ranking + IP blacklist, security-log, login lockout & session revoke (admin center)
- [ ] Cloudflare Workers AI provider (53 model + pricing)
- [ ] MCP gateway & plugin (`src/app/api/mcp/*`), cli-tools settings writers (±20 tool), notifications/webhooks, pricing catalog, tags
- [ ] `/v1beta` API, shutdown/version endpoints, cache endpoints
- [ ] i18n dashboard 34 bahasa (UI Rust saat ini Bahasa Indonesia)
- [ ] Enkripsi at-rest untuk semua field kredensial (saat ini hanya Mistral; koneksi API-key lain plaintext di `data`)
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
