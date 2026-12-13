# 9Router — Rust port

Port Rust dari [9router-pro](https://github.com/giienew/9router-pro) (Next.js 16).
Satu binary, satu file SQLite, tanpa layanan tambahan. Port: `20127` (sama seperti asli).

## Jalan

```bash
 cargo build --release
INITIAL_PASSWORD=gantipassword ./target/release/router9-rust
# buka http://localhost:20127
```

Env: `PORT` (default 20127), `DATA_DIR` (default `./data`), `DATABASE_PATH`,
`INITIAL_PASSWORD` (default `123456` — **wajib diganti** bila diekspos),
`JWT_SECRET`, `DASHBOARD_NO_AUTH=1` (khusus lokal/dev).

## Yang sudah terport & teruji

- **Registry 152 provider** (`providers.json`, digenerate dari
  `open-sse/providers/registry/*.js` asli: id, alias, authType, baseUrl, 1.572 model seed).
- **Executor OpenAI-compatible** untuk semua provider `apikey`/custom
  (providerConnections multi-key, prioritas, fallback antar koneksi).
- **Format translation**: OpenAI ⇄ Claude Messages ⇄ Gemini
  (`/v1/chat/completions` dan `/v1/messages`), termasuk streaming SSE
  Claude/Gemini → chunk OpenAI.
- **Combo fallback** berurutan + format `provider/model` + resolusi model bare.
- **Prompt Injection**: global / per-API-key / per-model / per-combo,
  mode system (prepend/append) dan chat-script turns.
- **API key**: generate, aktif/nonaktif, expiry, limit per menit/hari,
  max concurrent, kuota token per jendela jam (HTTP 429 + Retry-After).
- **`/v1/models`**: combo + model provider terkoneksi; model live dari
  upstream untuk custom provider & provider `passthroughModels` (cache 60 dtk).
- **Anti-flaky ringan**: respons kosong dari OpenAI-compatible difailover
  ke koneksi berikutnya.
- **Usage log** SQLite + endpoint ringkasan.
- **Dashboard API** (`/api/...`): providers, connections CRUD, custom nodes CRUD,
  combos CRUD, api-keys CRUD, injections CRUD, settings, usage, test-connection,
  login berbasis `INITIAL_PASSWORD` + token HMAC.
- **Dashboard UI** statis fungsional (vanilla JS) di `/`.
- **Mistral Vibe (`mistral-oauth`, alias `mvibe`)**: OIDC Authorization Code + PKCE
  (flow utama, redirect loopback `127.0.0.1:8766/callback` — listener callback
  di port 8766 untuk tunnel SSH, atau tempel callback URL di dashboard),
  OIDC Device Code (RFC 8628) sebagai fallback. Public client resmi
  mistral-vibe `829da7e7-628f-4795-829a-8cca609c76d4`,
  tenant discovery org/workspace, inference dengan Bearer id_token + header
  tenant + seat attribution (user-agent/x-affinity/metadata `vibe_client`),
  body strict (thinking/reasoning/client_metadata dibuang), refresh otomatis
  (buffer 5 menit + retry sekali saat 401, terdedup, `invalid_grant` →
  tandai perlu re-login), token terenkripsi AES-256-GCM at-rest dan ter-mask
  di API. Daftar model: mistral-large/medium/small-latest, zai-glm-5-4/5-3/-flash,
  deepseek-v4-1-flash-1017, magistral-*, ministral-*, codestral-latest (+ id arbitrer).
  Catatan live: model yang tidak termasuk tier langganan akun dibalas upstream
  `403 tier_not_allowed` — itu keputusan billing akun, bukan error transport.
- Skema SQLite memakai nama tabel/kolom yang sama dengan skema asli
  (`providerConnections`, `providerNodes`, `apiKeys`, `combos`, `settings`,
  `usageHistory`, ...v9) sehingga data lama bisa dipakai ulang sebagian besar.

## Belum terport (roadmap jujur)

Port ini **belum** setara 100% dengan 1.198 file JS asli. Yang belum:

- Executor khusus non-HTTP-API: Cursor (protobuf), Kiro (EventStream),
  Claude Code/Gemini CLI/Codex OAuth dalam, web-cookie executors
  (chatgpt-web, gemini-web, deepseek-web, perplexity-web, ...)
  — saat ini provider OAuth/web tersebut akan error eksplisit
  "no baseUrl / executor belum terport" alih-alih diam-diam gagal.
- Alur OAuth per-provider (authorize URL, token refresh terjadwal, device flow).
- TTS/STT, image/video generation, embeddings khusus, search providers.
- RTK/Headroom token saver, MITM, proxy pools, tunnel, backup/restore UI,
  spam ranking/IP blacklist, i18n dashboard 34 bahasa, tema neumorphism asli
  (UI Rust ini fungsional tapi sederhana).
- Translator tingkat lanjut: thinking blocks, signature, tool-id binding
  khusus per pair (saat ini jalur pivot OpenAI yang umum).

Prioritas port berikutnya yang paling masuk akal: token refresh OAuth
provider besar (Anthropic/OpenAI/Codex) laluexecutor `codex` (Responses API),
karena itu yang paling sering dipakai.

## Struktur

- `src/main.rs` — bootstrap + routing
- `src/chat.rs` — `/v1/*`, resolusi target, fallback, injection, limit, streaming
- `src/translate.rs` — OpenAI/Claude/Gemini request-response-stream
- `src/db.rs` — SQLite (rusqlite bundled)
- `src/registry.rs` + `providers.json` — registry provider
- `src/dashboard.rs` — API dashboard + auth
- `static/index.html` — UI dashboard
