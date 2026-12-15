# Tether

**Tether** is an independent open-source multi-tenant remote local-machine control platform (BYO Machine) that **works with Gemini Custom Apps (MCP)** (`gemini.google.com` and the Gemini mobile app) and other MCP-compatible clients.

Connect your laptop, workstation, or headless Linux server to Gemini without configuring public domains, reverse proxies, or port forwarding—while keeping every file read, edit, and shell command strictly on your own machine under Gemini's native confirmation UI and local directory guardrails.

---

## Architecture Overview

```text
┌────────────────────────────┐
│  Gemini Web / Mobile App   │  (Custom Remote MCP: Streamable HTTP + OAuth 2.1)
└─────────────┬──────────────┘
              │ HTTPS POST /mcp  (Bearer OAuth Access Token)
              ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Cloudflare Workers — Tether Gateway (/worker)                          │
│  ┌──────────────────────────────┐   ┌────────────────────────────────┐  │
│  │ OAuth 2.1 + Control Plane    │   │ UserHubDO (1 SQLite DO / user) │  │
│  │ - workers-oauth-provider     │◄─►│ - WebSocket Hibernation        │  │
│  │ - Google & GitHub login      │   │ - Auto ping/pong (zero wake)   │  │
│  │ - CLI Device Flow (/device)  │   │ - Multi-machine MCP routing    │  │
│  │ - KV (OAuth) + D1 (devices)  │   │ - User settings (BYOK AES-GCM) │  │
│  └──────────────────────────────┘   └───────────────▲────────────────┘  │
└─────────────────────────────────────────────────────┼───────────────────┘
                                                      │ Outbound WSS
                                                      │ /agent/connect
                                                      │ (Bearer device_token)
                        ┌─────────────────────────────┴───────────────────┐
                        │  User's Machine(s) — Tether Agent (/agent)      │
                        │  Single Go binary (`tether`)                    │
                        │  - --dir boundary (EvalSymlinks containment)    │
                        │  - 64 KiB output truncation                     │
                        │  - 15s sync bash -> background job_id handoff   │
                        └─────────────────────────────────────────────────┘
```

### Design Highlights

- **Single Shared MCP URL**: Every user connects Gemini to the same gateway endpoint (`https://<tether-host>/mcp`). OAuth 2.1 tokens route each request to the user's isolated `UserHubDO`, and adding new machines requires zero reconfiguration in Gemini.
- **Works with Gemini Custom Apps (MCP)**:
  - Streamable HTTP transport (`/mcp`), RFC 9728 / RFC 8414 discovery, PKCE (`S256`), Dynamic Client Registration (DCR), and long `state` support (≥ 4 KiB).
  - Strictly honest **MCP Tool Annotations** split (zero annotation spoofing):
    - **5 read-only tools** (`list_machines`, `read`, `glob`, `grep`, `bash_status`): `readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false`.
    - **4 mutating/execution tools** (`write`, `edit`, `bash`, `bash_cancel`): always `readOnlyHint: false, destructiveHint: true` with explicit `path`/`command`/`job_id` + `reason` fields.
  - **Defense-in-Depth 3-State BYOK AI Reviewer + Web Approvals**: Optional BYOK Gemini API reviewer classifies mutating/exec calls into `allow` / `ask` / `deny`; uncertain (`ask`) calls wait briefly (~12s) for instant out-of-band Web approval or hand off a one-time `/approvals/<id>` link with optional 30-minute session allow rules for similar actions.
  - **15-second bash handoff**: `bash` waits up to 15s synchronously to stay safely within ~30s HTTP timeouts; long-running commands automatically promote to a local background job and return a `job_id` for `bash_status` / `bash_cancel`.
- **Near-Zero Idle Cost**: Each user's `UserHubDO` uses Cloudflare Durable Objects WebSocket Hibernation with `setWebSocketAutoResponse("ping", "pong")`, keeping machine connections alive without waking the DO during idle heartbeats.

---

## 3-Step Quickstart

### 1. Install the `tether` CLI

Build from source (requires Go 1.25+):

```sh
make agent-build
./agent/bin/tether --help
```

### 2. Log in & Connect Your Machine

```sh
# 1) Authenticate via browser Device Flow (defaults to https://tether.kfd.me; override with --gateway or TETHER_GATEWAY)
tether login

# 2) Connect this machine scoped to one or more working directories
tether up --name macbook --dir ~/workspace

# Multi-workspace example (repeatable --dir; optional name=path aliases; unnamed folders use basename with auto-dedup)
tether up --name macbook --dir api=~/repos/api --dir web=~/repos/web --dir ~/docs

# Optional: install as a background user service (launchd on macOS / systemd --user on Linux)
tether service install --name macbook --dir ~/workspace
tether service install --name macbook --dir api=~/repos/api --dir web=~/repos/web
```

### 3. Add Tether to Gemini Connected Apps

1. Open [gemini.google.com](https://gemini.google.com) → **Settings** → **Connected Apps** → **Add a custom app** (personal accounts require *Keep Activity* enabled).
2. Enter the Tether MCP URL: `https://tether.kfd.me/mcp` (or `https://<your-tether-host>/mcp` if self-hosted).
3. Complete the OAuth login (Google or GitHub). Once linked, the same connection syncs to the Gemini mobile app and stays active across turns in a chat (or bind it to a Gem to avoid `@` mentions).

---

## Repository Structure

```text
tether/
├── README.md                 # Overview, quickstart, local dev, security summary
├── Makefile                  # Monorepo build, typecheck, and test targets
├── docs/
│   ├── ARCHITECTURE.md       # Full system architecture, OAuth 2.1, DO Hibernation, security
│   └── PROTOCOL.md           # Single source of truth: MCP schemas, WSS frames, APIs, SQL schemas
├── worker/                   # Cloudflare Workers TypeScript gateway & UserHubDO
│   ├── migrations/
│   │   └── 0001_init.sql     # D1 schema (users, device_codes, devices)
│   ├── src/
│   │   ├── protocol.ts       # Shared protocol types, error codes, and 8 MCP tool definitions
│   │   └── index.ts          # Worker + UserHubDO entrypoint
│   ├── test/                 # Vitest suite running inside Cloudflare Workers runtime
│   ├── wrangler.jsonc        # Wrangler config (KV, D1, UserHubDO SQLite, observability)
│   └── package.json
└── agent/                    # Go single-binary local agent CLI (`github.com/wrfly/tether/agent`)
    ├── cmd/tether/           # CLI entrypoint (`login`, `up`, `service`, `version`)
    └── internal/
        ├── protocol/         # Wire types & constants (1:1 aligned with worker/src/protocol.ts)
        ├── tools/            # Local file/search/shell tool execution & --dir confinement
        ├── client/           # Outbound WSS client, ping/pong heartbeat & backoff reconnect
        ├── config/           # Local credential & machine configuration storage
        └── service/          # launchd (macOS) & systemd --user (Linux) installers
```

---

## Local Development & End-to-End Verification

### Prerequisites

- **Node.js** 22+ & **npm**
- **Go** 1.25+
- **Wrangler** (installed locally inside `worker/node_modules`)

### Run Checks Across the Monorepo

```sh
# Install worker dependencies (first time)
make worker-install

# Run TypeScript typecheck, Worker Vitest tests, go vet, go test, and Go binary build
make check
```

### Run Local Gateway + Local Agent Together

1. Configure local Worker secrets in `worker/.dev.vars` (never commit):
   ```ini
   GOOGLE_CLIENT_ID=...
   GOOGLE_CLIENT_SECRET=...
   GITHUB_CLIENT_ID=...
   GITHUB_CLIENT_SECRET=...
   SESSION_SECRET=<32-byte-hex>
   ```
2. Apply local D1 migrations and start the Worker dev server:
   ```sh
   cd worker
   npx wrangler d1 migrations apply tether-db --local
   npm run dev
   ```
3. In another terminal, authenticate and attach a local Agent against the local gateway:
   ```sh
   ./agent/bin/tether login --gateway http://127.0.0.1:8787
   ./agent/bin/tether up --name local-dev --dir /path/to/sandbox
   ```
4. For real Gemini end-to-end testing, deploy the Worker to a public HTTPS `*.workers.dev` or custom domain with `wrangler deploy` and register `https://<host>/mcp` in Gemini Connected Apps.

---

## Privacy & Security Boundaries

1. **In-Memory Relay Only**: The Cloudflare gateway relays MCP tool arguments and results strictly in memory over TLS. File contents, diffs, command inputs, and command outputs are **never persisted** to D1, KV, R2, Durable Object storage, or Worker logs.
2. **No Persisted Tool Invocation Logs**: The gateway does not persist any tool invocation history or audit logs in D1 or Durable Object SQLite; only transient metadata-only structured events (`call_id`, `device_id`, `machine_name`, `tool`, `status`, `error_code`, `duration_ms`, `truncated`) are emitted to Cloudflare Workers Logs for troubleshooting.
3. **Local `--dir` Multi-Root Hard Guardrail**: Every `--dir` workspace root is canonicalized via `filepath.EvalSymlinks` at startup and independently guarded. Every filesystem path and `bash` working directory is resolved via `EvalSymlinks` (including parent and dangling-symlink resolution for new files) and verified to stay strictly inside an authorized root (preventing `..` traversal, prefix confusion such as `/tmp/a` vs `/tmp/ab`, and symlink escapes). Pass `--dir /` explicitly only if you intentionally want full-filesystem access.
4. **64 KiB Output Cap**: All tool outputs are UTF-8 safely truncated at `65536` bytes on the Agent before transmission to prevent memory spikes or context flooding.
5. **Per-Device Tokens & Instant Revocation**: Each machine receives its own random token; only its `SHA-256` hash is stored in D1. Revoking a machine in the web dashboard immediately marks it revoked in D1 and closes its active WebSocket inside `UserHubDO`.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System design, OAuth 2.1 flow, DO WebSocket Hibernation lifecycle, and security model.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — Complete normative specification for `/mcp` tools, Agent WSS frames, Device Flow / Web APIs, and D1 / DO SQLite schemas.

---

## Disclaimer & Trademark Attribution

Tether is an independent open-source project and is **not affiliated with, sponsored by, or endorsed by Google LLC**. Google and Gemini are trademarks of Google LLC.

> Tether 为独立开源项目，与 Google LLC 无隶属、赞助或背书关系。Google 与 Gemini 为 Google LLC 的商标。
