<p align="center">
  <img src="docs/assets/tether-logo.jpg" alt="Tether Logo" width="96" />
</p>

<h1 align="center">Tether</h1>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  Securely connect your local development machines to <strong>Gemini™ Custom Apps (MCP)</strong> without opening ports, configuring reverse proxies, or uploading your codebase to the cloud.
</p>

<p align="center">
  <a href="https://tether.kfd.me">Live Gateway (tether.kfd.me)</a> &middot;
  <a href="https://tether.kfd.me/releases">Download &amp; Install</a> &middot;
  <a href="https://github.com/wrfly/tether/releases">GitHub Releases</a> &middot;
  <a href="docs/ARCHITECTURE.md">Architecture</a> &middot;
  <a href="docs/PROTOCOL.md">Protocol</a>
</p>

---

**Tether** is an independent open-source multi-tenant remote local-machine control platform (BYO Machine) that **works with Gemini™ Custom Apps (MCP)** (`gemini.google.com` and the Gemini™ mobile app) and other MCP-compatible clients.

Run a single Go binary (`tether`) on your laptop, workstation, or headless Linux server. It opens an outbound TLS WebSocket tunnel to the Cloudflare Workers gateway (`https://tether.kfd.me` or your own self-hosted instance) while enforcing strict local directory guardrails, zero cloud content persistence, honest MCP tool annotations, and an optional BYOK Gemini™ 3-state AI security reviewer with out-of-band Web approvals.

---

## Install

> **Platform support:** Native binaries are built for **Linux (`amd64` / `arm64`)** and **macOS (`Apple Silicon` / `Intel`)**. Native Windows builds are not yet available—Windows users are recommended to install and run Tether inside **WSL2** using the Linux installer below.

### One-Click Install (macOS & Linux)

```sh
curl -fsSL https://tether.kfd.me/install.sh | sh
```

The installer automatically detects your OS and CPU architecture, downloads the matching release archive and `SHA256SUMS` from GitHub Releases, strictly verifies the SHA-256 checksum, and installs `tether` to `~/.local/bin/tether`.

Optional overrides:

```sh
# Install a specific release version
TETHER_VERSION=v0.1.0 curl -fsSL https://tether.kfd.me/install.sh | sh

# Install into a custom directory
TETHER_INSTALL_DIR=/usr/local/bin curl -fsSL https://tether.kfd.me/install.sh | sh
```

### Direct Downloads

Prefer downloading archives manually? Visit the hosted **[Download & Install Page](https://tether.kfd.me/releases)** or grab prebuilt binaries directly from **[GitHub Releases](https://github.com/wrfly/tether/releases)**:

| Platform | Architecture | Release Archive |
| :--- | :--- | :--- |
| macOS (Apple Silicon) | `darwin/arm64` | `tether_<version>_darwin_arm64.tar.gz` |
| macOS (Intel) | `darwin/amd64` | `tether_<version>_darwin_amd64.tar.gz` |
| Linux (x86_64) | `linux/amd64` | `tether_<version>_linux_amd64.tar.gz` |
| Linux (ARM64) | `linux/arm64` | `tether_<version>_linux_arm64.tar.gz` |
| Checksums | All | `SHA256SUMS` |

### Build from Source (Go 1.25+)

```sh
make agent-build
./agent/bin/tether version
```

---

## Quickstart

### 1. Authenticate Your Machine

```sh
# Defaults to https://tether.kfd.me (override with --gateway or TETHER_GATEWAY)
tether login
```

Approve the one-time browser Device Flow link. Credentials are stored locally with `0600` permissions; the gateway stores only a SHA-256 hash of your per-device token.

### 2. Start the Agent (Single or Multi-Workspace `--dir`)

```sh
# Single workspace directory
tether up --name macbook --dir ~/workspace

# Multiple workspaces (repeatable --dir; optional name=path aliases; unnamed folders use basename with auto-dedup)
tether up --name macbook --dir api=~/repos/api --dir web=~/repos/web --dir ~/docs
```

### 3. Optional: Install as a Background User Service

Keep Tether running automatically across reboots via `launchd` (macOS) or `systemd --user` (Linux):

```sh
tether service install --name macbook --dir ~/workspace
# Or with multiple workspaces:
tether service install --name macbook --dir api=~/repos/api --dir web=~/repos/web

# Check status or uninstall anytime
tether service status
tether service uninstall
```

### 4. Connect to Gemini™ Custom Apps (MCP)

1. Open [gemini.google.com](https://gemini.google.com) → **Settings** → **Connected Apps** → **Add a custom app** (personal accounts require *Keep Activity* enabled).
2. Enter the Tether MCP URL:
   ```text
   https://tether.kfd.me/mcp
   ```
   *(Or `https://<your-tether-host>/mcp` if self-hosted.)*
3. Complete the OAuth 2.1 login (Google or GitHub). Once linked, the connection syncs automatically to the Gemini™ mobile app, and linking additional machines requires zero reconfiguration in Gemini™.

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
│  │ - KV (OAuth) + D1 (devices)  │   │ - BYOK reviewer & Web approvals│  │
│  └──────────────────────────────┘   └───────────────▲────────────────┘  │
└─────────────────────────────────────────────────────┼───────────────────┘
                                                      │ Outbound WSS
                                                      │ /agent/connect
                                                      │ (Bearer device_token)
                        ┌─────────────────────────────┴───────────────────┐
                        │  User's Machine(s) — Tether Agent (/agent)      │
                        │  Single Go binary (`tether`)                    │
                        │  - Multi-root --dir PathGuard (EvalSymlinks)    │
                        │  - 64 KiB UTF-8 safe output cap                 │
                        │  - 15s sync bash -> background job_id handoff   │
                        └─────────────────────────────────────────────────┘
```

### Key Capabilities

- **Single Shared MCP URL**: Every user connects to `https://<tether-host>/mcp`. OAuth 2.1 tokens isolate each user into their own `UserHubDO`.
- **Full Gemini™ Custom Apps Compatibility**: Streamable HTTP (`/mcp`), RFC 9728 / RFC 8414 discovery, PKCE (`S256`), Dynamic Client Registration (DCR), and long `state` support (≥ 4 KiB).
- **Honest MCP Tool Annotations (Zero Spoofing)**:
  - **5 read-only tools** (`list_machines`, `read`, `glob`, `grep`, `bash_status`): `readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false`.
  - **4 mutating / execution tools** (`write`, `edit`, `bash`, `bash_cancel`): always `readOnlyHint: false, destructiveHint: true` with explicit `path`/`command`/`job_id` and `reason` arguments.
- **15-Second Bash Handoff**: `bash` waits up to 15s synchronously to fit within HTTP timeouts; long-running commands automatically promote to a background job returning a `job_id` for `bash_status` and `bash_cancel`.
- **Near-Zero Idle Cost**: Durable Object WebSocket Hibernation with `setWebSocketAutoResponse("ping", "pong")` keeps machine connections alive without waking the DO during idle heartbeats.

---

## Security & Privacy Architecture

1. **Zero Content Persistence (In-Memory Relay Only)**:
   Tool arguments, file contents, diffs, shell commands, and stdout/stderr are streamed strictly in memory over TLS. They are **never persisted** to D1, KV, R2, Durable Object storage, or Worker logs. Only metadata-only structured events (`call_id`, `device_id`, `machine_name`, `tool`, `status`, `error_code`, `duration_ms`, `truncated`) are emitted for runtime diagnostics.
2. **Multi-Root `--dir` PathGuard**:
   Every authorized `--dir` workspace is canonicalized via `filepath.EvalSymlinks` at startup and enforced independently on every file operation and `bash` working directory—blocking `..` traversal, prefix confusion (`/tmp/a` vs `/tmp/ab`), and symlink/dangling-symlink escapes. Pass `--dir /` explicitly only if you intentionally want full-filesystem access.
3. **BYOK Gemini™ 3-State AI Reviewer + Out-of-Band Web Approvals**:
   - Optionally enable a defense-in-depth BYOK Gemini™ API reviewer in **Console → Settings** (API key encrypted at rest via AES-256-GCM with HKDF-SHA256 and per-user AAD).
   - Every mutating/execution call is classified into **`allow`**, **`ask`**, or **`deny`**.
   - Uncertain (`ask`) calls wait briefly (~12s) for instant approval or hand off a one-time `/approvals/<id>` Web approval page (with ephemeral 5-minute TTL summaries purged immediately upon decision/expiry and optional 30-minute session allow rules for similar `ask` actions).
   - *Compliance note:* Under Google's Unpaid Services (free tier) terms, submitted data may be used for model training and human review—do not use a free-tier key on sensitive/confidential repositories; prefer a Paid Services key.
4. **64 KiB Output Cap & Instant Revocation**:
   Tool outputs are UTF-8 safely capped at 64 KiB on the agent. Per-device tokens are stored only as SHA-256 hashes in D1; revoking a machine in the dashboard immediately closes its active WebSocket.
5. **Self-Service Data Export & Account Deletion**:
   Export your redacted cloud metadata as JSON or permanently delete your account (atomically purging D1, DO state, active sockets, and OAuth grants) anytime from **Console → Settings**.

---

## Self-Hosting & Local Development

### Prerequisites

- **Node.js** 22+ & **npm**
- **Go** 1.25+
- **Cloudflare account** with Workers, D1, Workers KV, and Durable Objects (SQLite) enabled

### Run Full Checks Locally

```sh
make worker-install
make check
```

### Local Development (Gateway + Agent)

1. Copy `worker/.dev.vars.example` to `worker/.dev.vars` (never commit):
   ```ini
   GOOGLE_CLIENT_ID=...
   GOOGLE_CLIENT_SECRET=...
   GITHUB_CLIENT_ID=...
   GITHUB_CLIENT_SECRET=...
   SESSION_SECRET=<64-hex-char-random-secret>
   ```
2. Apply local D1 migrations and start the Worker dev server:
   ```sh
   cd worker
   npx wrangler d1 migrations apply tether-db --local
   npm run dev
   ```
3. Attach your local Agent:
   ```sh
   ./agent/bin/tether login --gateway http://127.0.0.1:8787
   ./agent/bin/tether up --name local-dev --dir /path/to/sandbox
   ```

### Deploy Your Own Cloudflare Workers Instance

1. Create a D1 database (`tether-db`) and KV namespace (`OAUTH_KV`), and update the resource IDs and custom domain/route in `worker/wrangler.jsonc`.
2. Apply remote D1 migrations:
   ```sh
   cd worker
   npx wrangler d1 migrations apply tether-db --remote
   ```
3. Configure production secrets via `wrangler secret put`:
   ```sh
   npx wrangler secret put SESSION_SECRET
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   npx wrangler secret put GITHUB_CLIENT_ID
   npx wrangler secret put GITHUB_CLIENT_SECRET
   ```
   Register OAuth callback URLs on Google (`https://<your-host>/oauth/callback/google`) and/or GitHub (`https://<your-host>/oauth/callback/github`).
4. Deploy:
   ```sh
   npm run deploy
   ```

---

## Repository Structure

```text
tether/
├── README.md                    # English documentation
├── README.zh-CN.md              # 简体中文文档
├── LICENSE                      # MIT License
├── Makefile                     # Monorepo build, typecheck, and test targets
├── .github/workflows/
│   └── release.yml              # Automated multi-platform Go release workflow
├── scripts/
│   ├── install.sh               # One-click macOS & Linux installer with SHA-256 verification
│   └── e2e-local.sh             # Local full-stack E2E verification script
├── docs/
│   ├── ARCHITECTURE.md          # System design, OAuth 2.1, DO Hibernation, security model
│   └── PROTOCOL.md              # Normative MCP schemas, WSS frames, APIs, SQL schemas
├── worker/                      # Cloudflare Workers TypeScript gateway & UserHubDO
│   ├── migrations/0001_init.sql # D1 schema (users, device_codes, devices)
│   ├── src/                     # OAuth 2.1, MCP router, UserHubDO, AI reviewer, Web UI (/releases, /dashboard)
│   ├── test/                    # Vitest suite inside Cloudflare Workers runtime
│   └── wrangler.jsonc
└── agent/                       # Go single-binary local agent CLI (`github.com/wrfly/tether/agent`)
    ├── cmd/tether/              # CLI (`login`, `up`, `service`, `version`)
    └── internal/
        ├── protocol/            # Wire types & constants (1:1 aligned with worker/src/protocol.ts)
        ├── tools/               # Local file/search/shell tools & multi-root --dir PathGuard
        ├── client/              # Outbound WSS client, ping/pong heartbeat & backoff reconnect
        ├── config/              # Local 0600 credential & gateway configuration
        └── service/             # launchd (macOS) & systemd --user (Linux) installers
```

---

## License & Disclaimer

Released under the **[MIT License](LICENSE)**.

**Non-Affiliation & Trademark Notice:** Tether is an independent open-source project and is **not affiliated with, sponsored by, or endorsed by Google LLC**. Google and Gemini™ are trademarks of Google LLC.
