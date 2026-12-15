# Tether System Architecture

This document defines the canonical architecture of **Tether** and serves as the design reference for parallel implementation of the Cloudflare Workers gateway (`/worker`) and the Go local Agent CLI (`/agent`).

All wire formats, tool schemas, error codes, and database schemas referenced here are normatively specified in [PROTOCOL.md](./PROTOCOL.md).

---

## 1. Product Positioning & Core Decisions

| Dimension | Decision | Rationale |
| :--- | :--- | :--- |
| **Execution Model** | **BYO Machine** (Bring Your Own Machine) only; no cloud sandboxes | Zero cloud compute/container isolation cost; users work directly on their real local environment and repos. |
| **Target Client** | Works with **Gemini Custom Apps (MCP)** (`gemini.google.com` + Gemini mobile app) & MCP clients | Enables focused handling of Streamable HTTP, ≥4 KiB OAuth `state`, honest Tool Annotations, and ~30s HTTP timeouts. |
| **Approval UX** | **Honest MCP Tool Annotations** (`destructiveHint: true`) + optional **3-State BYOK AI Reviewer & Out-of-Band Web Approval** | All mutating/exec tools (`write`/`edit`/`bash`/`bash_cancel`) always declare honest destructive hints; optional BYOK Gemini API 3-state reviewer (`allow`/`ask`/`deny`) escalates uncertain calls to `/approvals/<id>`. |
| **Endpoint Topology** | **Single shared MCP URL** (`https://<host>/mcp`) + optional `machine` tool parameter | Users configure OAuth in Gemini once; adding or renaming machines requires zero Gemini changes. |
| **Cloud Runtime** | **Cloudflare Workers + Durable Objects (SQLite + WebSocket Hibernation) + D1 + KV** | Global edge TLS termination, zero ops, near-zero idle cost for long-lived WebSockets. |
| **Local Agent** | **Single static Go binary (`tether`)** | Trivial distribution across macOS, Linux, and headless servers; low memory footprint. |
| **Identity** | **Google OAuth + GitHub OAuth** upstream login | Matches Gemini users and developers; eliminates password storage/reset surface. |
| **Data Privacy** | **In-memory relay only**; no persisted tool invocation logs | Sensitive source code, secrets, shell outputs, and tool call histories never touch cloud persistent storage. |

---

## 2. High-Level Components

### 2.1 Cloudflare Workers Gateway (`/worker`)

Deployed as a single Cloudflare Worker (`tether-gateway`) with four bindings:

1. **`OAUTH_KV` (Workers KV)**:
   - Backing store for `@cloudflare/workers-oauth-provider` (DCR clients, OAuth authorization codes, access/refresh tokens, grants).
   - Short-lived upstream OAuth transaction state (mapping short `upstream_state` tokens to full Gemini `AuthRequest` payloads that may contain ≥4 KiB `state` strings).
   - Short-lived web session cookies for `/device` and `/` (`/dashboard`) (or HMAC-signed stateless cookies + KV revocation; see Section 4.4).
2. **`DB` (Cloudflare D1)**:
   - `users`: Canonical user accounts linked to Google/GitHub subjects (`user_id` = UUIDv4).
   - `device_codes`: Ephemeral RFC 8628-style Device Flow authorization codes (`tether login`).
   - `devices`: Registered machines and the `token_hash -> (device_id, user_id)` lookup index used to authenticate outbound Agent WebSocket upgrades.
3. **`USER_HUB` (Durable Object Namespace — `UserHubDO`, SQLite-backed)**:
   - Deterministic per-user coordination atom: `env.USER_HUB.getByName(userId)`.
   - Hosts all active Agent WebSocket connections for that user using the **WebSocket Hibernation API**.
   - Routes MCP tool calls from `/mcp` to the target machine's WebSocket and correlates `call_id` responses.
   - Answers `list_machines` directly from its live WebSocket set + SQLite `machines` table without waking idle Agents.
   - Stores per-user machine state (`machines`) and per-user approval/reviewer settings (`user_settings` with AES-256-GCM encrypted BYOK Gemini API key) in DO SQLite; does not persist tool invocation logs.
4. **Secrets & Vars**:
   - Secrets (`wrangler secret put`): `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `SESSION_SECRET`.
   - Non-secret `vars`: `GATEWAY_PUBLIC_URL` (optional override; falls back to request origin).

### 2.2 Local Agent CLI (`/agent`)

Single Go binary (`github.com/wrfly/tether/agent`) with four subcommands:

- `tether login [--gateway URL] [--name NAME]`: Runs Device Flow (`POST /api/device/code` → prints `verification_uri_complete` & `user_code` → polls `POST /api/device/token`) and writes per-machine credentials to `~/.config/tether/config.json` (`0600` permissions).
- `tether up [--name NAME] [--dir [ALIAS=]PATH]... [--gateway URL]`: Connects outbound WSS to `/agent/connect`, completes `hello` (reporting `root_dir` + `workspaces`) / `hello_ack`, sends plain-text `"ping"` every 30s, executes incoming `tool_call` frames strictly within the configured `--dir` roots (`MultiPathGuard`), and reconnects on drop with exponential backoff + jitter.
- `tether service install [--dir [ALIAS=]PATH]... | uninstall | status`: Generates and manages a user-level background service (`~/Library/LaunchAgents/io.tether.agent.plist` on macOS via `launchd`, `~/.config/systemd/user/tether.service` on Linux via `systemd --user`).
- `tether version`: Prints binary version, protocol version, OS/arch, and Go runtime version.

---

## 3. Multi-Tenant Routing & Data Flow

### 3.1 MCP Tool Call Path (Gemini → Local Machine → Gemini)

```text
Gemini                Gateway Worker              UserHubDO (userId)              Local Agent
  │                         │                             │                             │
  │ POST /mcp (JSON-RPC)    │                             │                             │
  │ Authorization: Bearer   │                             │                             │
  ├────────────────────────►│                             │                             │
  │                         │ 1. OAuthProvider verifies   │                             │
  │                         │    access token -> ctx.props│                             │
  │                         │    { userId, email, ... }   │                             │
  │                         │ 2. Parse Streamable HTTP    │                             │
  │                         │    MCP request              │                             │
  │                         │ 3. RPC stub = getByName(uid)│                             │
  │                         ├────────────────────────────►│                             │
  │                         │    invokeTool(req)          │ 4. If list_machines:        │
  │                         │                             │    reply from DO directly   │
  │                         │                             │ 5. Resolve target machine   │
  │                         │                             │    (explicit / default /    │
  │                         │                             │     sole online)            │
  │                         │                             │ 6. Send WSS tool_call       │
  │                         │                             ├────────────────────────────►│
  │                         │                             │                             │ 7. Validate --dir
  │                         │                             │                             │    Execute tool
  │                         │                             │                             │    Truncate <= 64KiB
  │                         │                             │ 8. Send WSS tool_result     │
  │                         │                             │◄────────────────────────────┤
  │                         │                             │ 9. Emit metadata-only       │
  │                         │                             │    logEvent (Workers Logs)  │
  │                         │ 10. Return ToolCallResult   │                             │
  │                         │◄────────────────────────────┤                             │
  │ 11. HTTP 200 JSON-RPC   │                             │                             │
  │◄────────────────────────┤                             │                             │
```

### 3.2 Machine Resolution Algorithm (Inside `UserHubDO`)

For all 7 machine-bound tools (`read`, `glob`, `grep`, `write`, `edit`, `bash`, `bash_status`):

1. Collect currently connected WebSockets via `this.ctx.getWebSockets()`. Each socket has a deserialized attachment `{ deviceId, name, ... }`.
2. If `machine` parameter is provided:
   - Match by exact `device_id` first, then case-insensitive exact `name` against the user's registered machines.
   - If no registered machine matches → `MACHINE_NOT_FOUND`.
   - If matched machine has no active WebSocket → `MACHINE_OFFLINE`.
3. If `machine` parameter is omitted:
   - Look for the machine marked `is_default = 1` in DO SQLite `machines`.
   - If the default machine is online → route to it.
   - If the default machine is offline (or none is marked default):
     - If **exactly 1** machine is currently online → route to that sole online machine.
     - If **0** machines are online → `NO_MACHINES_ONLINE`.
     - If **>1** machines are online → `AMBIGUOUS_MACHINE` (error message lists online machine names so Gemini can select one or call `list_machines`).

### 3.3 Streamable HTTP Transport Notes

- Endpoint: `/mcp` supporting `POST /mcp` (JSON-RPC requests/notifications), `GET /mcp` (returns `405 Method Not Allowed` unless SSE streaming is explicitly enabled later; stateless JSON responses over `POST /mcp` are fully compliant with MCP Streamable HTTP 2025-03-26 and avoid holding long-lived Worker HTTP streams).
- `DELETE /mcp`: Returns `204 No Content` (stateless session cleanup acknowledgment).
- Response `Content-Type`: `application/json` for single JSON-RPC responses (no legacy `/sse` endpoint).
- Tool execution timeout budget:
  - Agent `bash` sync wait default: **15,000 ms** (max **20,000 ms**).
  - `UserHubDO` per-call relay timeout: **25,000 ms** (buffer above Agent's 20s max sync wait, safely below Gemini's ~30s HTTP timeout).
  - On `UserHubDO` timeout, DO sends `tool_cancel` with `call_id` to Agent, logs `status: 'timeout'`, and returns `TOOL_TIMEOUT` to Gemini.

---

## 4. Authentication & OAuth 2.1 Architecture

### 4.1 MCP OAuth 2.1 (`@cloudflare/workers-oauth-provider`)

The Worker wraps its root handler in `new OAuthProvider<Env>({ ... })`:

- `apiRoute: "/mcp"`
- `apiHandler`: MCP Streamable HTTP handler (receives verified user identity via `ctx.props`: `{ userId, email, name, provider }`).
- `defaultHandler`: Control plane & UI handler (`/authorize`, `/auth/google/*`, `/auth/github/*`, `/oauth/login/{google|github}`, `/oauth/callback/{google|github}`, `/agent/connect`, `/api/device/*`, `/device`, `/device/decision`, `/`, `/dashboard`, `/dashboard/guide`, `/dashboard/settings`, `/api/devices/*`, `/api/settings*`, `/health`).
- `authorizeEndpoint: "/authorize"`
- `tokenEndpoint: "/oauth/token"`
- `clientRegistrationEndpoint: "/oauth/register"` (Dynamic Client Registration, RFC 7591)
- `scopesSupported: ["mcp:tools"]`
- Automatic discovery endpoints served by `OAuthProvider`:
  - `GET /.well-known/oauth-protected-resource` (RFC 9728)
  - `GET /.well-known/oauth-protected-resource/mcp` (RFC 9728 path-specific)
  - `GET /.well-known/oauth-authorization-server` (RFC 8414)
- PKCE (`code_challenge_method=S256`) enforced per OAuth 2.1; refresh tokens enabled so Gemini sessions stay linked without frequent re-login.

### 4.2 Supporting Gemini's ≥ 4 KiB `state` Parameter

Gemini's OAuth client frequently transmits `state` parameters larger than 2 KiB (up to 4 KiB+ of encrypted client context), whereas upstream IdPs (Google/GitHub) or naive query-string pass-throughs can reject or truncate oversized `state` values.

Tether avoids any loss or rejection via **indirection through `OAUTH_KV`**:

1. `GET /authorize` parses the incoming request via `env.OAUTH_PROVIDER.parseAuthRequest(request)`.
   - Validation allows `state` up to **8,192 bytes** (comfortably exceeding the ≥ 4 KiB requirement).
   - If the user's browser already has a valid Tether web session cookie, `/authorize` renders the OAuth consent page directly (preserving the pending `AuthRequest` in `OAUTH_KV` under a 32-byte random `txn_id`, TTL 10 min).
2. If the user is not yet logged into Tether, `/authorize` displays "Continue with Google" / "Continue with GitHub" buttons carrying only the short `txn_id`.
3. When redirecting to Google or GitHub, Tether sends `state = txn_id` (64 hex chars — tiny and opaque).
4. On `/oauth/callback/{google|github}` (also accepting `/auth/{google|github}/callback`), Tether verifies `state === txn_id` (plus CSRF cookie binding via `crypto.subtle.timingSafeEqual`), exchanges the upstream code for user profile, upserts the user in D1 `users`, establishes the web session cookie, loads the original `AuthRequest` (with the full ≥ 4 KiB Gemini `state`) from `OAUTH_KV`, and redirects back to the consent confirmation / `env.OAUTH_PROVIDER.completeAuthorization(...)`.
5. `completeAuthorization` redirects back to Gemini's `redirect_uri` with the exact untouched original `state`.

### 4.3 CLI Device Flow (`tether login`)

Uses an RFC 8628-inspired flow so headless servers and terminals never paste secrets into CLI flags:

1. `tether login` calls `POST /api/device/code` with `{ device_name, os, arch, agent_version }`.
2. Worker generates:
   - `device_code`: 32 random bytes (base64url); only `SHA-256(device_code)` is stored in D1 `device_codes`.
   - `user_code`: 8 uppercase unambiguous characters formatted `XXXX-XXXX` (charset `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, avoiding `0/O/1/I`).
   - TTL: 600 seconds; poll interval: 5 seconds.
3. User opens `verification_uri_complete` (`https://<host>/device?code=XXXX-XXXX`), logs in with Google/GitHub if needed, confirms machine name, and clicks **Approve**.
4. Worker updates `device_codes` row to `status = 'approved'`, `user_id = <uid>`, `approved_device_name = <name>`.
5. On the next poll (`POST /api/device/token`), the Worker atomically transitions `device_codes` from `approved` → `consumed` (`UPDATE ... WHERE device_code_hash = ? AND status = 'approved' AND expires_at > ? RETURNING ...`), **generates the fresh 32-byte `device_token` (`tth_<hex>`) right then**, inserts `SHA-256(device_token)` into D1 `devices`, and returns the plaintext `device_token` exactly once in the HTTPS response.
   - Because the token is generated at redemption time, **the plaintext `device_token` is never written to D1 or KV**.

### 4.4 Web Session Cookies & CSRF

- Web dashboard (`/`, `/dashboard`, `/dashboard/guide`, `/dashboard/settings`, `/device`, `/api/devices/*`, `/api/settings*`) uses an `HttpOnly; Secure; SameSite=Lax` cookie signed with HMAC-SHA256 (`SESSION_SECRET`) containing `{ userId, exp, sid }`.
- State-changing browser requests (`POST /device`, `POST /device/decision`, `PATCH /api/devices/:id`, `DELETE /api/devices/:id`) verify `Origin` matches the Worker origin and check a double-submit / synchronizer CSRF token.

---

## 5. `UserHubDO` WebSocket Hibernation Lifecycle

`UserHubDO` extends `DurableObject<Env>` and is configured with `new_sqlite_classes: ["UserHubDO"]` in `wrangler.jsonc`.

### 5.1 Constructor & Hibernation Setup

```typescript
export class UserHubDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // 1. Auto-respond to plain-text "ping" with "pong" at the edge WITHOUT waking the DO
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair("ping", "pong")
    );
    // 2. Initialize SQLite schema once via blockConcurrencyWhile
    ctx.blockConcurrencyWhile(async () => {
      this.initSchema();
    });
  }
}
```

### 5.2 State Across Hibernation

Because Cloudflare evicts an idle DO from memory while keeping WebSockets open:

- **Never rely on in-memory `Map<string, WebSocket>` as the source of truth.** Always discover live sockets via `this.ctx.getWebSockets(deviceId)` or `this.ctx.getWebSockets()`.
- **Per-socket metadata survives hibernation via `ws.serializeAttachment(meta)` / `ws.deserializeAttachment()`**:
  ```typescript
  interface SocketAttachment {
    deviceId: string;
    name: string;
    os: string;
    arch: string;
    rootDir: string;
    workspaces?: Array<{ name: string; path: string }>;
    agentVersion: string;
    connectedAt: string;
  }
  ```
- **In-flight tool calls** (`pendingCalls: Map<string, PendingCall>`) exist **only during an active RPC request** (`invokeTool` awaits the Promise). While an RPC call is awaiting a response, the DO stays awake and does not hibernate. Once `tool_result` arrives (or timeout fires), the Promise resolves, `pendingCalls` empties, and the DO can hibernate again.

### 5.3 Duplicate Connection Superseding

If the same `device_id` reconnects while an older stale WebSocket is still attached (e.g., after a laptop sleep/wake before TCP RST arrives):
1. `UserHubDO` looks up existing sockets tagged with `deviceId` via `this.ctx.getWebSockets(deviceId)`.
2. Sends `{ type: "error", code: "SESSION_SUPERSEDED", message: "Replaced by newer connection", fatal: false }` and closes old sockets with WebSocket close code `4002`.
3. Accepts the new socket with `this.ctx.acceptWebSocket(server, [deviceId])`.

### 5.4 Disconnect & Revocation Cleanup

- `webSocketClose(ws, code, reason, wasClean)` and `webSocketError(ws, error)`:
  - Read `attachment = ws.deserializeAttachment()`.
  - Fail any `pendingCalls` belonging to that `deviceId` immediately with `MACHINE_OFFLINE` (do not wait for the 25s timeout).
  - If no newer replacement socket exists for `deviceId`, update DO SQLite `machines SET online = 0, last_seen_at = ? WHERE device_id = ?`.
- Device revocation (`revokeDevice(deviceId)` RPC called from `/api/devices/:id`):
  - Close every socket returned by `this.ctx.getWebSockets(deviceId)` with code `4001` (`DEVICE_REVOKED`).
  - Delete or mark offline in DO SQLite `machines`.

---

## 6. Security & Privacy Model

### 6.1 Threat Model & Defenses

| Threat | Mitigation |
| :--- | :--- |
| **Prompt Injection forcing silent destructive action** | All mutating/execution tools (`write`, `edit`, `bash`, `bash_cancel`) ALWAYS declare honest `readOnlyHint: false, destructiveHint: true` annotations (never spoofed) and require a visible `reason` + explicit target arguments. Additionally, the optional BYOK 3-state Gemini AI Auto-Reviewer (`worker/src/reviewer.ts`) isolates untrusted tool arguments in `<untrusted_tool_call>` blocks, blocks `deny` verdicts outright, and escalates uncertain (`ask`) calls to out-of-band authenticated Web approval (`/approvals/<id>`, bound to exact `device_id + tool + canonicalExecArgsHash`) that prompt injection cannot forge. |
| **Stored BYOK Gemini API key exposure** | User-provided Gemini API keys are encrypted before SQLite storage with AES-256-GCM (256-bit key derived from `SESSION_SECRET` via HKDF-SHA256, fresh 96-bit IV per save, AAD bound to the per-user DO ID), never echoed in API responses or HTML, sent strictly via the `x-goog-api-key` header (never URL query), and redacted from error diagnostics. |
| **Path traversal / symlink escape outside `--dir`** | Agent resolves every `--dir` workspace root at startup via `filepath.EvalSymlinks` into an independent `PathGuard` inside `MultiPathGuard`. Every target path (via `workspace`, `<workspace>/<subpath>`, default root, or absolute path) is canonicalized with `EvalSymlinks` (walking up to the nearest existing ancestor and following dangling symlinks for `write`) and verified with `filepath.Rel(root, target)` ensuring no `..` prefix or sibling-prefix confusion (e.g., `/tmp/a` vs `/tmp/ab`). |
| **Cloud data breach exposing user code / shell output** | Cloud gateway performs in-memory relay only and persists zero tool invocation logs. Worker logs are structured JSON containing operational metadata only (never tool arguments, paths, file contents, or results). |
| **Stolen or leaked device token** | Per-machine 256-bit random tokens; D1 stores only `SHA-256` hash (`crypto.subtle.digest`); constant-time comparisons for secrets; instant per-device revocation closes active WSS immediately. |
| **Memory exhaustion / Context flooding** | Agent enforces `65536`-byte UTF-8-safe output truncation on every tool and a `1 MiB` max write payload; Gateway validates frame sizes before parsing. |
| **Zombie / runaway shell processes** | Agent starts `bash` commands in their own process group (`Setpgid: true` on Unix), enforces `max_runtime_sec` (default 300s, max 1800s), kills the entire process group (`-pgid`) on cancel/timeout/shutdown, and caps concurrent background jobs (default 16). |
| **Cross-tenant data leakage** | Zero module-level mutable request state in Workers; every `/mcp` request derives `userId` exclusively from verified OAuth grant props (`ctx.props.userId`); every `/agent/connect` upgrade derives `userId` exclusively from D1 `devices.token_hash`; `UserHubDO` instances are strictly isolated per `userId`. |

### 6.2 Observability

`wrangler.jsonc` enables Workers Logs (`observability.enabled = true`, `logs.enabled = true`) and Traces (`traces.enabled = true`). All logs emitted by `/worker` MUST be structured JSON (`console.log(JSON.stringify({...}))`) and MUST NEVER include `args`, `content`, `stdout`, `stderr`, `device_token`, `access_token`, or cookies.
