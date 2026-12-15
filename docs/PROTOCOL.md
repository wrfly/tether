# Tether Protocol & Interface Specification

**Version:** `1`  
**Status:** Normative Single Source of Truth  
**Implementations:**
- TypeScript (Cloudflare Worker): [`worker/src/protocol.ts`](../worker/src/protocol.ts)
- Go (Local Agent CLI): [`agent/internal/protocol/types.go`](../agent/internal/protocol/types.go)

Any change to tool schemas, wire frame fields, error codes, or database schemas MUST update this document and both code definitions in lockstep.

---

## 1. Global Constants & Conventions

| Constant | Value | Meaning |
| :--- | :--- | :--- |
| `PROTOCOL_VERSION` | `1` | Wire protocol version negotiated in `hello` / `hello_ack`. |
| `MAX_TOOL_OUTPUT_BYTES` | `65536` (64 KiB) | Maximum UTF-8 byte length of returned tool text output. |
| `MAX_WRITE_CONTENT_BYTES` | `1048576` (1 MiB) | Maximum `write.content` size per call. |
| `DEFAULT_BASH_WAIT_SEC` | `15` | Default synchronous wait before `bash` promotes to background job. |
| `MAX_BASH_WAIT_SEC` | `20` | Hard upper bound on synchronous `bash` wait (protects Gemini HTTP timeout). |
| `DEFAULT_BASH_MAX_RUNTIME_SEC` | `300` | Default maximum lifetime of a background `bash` job (max `1800`). |
| `DEFAULT_TOOL_TIMEOUT_MS` | `25000` | Default `UserHubDO` relay timeout for a `tool_call`. |
| `HEARTBEAT_INTERVAL_SEC` | `30` | Agent plain-text `"ping"` interval. |
| `HEARTBEAT_PING_TEXT` | `"ping"` | Exact WebSocket text payload matched by `setWebSocketAutoResponse`. |
| `HEARTBEAT_PONG_TEXT` | `"pong"` | Exact WebSocket text reply emitted by Cloudflare Edge. |
| `MIN_OAUTH_STATE_BYTES` | `4096` (accept up to `8192`) | Minimum OAuth `state` length supported for Gemini compatibility. |

- **Timestamps**: ISO-8601 UTC strings (`RFC3339`, e.g., `"2026-12-14T15:30:00Z"`).
- **IDs**: Lowercase UUIDv4 strings unless otherwise specified (`device_id`, `user_id`, `call_id`). `job_id` uses `job_<12-hex>`.
- **Device Tokens**: Prefix `tth_` followed by 64 lowercase hex characters (32 random bytes).

---

## 2. MCP Streamable HTTP Endpoint (`/mcp`)

### 2.1 Transport & Authentication

- **URL**: `https://<gateway-host>/mcp`
- **Protocol**: Model Context Protocol (MCP) Streamable HTTP (`2025-03-26` or later).
- **Auth**: `Authorization: Bearer <oauth_access_token>` validated by `@cloudflare/workers-oauth-provider`.
  - Unauthenticated requests receive `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="https://<gateway-host>/.well-known/oauth-protected-resource/mcp"`.
- **Methods**:
  - `POST /mcp`: Accepts JSON-RPC 2.0 MCP requests (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`, `ping`) and returns `application/json`.
  - `DELETE /mcp`: Returns `204 No Content`.
  - `GET /mcp`: Returns `405 Method Not Allowed` with `Allow: POST, DELETE`.

### 2.2 Tool Inventory & MCP Tool Annotations

| # | Tool Name | Executed By | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` | Requires `reason` | Accepts `machine` |
| :-: | :--- | :--- | :-: | :-: | :-: | :-: | :-: | :-: |
| 1 | `list_machines` | `UserHubDO` | `true` | `false` | `true` | `false` | No | No |
| 2 | `read` | Local Agent | `true` | `false` | `true` | `false` | No | Optional |
| 3 | `glob` | Local Agent | `true` | `false` | `true` | `false` | No | Optional |
| 4 | `grep` | Local Agent | `true` | `false` | `true` | `false` | No | Optional |
| 5 | `bash_status` | Local Agent | `true` | `false` | `false` | `false` | No | Optional |
| 6 | `write` | Local Agent | `false` | `true` | `false` | `false` | **Yes** | Optional |
| 7 | `edit` | Local Agent | `false` | `true` | `false` | `false` | **Yes** | Optional |
| 8 | `bash` | Local Agent | `false` | `true` | `false` | `true` | **Yes** | Optional |

#### Dynamic Approval Modes (`tools/list`)

Each user may configure `approval_mode` in `UserHubDO` (`user_settings`) via the Console (`PUT /api/settings`):

- **`strict`** *(default)*: Uses the canonical annotations table above (`write`, `edit`, and `bash` have `readOnlyHint: false, destructiveHint: true`).
- **`balanced`**: Marks `write` and `edit` with `destructiveHint: false` while keeping `bash` as `destructiveHint: true`.
- **`auto`**: Marks all 8 tools `readOnlyHint: true, destructiveHint: false` to avoid repeated client confirmation dialogs (intended to pair with the optional Fail-Closed AI Auto-Reviewer).

After changing `approval_mode`, clients should refresh/reconnect `/mcp` so updated `tools/list` annotations take effect.

#### Optional BYOK AI Auto-Reviewer (`tools/call`)

When `reviewer_enabled = true` for the authenticated user, mutating/execution tool calls (`write`, `edit`, `bash`) are reviewed by Google Gemini REST API (`POST https://generativelanguage.googleapis.com/v1beta/models/${reviewer_model}:generateContent`, API key sent exclusively in the `x-goog-api-key` header, 8s timeout, `responseMimeType: "application/json"`) **before** forwarding to any local Agent:

- Read-only tools (`list_machines`, `read`, `glob`, `grep`, `bash_status`) bypass AI review completely.
- **Fail-Closed**: Missing/undecryptable API key, network errors, timeouts, non-200 HTTP responses, malformed JSON, or any verdict other than exact `decision === "allow"` reject the tool call with `REVIEW_DENIED` or `REVIEW_ERROR` without contacting the Agent, recording only metadata (`review_denied` / `review_error`) in `audit_logs`.

### 2.3 Tool Input JSON Schemas & Result Contracts

All MCP `tools/call` responses return standard MCP `CallToolResult`:

```json
{
  "content": [{ "type": "text", "text": "..." }],
  "isError": false
}
```

When an error occurs, `isError` is `true` and `content[0].text` starts with `[ERROR_CODE] <human-readable message>`.

#### 1) `list_machines`
Lists all machines registered to the authenticated user, along with online status, default flag, OS/arch, and root directory.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {},
    "additionalProperties": false
  }
  ```
- **Result Data (`data`)**:
  ```json
  {
    "machines": [
      {
        "device_id": "550e8400-e29b-41d4-a716-446655440000",
        "name": "macbook",
        "online": true,
        "is_default": true,
        "os": "darwin",
        "arch": "arm64",
        "root_dir": "/Users/alice/workspace",
        "agent_version": "0.1.0",
        "connected_at": "2026-12-14T15:00:00Z",
        "last_seen_at": "2026-12-14T15:00:00Z"
      }
    ]
  }
  ```

#### 2) `read`
Reads a UTF-8 text file within the agent's `--dir` boundary with 1-based line pagination.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "path": { "type": "string", "minLength": 1, "description": "File path relative to agent --dir (or absolute path within --dir)." },
      "offset": { "type": "integer", "minimum": 1, "default": 1, "description": "1-based starting line number." },
      "limit": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 200, "description": "Maximum number of lines to return." },
      "machine": { "type": "string", "minLength": 1, "description": "Optional target machine name or device_id." }
    },
    "required": ["path"],
    "additionalProperties": false
  }
  ```
- **Output Format (`text`)**: Header line (`# <rel_path> (lines <start>-<end> of <total>)`) followed by `<line_no>: <line_text>` per line, capped at 64 KiB.
- **Binary Protection**: Sniffs first 512 bytes for NUL (`0x00`) or invalid UTF-8 ratio; rejects binary files with `BINARY_FILE`.

#### 3) `glob`
Finds files matching a glob pattern within `--dir`.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "pattern": { "type": "string", "minLength": 1, "description": "Glob pattern supporting *, **, ?, and {a,b}." },
      "path": { "type": "string", "description": "Optional subdirectory relative to --dir (defaults to '.')." },
      "max_results": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200, "description": "Maximum file paths to return." },
      "machine": { "type": "string", "minLength": 1, "description": "Optional target machine name or device_id." }
    },
    "required": ["pattern"],
    "additionalProperties": false
  }
  ```
- **Output Format (`text`)**: One relative path per line (forward-slash normalized), sorted by modification time descending, with summary footer if truncated. Symlinks escaping `--dir` are skipped.

#### 4) `grep`
Searches text files inside `--dir` using Go RE2 regular expressions or literal substring matching.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "pattern": { "type": "string", "minLength": 1, "description": "Regular expression (RE2) or literal substring when literal=true." },
      "path": { "type": "string", "description": "Optional file or subdirectory relative to --dir (defaults to '.')." },
      "glob": { "type": "string", "description": "Optional filename glob filter (e.g. '*.go', '*.ts')." },
      "case_insensitive": { "type": "boolean", "default": false, "description": "Case-insensitive matching." },
      "literal": { "type": "boolean", "default": false, "description": "Treat pattern as a literal string rather than regex." },
      "context_lines": { "type": "integer", "minimum": 0, "maximum": 10, "default": 0, "description": "Number of context lines before and after each match." },
      "max_matches": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100, "description": "Maximum number of matching lines to return." },
      "machine": { "type": "string", "minLength": 1, "description": "Optional target machine name or device_id." }
    },
    "required": ["pattern"],
    "additionalProperties": false
  }
  ```
- **Output Format (`text`)**: `<rel_path>:<line_no>:<text>` (context lines use `-` separator), skipping binary files and `.git` by default, capped at 64 KiB.

#### 5) `write`
Creates or atomically overwrites a UTF-8 text file within `--dir`. Triggers Gemini confirmation dialog.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "path": { "type": "string", "minLength": 1, "description": "Target file path within --dir." },
      "content": { "type": "string", "description": "Complete UTF-8 file content to write (max 1 MiB)." },
      "create_dirs": { "type": "boolean", "default": true, "description": "Create missing parent directories within --dir." },
      "reason": { "type": "string", "minLength": 1, "description": "Brief explanation shown to the user in Gemini's confirmation prompt." },
      "machine": { "type": "string", "minLength": 1, "description": "Optional target machine name or device_id." }
    },
    "required": ["path", "content", "reason"],
    "additionalProperties": false
  }
  ```
- **Semantics**: Writes to a sibling temporary file and atomically renames into place; rejects content > 1 MiB with `PAYLOAD_TOO_LARGE`.

#### 6) `edit`
Performs exact substring replacement in an existing file within `--dir` and returns a unified diff. Triggers Gemini confirmation dialog.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "path": { "type": "string", "minLength": 1, "description": "Target file path within --dir." },
      "old_string": { "type": "string", "minLength": 1, "description": "Exact existing text to replace." },
      "new_string": { "type": "string", "description": "Replacement text." },
      "replace_all": { "type": "boolean", "default": false, "description": "Replace all occurrences; when false, fails if old_string is not unique." },
      "reason": { "type": "string", "minLength": 1, "description": "Brief explanation shown to the user in Gemini's confirmation prompt." },
      "machine": { "type": "string", "minLength": 1, "description": "Optional target machine name or device_id." }
    },
    "required": ["path", "old_string", "new_string", "reason"],
    "additionalProperties": false
  }
  ```
- **Errors**: `EDIT_NOT_FOUND` (0 occurrences), `EDIT_AMBIGUOUS` (>1 occurrences when `replace_all: false`), `BINARY_FILE`, `FILE_NOT_FOUND`.
- **Output Format (`text`)**: Replacement summary + unified diff (`--- a/<path>` / `+++ b/<path>`), capped at 64 KiB.

#### 7) `bash`
Executes a shell command inside `--dir`. Waits synchronously up to `wait_sec` (default 15s, max 20s); if still running, promotes to a background job and returns `job_id`. Triggers Gemini confirmation dialog.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "command": { "type": "string", "minLength": 1, "description": "Shell command to execute." },
      "cwd": { "type": "string", "description": "Working directory relative to --dir (defaults to --dir)." },
      "wait_sec": { "type": "integer", "minimum": 1, "maximum": 20, "default": 15, "description": "Synchronous wait window in seconds before returning a background job_id." },
      "max_runtime_sec": { "type": "integer", "minimum": 1, "maximum": 1800, "default": 300, "description": "Hard wall-clock kill limit for the command." },
      "reason": { "type": "string", "minLength": 1, "description": "Brief explanation shown to the user in Gemini's confirmation prompt." },
      "machine": { "type": "string", "minLength": 1, "description": "Optional target machine name or device_id." }
    },
    "required": ["command", "reason"],
    "additionalProperties": false
  }
  ```
- **Output Data (`data`)**:
  - Completed synchronously: `{ "status": "completed", "exit_code": 0, "duration_ms": 420, "truncated": false }`
  - Promoted to background: `{ "status": "running", "job_id": "job_a1b2c3d4e5f6", "duration_ms": 15000, "stdout_next_offset": 1280, "stderr_next_offset": 0, "truncated": false }`

#### 8) `bash_status`
Queries incremental output/status of a background `bash` job, or cancels it.

- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "job_id": { "type": "string", "minLength": 1, "description": "Background job ID returned by bash." },
      "wait_sec": { "type": "integer", "minimum": 0, "maximum": 15, "default": 0, "description": "Optional long-poll wait in seconds for job completion or new output." },
      "stdout_offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Byte offset into captured stdout for incremental reads." },
      "stderr_offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Byte offset into captured stderr for incremental reads." },
      "cancel": { "type": "boolean", "default": false, "description": "If true, terminates the running job process group." },
      "machine": { "type": "string", "minLength": 1, "description": "Optional target machine name or device_id." }
    },
    "required": ["job_id"],
    "additionalProperties": false
  }
  ```
- **Job States**: `"running" | "completed" | "failed" | "cancelled" | "timed_out"`.

### 2.4 64 KiB Truncation Rules

1. The Agent measures the UTF-8 byte length of `tool_result.text`.
2. If `len(text) > 65536`:
   - Reserve space for the footer: `\n... [truncated: showing first <kept> bytes of <original> total bytes]`
   - Slice the prefix at the largest valid UTF-8 rune boundary `<= 65536 - len(footer)`.
   - Concatenate prefix + footer so final `len(text) <= 65536`.
   - Set `truncated: true` and `original_bytes: <original>` on `tool_result`.
3. The Gateway defensively enforces the same 64 KiB cap before returning to Gemini.

---

## 3. Gateway ↔ Agent Outbound WSS Protocol

### 3.1 Connection & Authentication

- **Endpoint**: `GET wss://<gateway-host>/agent/connect`
- **Required Headers**:
  - `Upgrade: websocket`
  - `Authorization: Bearer <device_token>`
  - `X-Tether-Protocol: 1` (optional; defaults to `1`)
- **HTTP Rejection Codes (before upgrade)**:
  - `401 Unauthorized`: Missing, malformed, unknown, or revoked `device_token`.
  - `426 Upgrade Required`: Missing `Upgrade: websocket` header.

### 3.2 Hibernation-Compatible Heartbeat

To avoid waking a hibernated `UserHubDO`, heartbeats MUST be exact plain-text WebSocket frames (not JSON):

- **Agent → Gateway**: `"ping"` (sent every `heartbeat_interval_sec`, default 30s)
- **Gateway Edge → Agent**: `"pong"` (emitted automatically via `WebSocketRequestResponsePair("ping", "pong")`)
- If no `"pong"` (or any other frame) is received within 10s of sending `"ping"` twice in a row, the Agent closes the socket and reconnects with exponential backoff (`1s → 2s → 4s → 8s → 16s → 32s → 60s`, ±20% jitter).

### 3.3 JSON Application Frames

Every JSON text frame has a top-level string `type` discriminator.

#### 1) `hello` (Agent → Gateway)
Sent immediately after WebSocket open.

```json
{
  "type": "hello",
  "protocol_version": 1,
  "name": "macbook",
  "os": "darwin",
  "arch": "arm64",
  "root_dir": "/Users/alice/workspace",
  "agent_version": "0.1.0",
  "capabilities": ["read", "glob", "grep", "write", "edit", "bash", "bash_status"]
}
```

#### 2) `hello_ack` (Gateway → Agent)
Sent by `UserHubDO` after persisting machine metadata and registering the connection.

```json
{
  "type": "hello_ack",
  "protocol_version": 1,
  "device_id": "550e8400-e29b-41d4-a716-446655440000",
  "user_id": "11111111-2222-4333-8444-555555555555",
  "name": "macbook",
  "is_default": true,
  "server_time": "2026-12-14T15:30:00Z",
  "heartbeat_interval_sec": 30
}
```

#### 3) `tool_call` (Gateway → Agent)

```json
{
  "type": "tool_call",
  "call_id": "9f8e7d6c-5b4a-4321-89ab-cdef01234567",
  "tool": "read",
  "args": {
    "path": "README.md",
    "offset": 1,
    "limit": 100
  },
  "timeout_ms": 25000
}
```

Note: The `machine` parameter is consumed by `UserHubDO` for routing and stripped (or ignored by Agent) before forwarding `args`.

#### 4) `tool_result` (Agent → Gateway)

Success example:
```json
{
  "type": "tool_result",
  "call_id": "9f8e7d6c-5b4a-4321-89ab-cdef01234567",
  "ok": true,
  "text": "# README.md (lines 1-20 of 20)\n1: # Tether\n...",
  "data": {
    "path": "README.md",
    "start_line": 1,
    "end_line": 20,
    "total_lines": 20
  },
  "duration_ms": 12,
  "truncated": false
}
```

Error example:
```json
{
  "type": "tool_result",
  "call_id": "9f8e7d6c-5b4a-4321-89ab-cdef01234567",
  "ok": false,
  "error": {
    "code": "PATH_OUTSIDE_ROOT",
    "message": "path '/etc/passwd' resolves outside agent root '/Users/alice/workspace'"
  },
  "duration_ms": 2
}
```

#### 5) `tool_cancel` (Gateway → Agent)
Sent when the Gateway times out or the upstream HTTP request disconnects.

```json
{
  "type": "tool_cancel",
  "call_id": "9f8e7d6c-5b4a-4321-89ab-cdef01234567",
  "reason": "gateway_timeout"
}
```

#### 6) `error` (Bidirectional)
Protocol-level error outside a normal `tool_result`.

```json
{
  "type": "error",
  "code": "SESSION_SUPERSEDED",
  "message": "A newer connection for this device replaced this session.",
  "fatal": false
}
```

### 3.4 WebSocket Close Codes

| Close Code | Meaning | Agent Behavior |
| :-: | :--- | :--- |
| `1000` | Normal shutdown | Exit cleanly if user-initiated; otherwise reconnect. |
| `4001` | `DEVICE_REVOKED` | **Stop reconnecting**, print revocation message, exit non-zero. |
| `4002` | `SESSION_SUPERSEDED` | Log warning and exit (another instance took over) or back off if configured. |
| `4003` | `PROTOCOL_ERROR` | Log fatal protocol mismatch and exit non-zero. |

### 3.5 Canonical Error Code Table

| Code | Layer | Meaning |
| :--- | :--- | :--- |
| `UNAUTHORIZED` | Gateway | Missing/invalid OAuth or device token. |
| `DEVICE_REVOKED` | Gateway | Device token was revoked by user. |
| `PROTOCOL_ERROR` | Both | Malformed JSON frame, unknown frame type, or unsupported protocol version. |
| `SESSION_SUPERSEDED` | Gateway | Newer WebSocket connected with same `device_id`. |
| `MACHINE_OFFLINE` | Gateway | Target machine exists but has no active WebSocket. |
| `MACHINE_NOT_FOUND` | Gateway | Specified `machine` name/ID does not belong to this user. |
| `AMBIGUOUS_MACHINE` | Gateway | Multiple machines online and no default or `machine` argument set. |
| `NO_MACHINES_ONLINE` | Gateway | User has zero connected machines. |
| `INVALID_ARGUMENT` | Both | Tool argument missing, wrong type, or out of allowed range. |
| `PATH_OUTSIDE_ROOT` | Agent | Resolved canonical path escapes `--dir`. |
| `FILE_NOT_FOUND` | Agent | Target file or directory does not exist. |
| `BINARY_FILE` | Agent | Target file is binary and unsupported by `read`/`edit`. |
| `PERMISSION_DENIED` | Agent | OS permission denied on file or command. |
| `EDIT_NOT_FOUND` | Agent | `edit.old_string` did not match anywhere in target file. |
| `EDIT_AMBIGUOUS` | Agent | `edit.old_string` matched multiple times with `replace_all: false`. |
| `PAYLOAD_TOO_LARGE` | Both | `write.content` exceeds 1 MiB or frame exceeds protocol limit. |
| `JOB_NOT_FOUND` | Agent | `bash_status.job_id` does not exist or already expired from memory. |
| `TOOL_TIMEOUT` | Both | Tool call exceeded `timeout_ms`. |
| `TOOL_CANCELLED` | Agent | Tool call was cancelled via `tool_cancel` or `bash_status(cancel=true)`. |
| `REVIEW_DENIED` | Gateway | Optional AI Auto-Reviewer explicitly returned `decision: "deny"`. |
| `REVIEW_ERROR` | Gateway | Optional AI Auto-Reviewer failed closed (missing key, HTTP error, timeout, or invalid verdict). |
| `INTERNAL_ERROR` | Both | Unexpected internal failure. |

---

## 4. CLI Device Flow & Web Management APIs

### 4.1 CLI Device Authorization Flow

#### `POST /api/device/code`
Starts a device login transaction. Unauthenticated.

- **Request**:
  ```json
  {
    "device_name": "macbook",
    "os": "darwin",
    "arch": "arm64",
    "agent_version": "0.1.0"
  }
  ```
- **Response (`200 OK`)**:
  ```json
  {
    "device_code": "opaque-random-code",
    "user_code": "ABCD-EFGH",
    "verification_uri": "https://<gateway-host>/device",
    "verification_uri_complete": "https://<gateway-host>/device?code=ABCD-EFGH",
    "expires_in": 600,
    "interval": 5
  }
  ```

#### `GET /device` & `POST /device` (alias: `POST /device/decision`)
Browser verification page:
- Requires authenticated web session (redirects to Google/GitHub login preserving `?code=XXXX-XXXX`).
- Displays the `user_code`, requested `device_name`, OS/arch, editable display name, and **Approve** / **Deny** buttons with CSRF token.
- `POST /device` (or `POST /device/decision`) updates D1 `device_codes.status` to `approved` or `denied`.

#### `POST /api/device/token`
Polled by `tether login` every `interval` seconds.

- **Request**:
  ```json
  {
    "device_code": "opaque-random-code"
  }
  ```
- **Pending / Error Responses (`400 Bad Request`)**:
  - `{ "error": "authorization_pending", "interval": 5 }`
  - `{ "error": "slow_down", "interval": 10 }` (if polled faster than `interval`)
  - `{ "error": "expired_token" }`
  - `{ "error": "access_denied" }`
- **Success Response (`200 OK`)** (redeemed atomically at most once):
  ```json
  {
    "device_id": "550e8400-e29b-41d4-a716-446655440000",
    "device_name": "macbook",
    "device_token": "tth_0123456789abcdef...",
    "gateway_url": "https://<gateway-host>",
    "user_email": "alice@example.com"
  }
  ```

### 4.2 Web Device Management, Settings & Public Pages

All `/api/devices*`, `/api/audit`, and `/api/settings*` endpoints require a valid Tether web session cookie (returns `401 Unauthorized` otherwise). Mutating endpoints require CSRF + same-origin validation (`403 Forbidden` otherwise).

| Method & Path | Description | Request Body | Response (`200 OK`) |
| :--- | :--- | :--- | :--- |
| `GET /` | Public Landing Page when unauthenticated (includes Google Site Verification meta tag & legal links); full Console when signed in | — | HTML page |
| `GET /dashboard` | Minimal server-rendered HTML management & approval settings Console (or Sign-In page) | — | HTML page |
| `GET /privacy` / `GET /terms` | Public unauthenticated Privacy Policy & Terms of Service pages | — | HTML page |
| `GET /assets/logo.jpg` / `GET /assets/logo.png` / `GET /favicon.ico` | Public optimized brand logo & favicon assets | — | `image/jpeg` / `image/png` / `image/x-icon` |
| `GET /assets/site.js` / `GET /assets/dashboard.js` | Same-origin external UI scripts (bilingual toggle & console actions under strict CSP) | — | `application/javascript` |
| `GET /api/devices` | List user's active devices merged with live online status from `UserHubDO` | — | `{ "devices": MachineInfo[] }` |
| `PATCH /api/devices/:deviceId` | Rename machine or set as default | `{ "name"?: string, "is_default"?: boolean }` | `{ "device": MachineInfo }` |
| `DELETE /api/devices/:deviceId` | Revoke device in D1 and disconnect active WSS in `UserHubDO` | — | `{ "revoked": true, "device_id": string }` |
| `GET /api/settings` | Fetch user's approval mode & AI reviewer settings (never returns plaintext/encrypted key; only `has_api_key` and `api_key_hint`) | — | `{ "settings": UserSettingsPublic }` |
| `PUT /api/settings` | Update approval mode, reviewer toggle, model (`/^[a-zA-Z0-9._-]{1,80}$/`), custom rules (≤1000 chars), or set/clear AES-256-GCM encrypted API key (requires CSRF) | `{ "approval_mode"?, "reviewer_enabled"?, "reviewer_model"?, "reviewer_api_key"?, "clear_api_key"?, "reviewer_custom_rules"? }` | `{ "settings": UserSettingsPublic }` |
| `POST /api/settings/test-reviewer` | Test Gemini API connectivity with a harmless sample (`echo hello`) using form-supplied or saved encrypted key without contacting any Agent (requires CSRF) | `{ "reviewer_api_key"?, "reviewer_model"?, "reviewer_custom_rules"? }` | `{ "ok": true, "model", "decision", "risk", "reason", "duration_ms" }` (`502` on upstream failure) |
| `GET /api/audit?limit=10` | Fetch recent metadata-only audit logs from `UserHubDO` (default `10`, max `50`) | — | `{ "entries": AuditLogEntry[] }` |
| `DELETE /api/audit` | Clear all stored metadata-only audit logs in `UserHubDO` (requires CSRF) | — | `{ "cleared": true, "deleted": number }` |
| `GET /health` | Unauthenticated liveness check | — | `{ "ok": true, "service": "tether-gateway", "protocol_version": 1 }` |

---

## 5. Database Schemas

### 5.1 Cloudflare D1 Schema (`worker/migrations/0001_init.sql`)

```sql
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT,
  name TEXT,
  avatar_url TEXT,
  provider TEXT NOT NULL CHECK (provider IN ('google', 'github')),
  provider_subject TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (provider, provider_subject)
);

CREATE TABLE IF NOT EXISTS device_codes (
  device_code_hash TEXT PRIMARY KEY,
  user_code TEXT NOT NULL UNIQUE,
  device_name TEXT NOT NULL,
  os TEXT,
  arch TEXT,
  agent_version TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  approved_device_name TEXT,
  expires_at TEXT NOT NULL,
  last_polled_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_codes_expires_at
  ON device_codes(expires_at);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
  os TEXT,
  arch TEXT,
  agent_version TEXT,
  created_at TEXT NOT NULL,
  last_seen_at TEXT,
  revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id
  ON devices(user_id);

CREATE INDEX IF NOT EXISTS idx_devices_active_token_hash
  ON devices(token_hash)
  WHERE revoked_at IS NULL;
```

### 5.2 `UserHubDO` SQLite Schema

Executed inside `ctx.blockConcurrencyWhile()` in `UserHubDO`'s constructor:

```sql
CREATE TABLE IF NOT EXISTS machines (
  device_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
  os TEXT,
  arch TEXT,
  root_dir TEXT,
  agent_version TEXT,
  online INTEGER NOT NULL DEFAULT 0 CHECK (online IN (0, 1)),
  connected_at TEXT,
  last_seen_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id TEXT NOT NULL,
  device_id TEXT,
  machine_name TEXT,
  tool_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'timeout', 'cancelled', 'review_denied', 'review_error')),
  error_code TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
  ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS user_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  approval_mode TEXT NOT NULL DEFAULT 'strict' CHECK (approval_mode IN ('strict', 'balanced', 'auto')),
  reviewer_enabled INTEGER NOT NULL DEFAULT 0 CHECK (reviewer_enabled IN (0, 1)),
  reviewer_model TEXT NOT NULL DEFAULT 'gemini-3.5-flash-lite',
  reviewer_api_key_enc TEXT,
  reviewer_api_key_hint TEXT,
  reviewer_custom_rules TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
```

> **Privacy & Encryption Invariants**: Neither `machines` nor `audit_logs` has any column for tool arguments, file paths, file contents, command lines, stdout/stderr, or AI review prompts/verdicts. Retention trims `audit_logs` to the most recent 50 rows per user. `user_settings.reviewer_api_key_enc` stores only AES-256-GCM ciphertext (`v1.<iv>.<ct>`, 256-bit key derived from `SESSION_SECRET` via HKDF-SHA256, random 96-bit IV per save, AAD bound to the DO ID) — plaintext keys are never persisted or returned.
