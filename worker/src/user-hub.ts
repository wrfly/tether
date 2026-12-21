import { DurableObject } from "cloudflare:workers";
import { decryptSecret, encryptSecret, maskApiKey, resolveSessionSecret } from "./crypto";
import { getActiveDeviceForUser, touchDeviceMetadata } from "./db";
import { logEvent, type TetherEnv } from "./env";
import {
  APPROVAL_SYNC_WAIT_MS,
  APPROVAL_TTL_MS,
  DEFAULT_REVIEWER_ERROR_POLICY,
  DEFAULT_REVIEWER_MODEL,
  DEFAULT_TOOL_TIMEOUT_MS,
  ERROR_CODES,
  HEARTBEAT_INTERVAL_SEC,
  HEARTBEAT_PING_TEXT,
  HEARTBEAT_PONG_TEXT,
  isReviewerErrorPolicy,
  isValidReviewerModel,
  MAX_REVIEWER_CUSTOM_RULES_LENGTH,
  MAX_TOOL_OUTPUT_BYTES,
  PROTOCOL_VERSION,
  SESSION_ALLOW_TTL_MS,
  truncateToolOutput,
  WS_CLOSE_CODES,
  type AgentToolName,
  type ApprovalStatus,
  type ErrorCode,
  type ErrorFrame,
  type HelloAckFrame,
  type HelloFrame,
  type MachineInfo,
  type PendingApprovalPublic,
  type PendingApprovalSummary,
  type ProtocolError,
  type ReviewedToolName,
  type ReviewerErrorPolicy,
  type SessionAllowRulePublic,
  type ToolCallFrame,
  type ToolCancelFrame,
  type ToolName,
  type ToolResultFrame,
  type UserSettingsPublic,
  type WorkspaceInfo,
} from "./protocol";

const MAX_INCOMING_FRAME_BYTES = 2 * 1024 * 1024; // 2 MiB defensive frame cap
const MAX_MACHINE_NAME_LENGTH = 64;
const MAX_META_SHORT_LENGTH = 32;
const MAX_ROOT_DIR_LENGTH = 512;
const MAX_WORKSPACES_PER_MACHINE = 64;
const MAX_WORKSPACE_NAME_LENGTH = 64;
const REVOKED_DEVICE_TOMBSTONE_TTL_MS = 10 * 60 * 1000;

const utf8Encoder = new TextEncoder();

function sanitizeMeta(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const cleaned = value.replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!cleaned) {
    return undefined;
  }
  return cleaned.slice(0, maxLen);
}

function deriveWorkspaceNameFromPath(dirPath: string): string {
  const trimmed = dirPath.replace(/[\\/]+$/, "");
  if (!trimmed) {
    return "root";
  }
  const parts = trimmed.split(/[\\/]/).filter(Boolean);
  const base = parts[parts.length - 1] ?? "";
  const cleaned = base
    .replace(/[\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, MAX_WORKSPACE_NAME_LENGTH);
  return cleaned || "root";
}

function sanitizeWorkspaces(
  raw: unknown,
  fallbackRootDir?: string,
): WorkspaceInfo[] | undefined {
  const out: WorkspaceInfo[] = [];
  const usedNames = new Set<string>();

  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (out.length >= MAX_WORKSPACES_PER_MACHINE) break;
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const obj = item as { name?: unknown; path?: unknown };
      const path = sanitizeMeta(obj.path, MAX_ROOT_DIR_LENGTH);
      if (!path) continue;
      const rawName = sanitizeMeta(obj.name, MAX_WORKSPACE_NAME_LENGTH);
      const baseName =
        rawName && rawName !== "." && rawName !== ".." && !/[\\/]/.test(rawName)
          ? rawName
          : deriveWorkspaceNameFromPath(path);
      let name = baseName;
      for (let suffix = 2; usedNames.has(name); suffix++) {
        name = `${baseName}-${suffix}`.slice(0, MAX_WORKSPACE_NAME_LENGTH);
      }
      usedNames.add(name);
      out.push({ name, path });
    }
  }

  if (out.length > 0) {
    return out;
  }
  if (fallbackRootDir) {
    return [{ name: deriveWorkspaceNameFromPath(fallbackRootDir), path: fallbackRootDir }];
  }
  return undefined;
}

export interface MachineSocketAttachment {
  deviceId: string;
  userId: string;
  name: string;
  os?: string;
  arch?: string;
  rootDir?: string;
  workspaces?: WorkspaceInfo[];
  agentVersion?: string;
  connectedAt: string;
  connectedAtMs?: number;
  connectedSeq?: number;
  superseded?: boolean;
}

interface MachineRow {
  [key: string]: SqlStorageValue;
  device_id: string;
  name: string;
  is_default: number;
  os: string | null;
  arch: string | null;
  root_dir: string | null;
  workspaces_json: string | null;
  agent_version: string | null;
  online: number;
  connected_at: string | null;
  last_seen_at: string | null;
  updated_at: string;
}

interface UserSettingsRow {
  [key: string]: SqlStorageValue;
  id: number;
  approval_mode: string;
  reviewer_enabled: number;
  reviewer_error_policy: string | null;
  reviewer_model: string;
  reviewer_api_key_enc: string | null;
  reviewer_api_key_hint: string | null;
  reviewer_custom_rules: string;
  updated_at: string;
}

interface PendingApprovalRow {
  [key: string]: SqlStorageValue;
  approval_id: string;
  device_id: string;
  machine_name: string;
  tool: string;
  args_hash: string;
  status: string;
  ai_risk: string;
  ai_reason: string;
  scope_key: string;
  scope_label: string;
  summary_json: string;
  created_at: string;
  expires_at: string;
}

interface SessionAllowRuleRow {
  [key: string]: SqlStorageValue;
  rule_id: string;
  device_id: string;
  machine_name: string;
  tool: string;
  scope_key: string;
  scope_label: string;
  created_at: string;
  expires_at: string;
}

export interface UpdateUserSettingsInput {
  reviewer_enabled?: boolean;
  reviewer_error_policy?: ReviewerErrorPolicy;
  reviewer_model?: string;
  /** Non-empty plaintext API key to encrypt and store; omit/undefined to preserve existing key. */
  reviewer_api_key?: string;
  /** Set true to remove the stored encrypted API key. */
  clear_api_key?: boolean;
  reviewer_custom_rules?: string;
}

export interface ReviewerRuntimeConfig {
  reviewer_enabled: boolean;
  reviewer_error_policy: ReviewerErrorPolicy;
  reviewer_model: string;
  has_api_key: boolean;
  api_key: string | null;
  decrypt_error: boolean;
  reviewer_custom_rules: string;
}

export interface CreateAndAwaitApprovalInput {
  approvalId: string;
  deviceId: string;
  machineName: string;
  tool: ReviewedToolName;
  argsHash: string;
  scopeKey: string;
  scopeLabel: string;
  summary: PendingApprovalSummary;
  aiRisk: string;
  aiReason: string;
  syncWaitMs?: number;
  ttlMs?: number;
}

export type AwaitApprovalResult =
  | { outcome: "approved" }
  | { outcome: "denied" }
  | { outcome: "timeout"; approval: PendingApprovalPublic };

export type DecideApprovalResult =
  | {
      ok: true;
      mode: "sync_resumed" | "async_ready";
      decision: "approve" | "deny";
      approval_id: string;
      tool: ReviewedToolName;
      machine_name: string;
      session_rule_created: boolean;
    }
  | {
      ok: false;
      reason: "not_found" | "already_decided";
      status?: ApprovalStatus;
    };

export type ConsumeApprovalResult =
  | { status: "consumed"; approvalId: string }
  | { status: "none" }
  | { status: "pending"; approval: PendingApprovalPublic }
  | { status: "denied" }
  | { status: "expired" }
  | { status: "mismatch" };

export type ResolveTargetMachineResult =
  | { ok: true; deviceId: string; machineName: string }
  | { ok: false; error: ProtocolError; deviceId?: string; machineName?: string };

interface PendingApprovalWaiter {
  approvalId: string;
  timer: ReturnType<typeof setTimeout>;
  resolve: (decision: "approved" | "denied" | "timeout") => void;
}

export interface UpsertMachineInput {
  device_id: string;
  name: string;
  is_default?: boolean;
  os?: string;
  arch?: string;
  root_dir?: string;
  workspaces?: WorkspaceInfo[];
  agent_version?: string;
  online?: boolean;
  connected_at?: string;
  last_seen_at?: string;
}

export type ToolArgValue = string | number | boolean | null | undefined;
export type ToolArgs = Record<string, ToolArgValue>;

export interface InvokeToolParams {
  callId: string;
  tool: ToolName;
  args: ToolArgs;
  timeoutMs?: number;
}

export interface InvokeToolResult {
  ok: boolean;
  text?: string;
  error?: ProtocolError;
  durationMs: number;
  truncated?: boolean;
  machineName?: string;
  deviceId?: string;
}

interface PendingCall {
  callId: string;
  ws: WebSocket;
  deviceId: string;
  machineName: string;
  tool: AgentToolName;
  startedAt: number;
  timer: ReturnType<typeof setTimeout>;
  resolve: (result: InvokeToolResult) => void;
}

/**
 * Per-user coordination Durable Object (SQLite-backed + WebSocket Hibernation).
 *
 * One instance per user, addressed deterministically via `env.USER_HUB.getByName(userId)`.
 */
export class UserHubDO extends DurableObject<TetherEnv> {
  // Active only during in-flight RPC calls (DO never hibernates while an RPC Promise is pending).
  private readonly pendingCalls = new Map<string, PendingCall>();
  private readonly pendingApprovalWaiters = new Map<string, PendingApprovalWaiter>();
  private nextSocketSeq = 0;

  constructor(ctx: DurableObjectState, env: TetherEnv) {
    super(ctx, env);

    // Handle Agent plain-text "ping" -> "pong" at the edge without waking the DO.
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair(HEARTBEAT_PING_TEXT, HEARTBEAT_PONG_TEXT),
    );

    ctx.blockConcurrencyWhile(async () => {
      this.initSchema();
    });
  }

  private initSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS machines (
        device_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
        os TEXT,
        arch TEXT,
        root_dir TEXT,
        workspaces_json TEXT,
        agent_version TEXT,
        online INTEGER NOT NULL DEFAULT 0 CHECK (online IN (0, 1)),
        connected_at TEXT,
        last_seen_at TEXT,
        updated_at TEXT NOT NULL
      );

      DROP TABLE IF EXISTS audit_logs;
      DROP TABLE IF EXISTS audit_logs_v2;

      CREATE TABLE IF NOT EXISTS user_settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        approval_mode TEXT NOT NULL DEFAULT 'strict' CHECK (approval_mode IN ('strict', 'balanced', 'auto')),
        reviewer_enabled INTEGER NOT NULL DEFAULT 0 CHECK (reviewer_enabled IN (0, 1)),
        reviewer_error_policy TEXT NOT NULL DEFAULT 'ask' CHECK (reviewer_error_policy IN ('ask', 'deny')),
        reviewer_model TEXT NOT NULL DEFAULT 'gemini-3.5-flash-lite',
        reviewer_api_key_enc TEXT,
        reviewer_api_key_hint TEXT,
        reviewer_custom_rules TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS pending_approvals (
        approval_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        machine_name TEXT NOT NULL,
        tool TEXT NOT NULL,
        args_hash TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied')),
        ai_risk TEXT NOT NULL,
        ai_reason TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        scope_label TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_pending_approvals_lookup
        ON pending_approvals(device_id, tool, args_hash, status);

      CREATE INDEX IF NOT EXISTS idx_pending_approvals_expires
        ON pending_approvals(expires_at);

      CREATE TABLE IF NOT EXISTS session_allow_rules (
        rule_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        machine_name TEXT NOT NULL,
        tool TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        scope_label TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        UNIQUE(device_id, tool, scope_key)
      );

      CREATE INDEX IF NOT EXISTS idx_session_allow_expires
        ON session_allow_rules(expires_at);

      CREATE TABLE IF NOT EXISTS revoked_devices (
        device_id TEXT PRIMARY KEY,
        revoked_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_revoked_devices_expires
        ON revoked_devices(expires_at);
    `);

    // Backfill reviewer_error_policy column on pre-existing user_settings tables cleanly.
    const cols = this.ctx.storage.sql
      .exec<{ name: string }>("PRAGMA table_info(user_settings)")
      .toArray();
    if (!cols.some((c) => c.name === "reviewer_error_policy")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE user_settings ADD COLUMN reviewer_error_policy TEXT NOT NULL DEFAULT 'ask'",
      );
    }

    // Idempotently backfill workspaces_json column on pre-existing machines tables.
    const machineCols = this.ctx.storage.sql
      .exec<{ name: string }>("PRAGMA table_info(machines)")
      .toArray();
    if (!machineCols.some((c) => c.name === "workspaces_json")) {
      this.ctx.storage.sql.exec("ALTER TABLE machines ADD COLUMN workspaces_json TEXT");
    }
  }

  /**
   * Handles authenticated Agent WebSocket upgrade requests forwarded from `/agent/connect`.
   */
  override async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", {
        status: 426,
        headers: { Upgrade: "websocket" },
      });
    }

    const deviceId = request.headers.get("X-Tether-Device-Id")?.trim() ?? "";
    const userId = request.headers.get("X-Tether-User-Id")?.trim() ?? "";
    const deviceName = request.headers.get("X-Tether-Device-Name")?.trim() || "machine";
    const isDefaultHeader = request.headers.get("X-Tether-Device-Default") === "1";
    const os = request.headers.get("X-Tether-Device-Os")?.trim() || undefined;
    const arch = request.headers.get("X-Tether-Device-Arch")?.trim() || undefined;
    const agentVersion = request.headers.get("X-Tether-Device-Agent-Version")?.trim() || undefined;

    if (!deviceId || !userId) {
      return Response.json(
        { error: ERROR_CODES.UNAUTHORIZED, message: "Missing verified device headers" },
        { status: 401 },
      );
    }

    // Reject devices recently revoked during the short /agent/connect -> DO hop window.
    if (this.isDeviceRevokedTombstone(deviceId)) {
      logEvent("warn", "agent_ws_rejected_revoked_tombstone", {
        user_id: userId,
        device_id: deviceId,
      });
      return Response.json(
        { error: ERROR_CODES.DEVICE_REVOKED, message: "Device has been revoked" },
        { status: 401 },
      );
    }

    // Supersede any existing WebSocket connections for the same device_id with close code 4002.
    const existingSockets = this.ctx.getWebSockets(deviceId);
    let supersededCount = 0;
    let maxExistingSeq = this.nextSocketSeq;
    for (const oldWs of existingSockets) {
      const oldAtt = this.safeDeserializeAttachment(oldWs);
      if (
        typeof oldAtt?.connectedSeq === "number" &&
        Number.isFinite(oldAtt.connectedSeq) &&
        oldAtt.connectedSeq > maxExistingSeq
      ) {
        maxExistingSeq = oldAtt.connectedSeq;
      }
      const wasLive = this.isSocketLive(oldWs, oldAtt);
      if (wasLive) {
        supersededCount++;
      }
      this.failPendingCallsForSocket(
        oldWs,
        ERROR_CODES.SESSION_SUPERSEDED,
        "Connection replaced by a newer agent session",
      );
      this.markSocketSuperseded(oldWs);
      if (wasLive) {
        this.safeSendJson(oldWs, {
          type: "error",
          code: ERROR_CODES.SESSION_SUPERSEDED,
          message: "A newer connection for this device replaced this session.",
          fatal: false,
        } satisfies ErrorFrame);
      }
      try {
        oldWs.close(WS_CLOSE_CODES.SESSION_SUPERSEDED, "SESSION_SUPERSEDED");
      } catch {
        // Ignore if already closed
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    // Accept socket with Hibernation API tagged by deviceId.
    this.ctx.acceptWebSocket(server, [deviceId]);

    const connectedAtMs = Date.now();
    const now = new Date(connectedAtMs).toISOString();
    const existingRow = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", deviceId)
      .toArray()[0];

    const resolvedName =
      sanitizeMeta(deviceName, MAX_MACHINE_NAME_LENGTH) ||
      sanitizeMeta(existingRow?.name, MAX_MACHINE_NAME_LENGTH) ||
      "machine";
    const existingWorkspaces = existingRow ? this.parseRowWorkspaces(existingRow) : undefined;
    this.nextSocketSeq = maxExistingSeq + 1;
    const attachment: MachineSocketAttachment = {
      deviceId,
      userId,
      name: resolvedName,
      os: sanitizeMeta(os, MAX_META_SHORT_LENGTH) ?? existingRow?.os ?? undefined,
      arch: sanitizeMeta(arch, MAX_META_SHORT_LENGTH) ?? existingRow?.arch ?? undefined,
      rootDir: sanitizeMeta(existingRow?.root_dir, MAX_ROOT_DIR_LENGTH),
      workspaces: existingWorkspaces,
      agentVersion:
        sanitizeMeta(agentVersion, MAX_META_SHORT_LENGTH) ?? existingRow?.agent_version ?? undefined,
      connectedAt: now,
      connectedAtMs,
      connectedSeq: this.nextSocketSeq,
    };
    server.serializeAttachment(attachment);

    await this.upsertMachine({
      device_id: deviceId,
      name: resolvedName,
      is_default: existingRow ? existingRow.is_default === 1 : isDefaultHeader,
      os: attachment.os,
      arch: attachment.arch,
      root_dir: attachment.rootDir,
      agent_version: attachment.agentVersion,
      online: true,
      connected_at: now,
      last_seen_at: now,
    });

    logEvent("info", "agent_ws_connected", {
      user_id: userId,
      device_id: deviceId,
      superseded_count: supersededCount,
      stale_socket_count: existingSockets.length - supersededCount,
    });

    return new Response(null, { status: 101, webSocket: client });
  }

  async upsertMachine(input: UpsertMachineInput): Promise<MachineInfo> {
    const now = new Date().toISOString();
    const existing = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", input.device_id)
      .toArray()[0];

    const isDefault = input.is_default ?? (existing ? existing.is_default === 1 : false);
    const online = input.online ?? (existing ? existing.online === 1 : false);

    if (isDefault) {
      this.ctx.storage.sql.exec("UPDATE machines SET is_default = 0 WHERE is_default = 1");
    }

    const nextWorkspacesJson =
      input.workspaces !== undefined
        ? JSON.stringify(input.workspaces)
        : (existing?.workspaces_json ?? null);

    this.ctx.storage.sql.exec(
      `INSERT INTO machines (
        device_id, name, is_default, os, arch, root_dir, workspaces_json, agent_version,
        online, connected_at, last_seen_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET
        name = excluded.name,
        is_default = excluded.is_default,
        os = COALESCE(excluded.os, machines.os),
        arch = COALESCE(excluded.arch, machines.arch),
        root_dir = COALESCE(excluded.root_dir, machines.root_dir),
        workspaces_json = COALESCE(excluded.workspaces_json, machines.workspaces_json),
        agent_version = COALESCE(excluded.agent_version, machines.agent_version),
        online = excluded.online,
        connected_at = COALESCE(excluded.connected_at, machines.connected_at),
        last_seen_at = COALESCE(excluded.last_seen_at, machines.last_seen_at),
        updated_at = excluded.updated_at`,
      input.device_id,
      input.name,
      isDefault ? 1 : 0,
      input.os ?? existing?.os ?? null,
      input.arch ?? existing?.arch ?? null,
      input.root_dir ?? existing?.root_dir ?? null,
      nextWorkspacesJson,
      input.agent_version ?? existing?.agent_version ?? null,
      online ? 1 : 0,
      input.connected_at ?? existing?.connected_at ?? null,
      input.last_seen_at ?? existing?.last_seen_at ?? now,
      now,
    );

    const row = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", input.device_id)
      .one();
    return this.rowToMachineInfo(row);
  }

  async updateMachine(
    deviceId: string,
    updates: { name?: string; is_default?: boolean },
  ): Promise<MachineInfo | null> {
    const existing = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", deviceId)
      .toArray()[0];

    if (!existing) {
      if (updates.name === undefined) {
        return null;
      }
      return this.upsertMachine({
        device_id: deviceId,
        name: updates.name,
        is_default: updates.is_default ?? false,
        online: this.getLiveSockets(deviceId).length > 0,
      });
    }

    const nextName = updates.name !== undefined ? updates.name.trim() : existing.name;
    const nextDefault =
      updates.is_default !== undefined ? updates.is_default : existing.is_default === 1;
    const now = new Date().toISOString();

    if (updates.is_default === true) {
      this.ctx.storage.sql.exec("UPDATE machines SET is_default = 0 WHERE is_default = 1");
    }

    this.ctx.storage.sql.exec(
      "UPDATE machines SET name = ?, is_default = ?, updated_at = ? WHERE device_id = ?",
      nextName,
      nextDefault ? 1 : 0,
      now,
      deviceId,
    );

    // Keep hibernatable socket attachments in sync with renamed machine.
    if (updates.name !== undefined) {
      for (const ws of this.getLiveSockets(deviceId)) {
        const attachment = this.safeDeserializeAttachment(ws);
        if (attachment) {
          try {
            ws.serializeAttachment({
              ...attachment,
              name: nextName,
            } satisfies MachineSocketAttachment);
          } catch {
            // Ignore if socket transitioned to closing/closed concurrently
          }
        }
      }
    }

    const row = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", deviceId)
      .one();
    const live = this.getLiveSockets(deviceId).length > 0;
    return {
      ...this.rowToMachineInfo(row),
      online: live || (row.connected_at === null && row.online === 1),
    };
  }

  /**
   * Immediately kicks all live WebSockets for a revoked device with close code 4001
   * and removes the machine from DO SQLite state.
   */
  async revokeDevice(deviceId: string): Promise<{ kicked: number }> {
    const sockets = this.ctx.getWebSockets(deviceId);
    let kicked = 0;
    for (const ws of sockets) {
      const wasLive = this.isSocketLive(ws);
      if (wasLive) {
        kicked++;
      }
      this.failPendingCallsForSocket(
        ws,
        ERROR_CODES.DEVICE_REVOKED,
        "Device token has been revoked",
      );
      this.markSocketSuperseded(ws);
      if (wasLive) {
        this.safeSendJson(ws, {
          type: "error",
          code: ERROR_CODES.DEVICE_REVOKED,
          message: "This device has been revoked by the account owner.",
          fatal: true,
        } satisfies ErrorFrame);
      }
      try {
        ws.close(WS_CLOSE_CODES.DEVICE_REVOKED, "DEVICE_REVOKED");
      } catch {
        // Ignore if already closed
      }
    }

    this.recordDeviceRevokedTombstone(deviceId);
    this.ctx.storage.sql.exec("DELETE FROM machines WHERE device_id = ?", deviceId);
    logEvent("info", "agent_device_revoked", {
      device_id: deviceId,
      kicked,
    });
    return { kicked };
  }

  async listMachines(): Promise<MachineInfo[]> {
    const liveSockets = this.getLiveSocketMap();
    const rows = this.ctx.storage.sql
      .exec<MachineRow>(
        "SELECT * FROM machines ORDER BY is_default DESC, online DESC, name ASC",
      )
      .toArray();

    return rows.map((row) => ({
      ...this.rowToMachineInfo(row),
      online: liveSockets.has(row.device_id) || (row.connected_at === null && row.online === 1),
    }));
  }

  /**
   * Routes an MCP tool call to either `list_machines` (answered directly from DO)
   * or the target Agent WebSocket connection with 25s timeout & `tool_cancel`.
   */
  async invokeTool(params: InvokeToolParams): Promise<InvokeToolResult> {
    const startedAt = Date.now();

    if (params.tool === "list_machines") {
      const machines = await this.listMachines();
      const durationMs = Date.now() - startedAt;
      logEvent("info", "mcp_tool_invoked", {
        call_id: params.callId,
        device_id: null,
        machine_name: null,
        tool: "list_machines",
        status: "ok",
        error_code: null,
        duration_ms: durationMs,
        truncated: false,
      });
      return {
        ok: true,
        text: JSON.stringify({ machines }, null, 2),
        durationMs,
        truncated: false,
      };
    }

    const rawMachine = params.args.machine;
    const requestedMachine =
      typeof rawMachine === "string" && rawMachine.trim().length > 0
        ? rawMachine.trim()
        : undefined;

    // Strip `machine` routing argument and `approval_id` before forwarding to local Agent.
    const forwardArgs: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(params.args)) {
      if (k !== "machine" && k !== "approval_id") {
        forwardArgs[k] = v;
      }
    }

    // Translate MCP `bash_cancel` into Agent wire `bash_status` with `cancel: true`
    // so existing local Go agents work seamlessly while MCP annotations stay 100% honest.
    let agentTool: AgentToolName;
    let agentArgs: Record<string, unknown> = forwardArgs;
    if (params.tool === "bash_cancel") {
      agentTool = "bash_status";
      agentArgs = {
        job_id: forwardArgs.job_id,
        cancel: true,
      };
    } else {
      agentTool = params.tool as AgentToolName;
    }

    const resolved = this.resolveTargetMachine(requestedMachine);
    if (!resolved.ok) {
      const durationMs = Date.now() - startedAt;
      logEvent("warn", "mcp_tool_invoked", {
        call_id: params.callId,
        device_id: resolved.deviceId ?? null,
        machine_name: resolved.machineName ?? requestedMachine ?? null,
        tool: params.tool,
        status: "error",
        error_code: resolved.error.code,
        duration_ms: durationMs,
        truncated: false,
      });
      return {
        ok: false,
        error: resolved.error,
        durationMs,
      };
    }

    const { ws, deviceId, machineName } = resolved;
    const effectiveTimeoutMs = Math.min(
      Math.max(50, params.timeoutMs ?? DEFAULT_TOOL_TIMEOUT_MS),
      DEFAULT_TOOL_TIMEOUT_MS,
    );

    const frame: ToolCallFrame = {
      type: "tool_call",
      call_id: params.callId,
      tool: agentTool,
      args: agentArgs,
      timeout_ms: effectiveTimeoutMs,
    };

    const result = await new Promise<InvokeToolResult>((resolve) => {
      const timer = setTimeout(() => {
        const pending = this.pendingCalls.get(params.callId);
        if (!pending) {
          return;
        }
        this.pendingCalls.delete(params.callId);

        const cancelFrame: ToolCancelFrame = {
          type: "tool_cancel",
          call_id: params.callId,
          reason: "gateway_timeout",
        };
        this.safeSendJson(ws, cancelFrame);

        const durationMs = Date.now() - startedAt;
        resolve({
          ok: false,
          error: {
            code: ERROR_CODES.TOOL_TIMEOUT,
            message: `Tool '${params.tool}' timed out after ${effectiveTimeoutMs}ms on machine '${machineName}'`,
          },
          durationMs,
          deviceId,
          machineName,
        });
      }, effectiveTimeoutMs);

      this.pendingCalls.set(params.callId, {
        callId: params.callId,
        ws,
        deviceId,
        machineName,
        tool: agentTool,
        startedAt,
        timer,
        resolve,
      });

      try {
        ws.send(JSON.stringify(frame));
      } catch (err) {
        clearTimeout(timer);
        this.pendingCalls.delete(params.callId);
        const readyStateBeforeClose = ws.readyState;
        // Quarantine the broken socket so it cannot poison subsequent tool calls or online status.
        this.markSocketSuperseded(ws);
        try {
          ws.close(1011, "send_failed");
        } catch {
          // Ignore if already closing/closed
        }
        this.handleSocketDisconnect(ws);
        logEvent("warn", "mcp_tool_send_failed", {
          call_id: params.callId,
          device_id: deviceId,
          machine_name: machineName,
          ready_state: readyStateBeforeClose,
          error: err instanceof Error ? err.message : String(err),
        });
        resolve({
          ok: false,
          error: {
            code: ERROR_CODES.MACHINE_OFFLINE,
            message: `Failed to send tool call to machine '${machineName}': connection closed`,
          },
          durationMs: Date.now() - startedAt,
          deviceId,
          machineName,
        });
      }
    });

    // Metadata-only runtime log to Cloudflare Workers Logs (NEVER logs args, paths, file contents, or command output).
    const callStatus = result.ok
      ? "ok"
      : result.error?.code === ERROR_CODES.TOOL_TIMEOUT
        ? "timeout"
        : result.error?.code === ERROR_CODES.TOOL_CANCELLED
          ? "cancelled"
          : "error";

    logEvent(result.ok ? "info" : "warn", "mcp_tool_invoked", {
      call_id: params.callId,
      device_id: deviceId,
      machine_name: machineName,
      tool: params.tool,
      status: callStatus,
      error_code: result.ok ? null : (result.error?.code ?? ERROR_CODES.INTERNAL_ERROR),
      duration_ms: Math.max(0, Math.round(result.durationMs)),
      truncated: Boolean(result.truncated),
    });

    return result;
  }

  /**
   * Resolves the target online machine without invoking any tool yet,
   * so MCP review and out-of-band approval can bind to an exact device_id.
   */
  async resolveTargetMachineInfo(requestedMachine?: string): Promise<ResolveTargetMachineResult> {
    const trimmed =
      typeof requestedMachine === "string" && requestedMachine.trim().length > 0
        ? requestedMachine.trim()
        : undefined;
    const resolved = this.resolveTargetMachine(trimmed);
    if (!resolved.ok) {
      return {
        ok: false,
        error: resolved.error,
        deviceId: resolved.deviceId,
        machineName: resolved.machineName,
      };
    }
    return {
      ok: true,
      deviceId: resolved.deviceId,
      machineName: resolved.machineName,
    };
  }

  private getSettingsRow(): UserSettingsRow | undefined {
    return this.ctx.storage.sql
      .exec<UserSettingsRow>("SELECT * FROM user_settings WHERE id = 1")
      .toArray()[0];
  }

  private rowToPublicSettings(row: UserSettingsRow | undefined): UserSettingsPublic {
    if (!row) {
      return {
        reviewer_enabled: false,
        reviewer_error_policy: DEFAULT_REVIEWER_ERROR_POLICY,
        reviewer_model: DEFAULT_REVIEWER_MODEL,
        has_api_key: false,
        api_key_hint: null,
        reviewer_custom_rules: "",
        updated_at: null,
      };
    }

    const hasKey = Boolean(row.reviewer_api_key_enc);
    return {
      reviewer_enabled: row.reviewer_enabled === 1,
      reviewer_error_policy: isReviewerErrorPolicy(row.reviewer_error_policy)
        ? row.reviewer_error_policy
        : DEFAULT_REVIEWER_ERROR_POLICY,
      reviewer_model: isValidReviewerModel(row.reviewer_model)
        ? row.reviewer_model
        : DEFAULT_REVIEWER_MODEL,
      has_api_key: hasKey,
      api_key_hint: hasKey ? (row.reviewer_api_key_hint ?? "...") : null,
      reviewer_custom_rules: row.reviewer_custom_rules ?? "",
      updated_at: row.updated_at,
    };
  }

  async getSettings(): Promise<UserSettingsPublic> {
    return this.rowToPublicSettings(this.getSettingsRow());
  }

  async updateSettings(input: UpdateUserSettingsInput): Promise<UserSettingsPublic> {
    const existing = this.getSettingsRow();
    const now = new Date().toISOString();

    const nextEnabled: boolean =
      input.reviewer_enabled !== undefined
        ? Boolean(input.reviewer_enabled)
        : existing
          ? existing.reviewer_enabled === 1
          : false;

    const nextErrorPolicy: ReviewerErrorPolicy =
      input.reviewer_error_policy !== undefined
        ? isReviewerErrorPolicy(input.reviewer_error_policy)
          ? input.reviewer_error_policy
          : DEFAULT_REVIEWER_ERROR_POLICY
        : existing && isReviewerErrorPolicy(existing.reviewer_error_policy)
          ? existing.reviewer_error_policy
          : DEFAULT_REVIEWER_ERROR_POLICY;

    const nextModel: string =
      input.reviewer_model !== undefined
        ? input.reviewer_model
        : existing && isValidReviewerModel(existing.reviewer_model)
          ? existing.reviewer_model
          : DEFAULT_REVIEWER_MODEL;

    if (!isValidReviewerModel(nextModel)) {
      throw new Error("Invalid reviewer_model");
    }

    const nextCustomRules: string =
      input.reviewer_custom_rules !== undefined
        ? input.reviewer_custom_rules.replace(/\x00/g, "").slice(0, MAX_REVIEWER_CUSTOM_RULES_LENGTH)
        : (existing?.reviewer_custom_rules ?? "");

    let nextKeyEnc: string | null = existing?.reviewer_api_key_enc ?? null;
    let nextKeyHint: string | null = existing?.reviewer_api_key_hint ?? null;

    if (input.clear_api_key) {
      nextKeyEnc = null;
      nextKeyHint = null;
    } else if (typeof input.reviewer_api_key === "string" && input.reviewer_api_key.length > 0) {
      const secret = resolveSessionSecret(this.env);
      const aad = this.ctx.id.toString();
      nextKeyEnc = await encryptSecret(input.reviewer_api_key, secret, aad);
      nextKeyHint = maskApiKey(input.reviewer_api_key);
    }

    // Legacy `approval_mode` column is always persisted as 'strict' for schema compatibility.
    this.ctx.storage.sql.exec(
      `INSERT INTO user_settings (
        id, approval_mode, reviewer_enabled, reviewer_error_policy, reviewer_model,
        reviewer_api_key_enc, reviewer_api_key_hint, reviewer_custom_rules, updated_at
      ) VALUES (1, 'strict', ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        approval_mode = 'strict',
        reviewer_enabled = excluded.reviewer_enabled,
        reviewer_error_policy = excluded.reviewer_error_policy,
        reviewer_model = excluded.reviewer_model,
        reviewer_api_key_enc = excluded.reviewer_api_key_enc,
        reviewer_api_key_hint = excluded.reviewer_api_key_hint,
        reviewer_custom_rules = excluded.reviewer_custom_rules,
        updated_at = excluded.updated_at`,
      nextEnabled ? 1 : 0,
      nextErrorPolicy,
      nextModel,
      nextKeyEnc,
      nextKeyHint,
      nextCustomRules,
      now,
    );

    return this.rowToPublicSettings(this.getSettingsRow());
  }

  /**
   * Internal RPC for MCP reviewer and test-reviewer: returns runtime settings
   * and (only when needed) decrypts the AES-256-GCM encrypted Gemini API key in memory.
   */
  async getReviewerRuntimeConfig(options?: {
    decryptKey?: boolean;
  }): Promise<ReviewerRuntimeConfig> {
    const row = this.getSettingsRow();
    const pub = this.rowToPublicSettings(row);
    const shouldDecrypt = Boolean(row?.reviewer_api_key_enc) && (pub.reviewer_enabled || options?.decryptKey);

    if (!shouldDecrypt || !row?.reviewer_api_key_enc) {
      return {
        reviewer_enabled: pub.reviewer_enabled,
        reviewer_error_policy: pub.reviewer_error_policy,
        reviewer_model: pub.reviewer_model,
        has_api_key: pub.has_api_key,
        api_key: null,
        decrypt_error: false,
        reviewer_custom_rules: pub.reviewer_custom_rules,
      };
    }

    let decrypted: string | null = null;
    try {
      const secret = resolveSessionSecret(this.env);
      decrypted = await decryptSecret(row.reviewer_api_key_enc, secret, this.ctx.id.toString());
    } catch {
      decrypted = null;
    }

    return {
      reviewer_enabled: pub.reviewer_enabled,
      reviewer_error_policy: pub.reviewer_error_policy,
      reviewer_model: pub.reviewer_model,
      has_api_key: true,
      api_key: decrypted,
      decrypt_error: decrypted === null,
      reviewer_custom_rules: pub.reviewer_custom_rules,
    };
  }

  // ============================================================================
  // Out-of-Band Human Approval & Session Allowlist (Option A, Zero Polling)
  // ============================================================================

  private pruneExpiredApprovalsAndRules(nowIso = new Date().toISOString()): void {
    this.ctx.storage.sql.exec("DELETE FROM pending_approvals WHERE expires_at <= ?", nowIso);
    this.ctx.storage.sql.exec("DELETE FROM session_allow_rules WHERE expires_at <= ?", nowIso);
  }

  private rowToPendingApprovalPublic(row: PendingApprovalRow): PendingApprovalPublic {
    let summary: PendingApprovalSummary = {};
    try {
      const parsed = JSON.parse(row.summary_json) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        summary = parsed as PendingApprovalSummary;
      }
    } catch {
      summary = {};
    }
    return {
      approval_id: row.approval_id,
      device_id: row.device_id,
      machine_name: row.machine_name,
      tool: row.tool as ReviewedToolName,
      status: row.status as ApprovalStatus,
      ai_risk: row.ai_risk,
      ai_reason: row.ai_reason,
      scope_key: row.scope_key,
      scope_label: row.scope_label,
      summary,
      created_at: row.created_at,
      expires_at: row.expires_at,
    };
  }

  private rowToSessionRulePublic(row: SessionAllowRuleRow): SessionAllowRulePublic {
    return {
      rule_id: row.rule_id,
      device_id: row.device_id,
      machine_name: row.machine_name,
      tool: row.tool as ReviewedToolName,
      scope_key: row.scope_key,
      scope_label: row.scope_label,
      created_at: row.created_at,
      expires_at: row.expires_at,
    };
  }

  /**
   * Creates an ephemeral pending approval record (TTL 5 min, zero D1/KV) and waits
   * synchronously for up to `syncWaitMs` (default 12s) on an in-memory Promise.
   *
   * - If approved/denied during the sync window, the record is immediately deleted.
   * - If timed out, the record stays pending until `expires_at` for async Web approval.
   */
  async createAndAwaitApproval(input: CreateAndAwaitApprovalInput): Promise<AwaitApprovalResult> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const ttlMs = Math.min(Math.max(5_000, input.ttlMs ?? APPROVAL_TTL_MS), 15 * 60 * 1000);
    const expiresIso = new Date(nowMs + ttlMs).toISOString();
    const syncWaitMs = Math.min(Math.max(10, input.syncWaitMs ?? APPROVAL_SYNC_WAIT_MS), 15_000);

    this.pruneExpiredApprovalsAndRules(nowIso);

    const summaryJson = JSON.stringify(input.summary ?? {});
    this.ctx.storage.sql.exec(
      `INSERT INTO pending_approvals (
        approval_id, device_id, machine_name, tool, args_hash, status,
        ai_risk, ai_reason, scope_key, scope_label, summary_json,
        created_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)`,
      input.approvalId,
      input.deviceId,
      input.machineName,
      input.tool,
      input.argsHash,
      input.aiRisk,
      input.aiReason,
      input.scopeKey,
      input.scopeLabel,
      summaryJson,
      nowIso,
      expiresIso,
    );

    const decision = await new Promise<"approved" | "denied" | "timeout">((resolve) => {
      const timer = setTimeout(() => {
        const w = this.pendingApprovalWaiters.get(input.approvalId);
        if (!w) {
          return;
        }
        this.pendingApprovalWaiters.delete(input.approvalId);
        resolve("timeout");
      }, syncWaitMs);

      this.pendingApprovalWaiters.set(input.approvalId, {
        approvalId: input.approvalId,
        timer,
        resolve,
      });
    });

    if (decision === "approved") {
      return { outcome: "approved" };
    }
    if (decision === "denied") {
      return { outcome: "denied" };
    }

    return {
      outcome: "timeout",
      approval: {
        approval_id: input.approvalId,
        device_id: input.deviceId,
        machine_name: input.machineName,
        tool: input.tool,
        status: "pending",
        ai_risk: input.aiRisk,
        ai_reason: input.aiReason,
        scope_key: input.scopeKey,
        scope_label: input.scopeLabel,
        summary: input.summary,
        created_at: nowIso,
        expires_at: expiresIso,
      },
    };
  }

  /**
   * Records a user's out-of-band Web approval or denial.
   * Wakes an active sync waiter immediately (and purges the row) or transitions
   * an async pending approval to `approved`/`denied` while clearing preview text.
   */
  async decideApproval(input: {
    approvalId: string;
    decision: "approve" | "deny";
    allowSimilar?: boolean;
  }): Promise<DecideApprovalResult> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    this.pruneExpiredApprovalsAndRules(nowIso);

    const row = this.ctx.storage.sql
      .exec<PendingApprovalRow>(
        "SELECT * FROM pending_approvals WHERE approval_id = ? AND expires_at > ?",
        input.approvalId,
        nowIso,
      )
      .toArray()[0];

    if (!row) {
      return { ok: false, reason: "not_found" };
    }

    if (row.status !== "pending") {
      return { ok: false, reason: "already_decided", status: row.status as ApprovalStatus };
    }

    let sessionRuleCreated = false;
    if (input.decision === "approve" && input.allowSimilar && row.scope_key) {
      const ruleId = crypto.randomUUID();
      const ruleExpiresIso = new Date(nowMs + SESSION_ALLOW_TTL_MS).toISOString();
      this.ctx.storage.sql.exec(
        `INSERT INTO session_allow_rules (
          rule_id, device_id, machine_name, tool, scope_key, scope_label, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id, tool, scope_key) DO UPDATE SET
          rule_id = excluded.rule_id,
          machine_name = excluded.machine_name,
          scope_label = excluded.scope_label,
          created_at = excluded.created_at,
          expires_at = excluded.expires_at`,
        ruleId,
        row.device_id,
        row.machine_name,
        row.tool,
        row.scope_key,
        row.scope_label,
        nowIso,
        ruleExpiresIso,
      );
      sessionRuleCreated = true;
    }

    const waiter = this.pendingApprovalWaiters.get(input.approvalId);
    if (waiter) {
      this.pendingApprovalWaiters.delete(input.approvalId);
      clearTimeout(waiter.timer);
      // Immediately purge row on sync resolution so zero payload persists.
      this.ctx.storage.sql.exec("DELETE FROM pending_approvals WHERE approval_id = ?", input.approvalId);
      waiter.resolve(input.decision === "approve" ? "approved" : "denied");
      return {
        ok: true,
        mode: "sync_resumed",
        decision: input.decision,
        approval_id: input.approvalId,
        tool: row.tool as ReviewedToolName,
        machine_name: row.machine_name,
        session_rule_created: sessionRuleCreated,
      };
    }

    // Async path: strip preview content immediately; retain only metadata + hash until consumed/expired.
    const nextStatus: ApprovalStatus = input.decision === "approve" ? "approved" : "denied";
    this.ctx.storage.sql.exec(
      "UPDATE pending_approvals SET status = ?, summary_json = '{}' WHERE approval_id = ? AND status = 'pending'",
      nextStatus,
      input.approvalId,
    );

    return {
      ok: true,
      mode: "async_ready",
      decision: input.decision,
      approval_id: input.approvalId,
      tool: row.tool as ReviewedToolName,
      machine_name: row.machine_name,
      session_rule_created: sessionRuleCreated,
    };
  }

  /**
   * Atomically verifies and consumes a one-time approved action, preventing replay
   * and rejecting any parameter/device/tool tampering (`mismatch`).
   */
  async consumeApproval(input: {
    approvalId?: string;
    deviceId: string;
    tool: ReviewedToolName;
    argsHash: string;
  }): Promise<ConsumeApprovalResult> {
    const nowIso = new Date().toISOString();
    this.pruneExpiredApprovalsAndRules(nowIso);

    if (input.approvalId) {
      const row = this.ctx.storage.sql
        .exec<PendingApprovalRow>(
          "SELECT * FROM pending_approvals WHERE approval_id = ? AND expires_at > ?",
          input.approvalId,
          nowIso,
        )
        .toArray()[0];

      if (!row) {
        return { status: "expired" };
      }
      if (
        row.device_id !== input.deviceId ||
        row.tool !== input.tool ||
        row.args_hash !== input.argsHash
      ) {
        return { status: "mismatch" };
      }
      if (row.status === "pending") {
        return { status: "pending", approval: this.rowToPendingApprovalPublic(row) };
      }
      if (row.status === "denied") {
        this.ctx.storage.sql.exec("DELETE FROM pending_approvals WHERE approval_id = ?", row.approval_id);
        return { status: "denied" };
      }

      const deleted = this.ctx.storage.sql
        .exec<{ approval_id: string }>(
          "DELETE FROM pending_approvals WHERE approval_id = ? AND status = 'approved' RETURNING approval_id",
          row.approval_id,
        )
        .toArray()[0];
      if (!deleted) {
        return { status: "expired" };
      }
      return { status: "consumed", approvalId: deleted.approval_id };
    }

    // No explicit approval_id: match an already-approved unconsumed action with identical (device, tool, argsHash).
    const match = this.ctx.storage.sql
      .exec<{ approval_id: string }>(
        `SELECT approval_id FROM pending_approvals
         WHERE device_id = ? AND tool = ? AND args_hash = ? AND status = 'approved' AND expires_at > ?
         ORDER BY created_at ASC LIMIT 1`,
        input.deviceId,
        input.tool,
        input.argsHash,
        nowIso,
      )
      .toArray()[0];

    if (!match) {
      return { status: "none" };
    }

    const deleted = this.ctx.storage.sql
      .exec<{ approval_id: string }>(
        "DELETE FROM pending_approvals WHERE approval_id = ? AND status = 'approved' RETURNING approval_id",
        match.approval_id,
      )
      .toArray()[0];

    if (!deleted) {
      return { status: "none" };
    }
    return { status: "consumed", approvalId: deleted.approval_id };
  }

  async getPendingApproval(approvalId: string): Promise<PendingApprovalPublic | null> {
    const nowIso = new Date().toISOString();
    this.pruneExpiredApprovalsAndRules(nowIso);
    const row = this.ctx.storage.sql
      .exec<PendingApprovalRow>(
        "SELECT * FROM pending_approvals WHERE approval_id = ? AND expires_at > ?",
        approvalId,
        nowIso,
      )
      .toArray()[0];
    return row ? this.rowToPendingApprovalPublic(row) : null;
  }

  async listPendingApprovals(): Promise<PendingApprovalPublic[]> {
    const nowIso = new Date().toISOString();
    this.pruneExpiredApprovalsAndRules(nowIso);
    const rows = this.ctx.storage.sql
      .exec<PendingApprovalRow>(
        "SELECT * FROM pending_approvals WHERE status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 20",
        nowIso,
      )
      .toArray();
    return rows.map((r) => this.rowToPendingApprovalPublic(r));
  }

  async hasActiveSessionAllowRule(input: {
    deviceId: string;
    tool: ReviewedToolName;
    scopeKey: string;
  }): Promise<boolean> {
    if (!input.scopeKey) {
      return false;
    }
    const nowIso = new Date().toISOString();
    this.pruneExpiredApprovalsAndRules(nowIso);
    const row = this.ctx.storage.sql
      .exec<{ rule_id: string }>(
        `SELECT rule_id FROM session_allow_rules
         WHERE device_id = ? AND tool = ? AND scope_key = ? AND expires_at > ?
         LIMIT 1`,
        input.deviceId,
        input.tool,
        input.scopeKey,
        nowIso,
      )
      .toArray()[0];
    return Boolean(row);
  }

  async listSessionAllowRules(): Promise<SessionAllowRulePublic[]> {
    const nowIso = new Date().toISOString();
    this.pruneExpiredApprovalsAndRules(nowIso);
    const rows = this.ctx.storage.sql
      .exec<SessionAllowRuleRow>(
        "SELECT * FROM session_allow_rules WHERE expires_at > ? ORDER BY created_at DESC LIMIT 50",
        nowIso,
      )
      .toArray();
    return rows.map((r) => this.rowToSessionRulePublic(r));
  }

  async revokeSessionAllowRule(ruleId: string): Promise<boolean> {
    const row = this.ctx.storage.sql
      .exec<{ rule_id: string }>(
        "DELETE FROM session_allow_rules WHERE rule_id = ? RETURNING rule_id",
        ruleId,
      )
      .toArray()[0];
    return Boolean(row);
  }

  async clearSessionAllowRules(): Promise<{ cleared: number }> {
    const rows = this.ctx.storage.sql
      .exec<{ rule_id: string }>("DELETE FROM session_allow_rules RETURNING rule_id")
      .toArray();
    return { cleared: rows.length };
  }

  /**
   * Completely purges all per-user Durable Object state and disconnects all active agents
   * for self-service account deletion (M4 compliance).
   */
  async deleteAllUserData(): Promise<{ closedSockets: number }> {
    // Reject all in-flight approval waiters immediately.
    for (const [id, waiter] of this.pendingApprovalWaiters.entries()) {
      clearTimeout(waiter.timer);
      this.pendingApprovalWaiters.delete(id);
      waiter.resolve("denied");
    }

    // Disconnect every active Agent socket with 4001 DEVICE_REVOKED.
    const sockets = this.ctx.getWebSockets();
    let closedSockets = 0;
    for (const ws of sockets) {
      const wasLive = this.isSocketLive(ws);
      if (wasLive) {
        closedSockets++;
      }
      this.failPendingCallsForSocket(ws, ERROR_CODES.DEVICE_REVOKED, "Account deleted");
      this.markSocketSuperseded(ws);
      if (wasLive) {
        this.safeSendJson(ws, {
          type: "error",
          code: ERROR_CODES.DEVICE_REVOKED,
          message: "Account deleted by user",
          fatal: true,
        } satisfies ErrorFrame);
      }
      try {
        ws.close(WS_CLOSE_CODES.DEVICE_REVOKED, "DEVICE_REVOKED");
      } catch {
        // Ignore already-closed sockets
      }
    }

    this.ctx.storage.sql.exec("DELETE FROM pending_approvals");
    this.ctx.storage.sql.exec("DELETE FROM session_allow_rules");
    this.ctx.storage.sql.exec("DELETE FROM revoked_devices");
    this.ctx.storage.sql.exec("DELETE FROM machines");
    this.ctx.storage.sql.exec("DELETE FROM user_settings");

    return { closedSockets };
  }

  override async webSocketMessage(
    ws: WebSocket,
    message: string | ArrayBuffer,
  ): Promise<void> {
    const attachment = this.safeDeserializeAttachment(ws);
    if (!attachment?.deviceId) {
      this.safeSendJson(ws, {
        type: "error",
        code: ERROR_CODES.UNAUTHORIZED,
        message: "Unauthenticated socket",
        fatal: true,
      } satisfies ErrorFrame);
      try {
        ws.close(WS_CLOSE_CODES.PROTOCOL_ERROR, "PROTOCOL_ERROR");
      } catch {
        // Ignore
      }
      return;
    }

    if (attachment.superseded || ws.readyState !== WebSocket.OPEN) {
      try {
        ws.close(WS_CLOSE_CODES.SESSION_SUPERSEDED, "SESSION_SUPERSEDED");
      } catch {
        // Ignore if already closed
      }
      return;
    }

    if (typeof message !== "string") {
      this.safeSendJson(ws, {
        type: "error",
        code: ERROR_CODES.PROTOCOL_ERROR,
        message: "Binary frames are not supported",
        fatal: false,
      } satisfies ErrorFrame);
      return;
    }

    if (utf8Encoder.encode(message).byteLength > MAX_INCOMING_FRAME_BYTES) {
      this.safeSendJson(ws, {
        type: "error",
        code: ERROR_CODES.PAYLOAD_TOO_LARGE,
        message: "Frame exceeds maximum allowed size",
        fatal: false,
      } satisfies ErrorFrame);
      return;
    }

    let parsed: Record<string, unknown>;
    try {
      const raw = JSON.parse(message) as unknown;
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new Error("Frame must be a JSON object");
      }
      parsed = raw as Record<string, unknown>;
    } catch {
      this.safeSendJson(ws, {
        type: "error",
        code: ERROR_CODES.PROTOCOL_ERROR,
        message: "Malformed JSON frame",
        fatal: true,
      } satisfies ErrorFrame);
      try {
        ws.close(WS_CLOSE_CODES.PROTOCOL_ERROR, "PROTOCOL_ERROR");
      } catch {
        // Ignore
      }
      return;
    }

    const frameType = parsed.type;
    if (frameType === "hello") {
      await this.handleHelloFrame(ws, attachment, parsed as unknown as HelloFrame);
      return;
    }

    if (frameType === "tool_result") {
      this.handleToolResultFrame(attachment, parsed as unknown as ToolResultFrame);
      return;
    }

    if (frameType === "error") {
      this.handleErrorFrame(attachment, parsed as unknown as ErrorFrame);
      return;
    }

    this.safeSendJson(ws, {
      type: "error",
      code: ERROR_CODES.PROTOCOL_ERROR,
      message: `Unknown frame type: ${String(frameType)}`,
      fatal: false,
    } satisfies ErrorFrame);
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
  ): Promise<void> {
    this.handleSocketDisconnect(ws);
    try {
      ws.close(code, reason);
    } catch {
      // Ignore if already closed
    }
  }

  override async webSocketError(ws: WebSocket, error: unknown): Promise<void> {
    logEvent("error", "user_hub_ws_error", {
      error: error instanceof Error ? error.message : String(error),
    });
    this.handleSocketDisconnect(ws);
  }

  private async handleHelloFrame(
    ws: WebSocket,
    attachment: MachineSocketAttachment,
    frame: HelloFrame,
  ): Promise<void> {
    if (frame.protocol_version !== PROTOCOL_VERSION) {
      this.safeSendJson(ws, {
        type: "error",
        code: ERROR_CODES.PROTOCOL_ERROR,
        message: `Unsupported protocol_version: expected ${PROTOCOL_VERSION}`,
        fatal: true,
      } satisfies ErrorFrame);
      try {
        ws.close(WS_CLOSE_CODES.PROTOCOL_ERROR, "PROTOCOL_ERROR");
      } catch {
        // Ignore
      }
      return;
    }

    // Re-verify device was not revoked during the /agent/connect -> DO -> hello window.
    let revoked = this.isDeviceRevokedTombstone(attachment.deviceId);
    if (!revoked && this.env?.DB) {
      const activeDevice = await getActiveDeviceForUser(
        this.env.DB,
        attachment.userId,
        attachment.deviceId,
      );
      if (!activeDevice) {
        revoked = true;
      }
    }
    if (revoked) {
      this.failPendingCallsForSocket(
        ws,
        ERROR_CODES.DEVICE_REVOKED,
        "Device token has been revoked",
      );
      this.markSocketSuperseded(ws);
      if (ws.readyState === WebSocket.OPEN) {
        this.safeSendJson(ws, {
          type: "error",
          code: ERROR_CODES.DEVICE_REVOKED,
          message: "This device has been revoked by the account owner.",
          fatal: true,
        } satisfies ErrorFrame);
      }
      try {
        ws.close(WS_CLOSE_CODES.DEVICE_REVOKED, "DEVICE_REVOKED");
      } catch {
        // Ignore if already closed
      }
      this.ctx.storage.sql.exec("DELETE FROM machines WHERE device_id = ?", attachment.deviceId);
      logEvent("warn", "agent_hello_rejected_revoked", {
        user_id: attachment.userId,
        device_id: attachment.deviceId,
      });
      return;
    }

    // Re-verify socket is still live after the async D1 lookup in case a newer
    // connection superseded or revoked it while awaiting D1.
    const latestAttachment = this.safeDeserializeAttachment(ws);
    if (
      !latestAttachment?.deviceId ||
      latestAttachment.superseded ||
      ws.readyState !== WebSocket.OPEN ||
      this.isDeviceRevokedTombstone(latestAttachment.deviceId)
    ) {
      return;
    }

    const now = new Date().toISOString();
    const existing = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", latestAttachment.deviceId)
      .toArray()[0];

    // Keep the server-authoritative machine name (e.g. after Web console rename) instead of
    // letting stale Agent local config overwrite it, and cap Agent-supplied metadata lengths.
    const name =
      sanitizeMeta(existing?.name, MAX_MACHINE_NAME_LENGTH) ||
      sanitizeMeta(latestAttachment.name, MAX_MACHINE_NAME_LENGTH) ||
      sanitizeMeta(frame.name, MAX_MACHINE_NAME_LENGTH) ||
      "machine";
    const os = sanitizeMeta(frame.os, MAX_META_SHORT_LENGTH) ?? latestAttachment.os;
    const arch = sanitizeMeta(frame.arch, MAX_META_SHORT_LENGTH) ?? latestAttachment.arch;
    const rawRootDir =
      sanitizeMeta(frame.root_dir, MAX_ROOT_DIR_LENGTH) ?? latestAttachment.rootDir;
    const workspaces = sanitizeWorkspaces(frame.workspaces, rawRootDir);
    const rootDir = rawRootDir ?? workspaces?.[0]?.path;
    const agentVersion =
      sanitizeMeta(frame.agent_version, MAX_META_SHORT_LENGTH) ?? latestAttachment.agentVersion;

    const updatedAttachment: MachineSocketAttachment = {
      ...latestAttachment,
      name,
      os,
      arch,
      rootDir,
      workspaces,
      agentVersion,
    };
    try {
      ws.serializeAttachment(updatedAttachment);
    } catch {
      return;
    }

    const machine = await this.upsertMachine({
      device_id: attachment.deviceId,
      name,
      is_default: existing ? existing.is_default === 1 : false,
      os,
      arch,
      root_dir: rootDir,
      workspaces,
      agent_version: agentVersion,
      online: true,
      connected_at: attachment.connectedAt,
      last_seen_at: now,
    });

    // Best-effort sync of platform metadata / last_seen_at back to D1.
    if (this.env?.DB) {
      this.ctx.waitUntil(
        touchDeviceMetadata(this.env.DB, attachment.deviceId, {
          os,
          arch,
          agentVersion,
        }).catch(() => undefined),
      );
    }

    const ack: HelloAckFrame = {
      type: "hello_ack",
      protocol_version: PROTOCOL_VERSION,
      device_id: attachment.deviceId,
      user_id: attachment.userId,
      name: machine.name,
      is_default: machine.is_default,
      server_time: now,
      heartbeat_interval_sec: HEARTBEAT_INTERVAL_SEC,
    };
    this.safeSendJson(ws, ack);

    logEvent("info", "agent_hello_acked", {
      user_id: attachment.userId,
      device_id: attachment.deviceId,
      is_default: machine.is_default,
    });
  }

  private handleToolResultFrame(
    attachment: MachineSocketAttachment,
    frame: ToolResultFrame,
  ): void {
    if (typeof frame.call_id !== "string" || !frame.call_id) {
      return;
    }
    const pending = this.pendingCalls.get(frame.call_id);
    if (!pending) {
      return;
    }
    // Verify the result originates from the device that was dispatched this call.
    if (pending.deviceId !== attachment.deviceId) {
      return;
    }

    clearTimeout(pending.timer);
    this.pendingCalls.delete(frame.call_id);

    const durationMs =
      typeof frame.duration_ms === "number" && Number.isFinite(frame.duration_ms)
        ? Math.max(0, Math.round(frame.duration_ms))
        : Date.now() - pending.startedAt;

    if (frame.ok) {
      const rawText = typeof frame.text === "string" ? frame.text : "";
      const trunc = truncateToolOutput(rawText, MAX_TOOL_OUTPUT_BYTES);
      pending.resolve({
        ok: true,
        text: trunc.text,
        durationMs,
        truncated: Boolean(frame.truncated || trunc.truncated),
        deviceId: pending.deviceId,
        machineName: pending.machineName,
      });
      return;
    }

    const errCode = (frame.error?.code ?? ERROR_CODES.INTERNAL_ERROR) as ErrorCode;
    const errMsg = frame.error?.message ?? "Tool execution failed on agent";
    pending.resolve({
      ok: false,
      error: { code: errCode, message: errMsg },
      durationMs,
      truncated: Boolean(frame.truncated),
      deviceId: pending.deviceId,
      machineName: pending.machineName,
    });
  }

  private handleErrorFrame(
    attachment: MachineSocketAttachment,
    frame: ErrorFrame,
  ): void {
    logEvent("warn", "agent_error_frame", {
      device_id: attachment.deviceId,
      code: frame.code,
      call_id: frame.call_id ?? null,
    });

    if (frame.call_id) {
      const pending = this.pendingCalls.get(frame.call_id);
      if (pending && pending.deviceId === attachment.deviceId) {
        clearTimeout(pending.timer);
        this.pendingCalls.delete(frame.call_id);
        pending.resolve({
          ok: false,
          error: {
            code: frame.code ?? ERROR_CODES.INTERNAL_ERROR,
            message: frame.message || "Agent reported protocol error",
          },
          durationMs: Date.now() - pending.startedAt,
          deviceId: pending.deviceId,
          machineName: pending.machineName,
        });
      }
    }
  }

  private handleSocketDisconnect(ws: WebSocket): void {
    const attachment = this.safeDeserializeAttachment(ws);
    let deviceId = attachment?.deviceId;
    if (!deviceId) {
      try {
        deviceId = this.ctx.getTags(ws)[0];
      } catch {
        // Ignore if socket is not tracked by Hibernation API
      }
    }
    this.markSocketSuperseded(ws);
    this.failPendingCallsForSocket(
      ws,
      ERROR_CODES.MACHINE_OFFLINE,
      "Machine disconnected while executing tool call",
    );

    if (deviceId) {
      const remaining = this.getLiveSockets(deviceId).filter((s) => s !== ws);
      if (remaining.length === 0) {
        const now = new Date().toISOString();
        this.ctx.storage.sql.exec(
          "UPDATE machines SET online = 0, last_seen_at = ?, updated_at = ? WHERE device_id = ?",
          now,
          now,
          deviceId,
        );
      }
    }
  }

  private failPendingCallsForSocket(
    ws: WebSocket,
    code: ErrorCode,
    message: string,
  ): void {
    for (const [callId, pending] of this.pendingCalls.entries()) {
      if (pending.ws === ws) {
        clearTimeout(pending.timer);
        this.pendingCalls.delete(callId);
        pending.resolve({
          ok: false,
          error: { code, message },
          durationMs: Date.now() - pending.startedAt,
          deviceId: pending.deviceId,
          machineName: pending.machineName,
        });
      }
    }
  }

  private pruneExpiredRevokedDevices(nowIso = new Date().toISOString()): void {
    this.ctx.storage.sql.exec("DELETE FROM revoked_devices WHERE expires_at <= ?", nowIso);
  }

  private recordDeviceRevokedTombstone(deviceId: string): void {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + REVOKED_DEVICE_TOMBSTONE_TTL_MS).toISOString();
    this.pruneExpiredRevokedDevices(nowIso);
    this.ctx.storage.sql.exec(
      `INSERT INTO revoked_devices (device_id, revoked_at, expires_at)
       VALUES (?, ?, ?)
       ON CONFLICT(device_id) DO UPDATE SET
         revoked_at = excluded.revoked_at,
         expires_at = excluded.expires_at`,
      deviceId,
      nowIso,
      expiresIso,
    );
  }

  private isDeviceRevokedTombstone(deviceId: string): boolean {
    const nowIso = new Date().toISOString();
    const row = this.ctx.storage.sql
      .exec<{ device_id: string }>(
        "SELECT device_id FROM revoked_devices WHERE device_id = ? AND expires_at > ? LIMIT 1",
        deviceId,
        nowIso,
      )
      .toArray()[0];
    return Boolean(row);
  }

  private safeDeserializeAttachment(ws: WebSocket): MachineSocketAttachment | null {
    try {
      return (ws.deserializeAttachment() as MachineSocketAttachment | null) ?? null;
    } catch {
      return null;
    }
  }

  private isSocketLive(
    ws: WebSocket,
    attachment?: MachineSocketAttachment | null,
  ): boolean {
    if (ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    const att =
      attachment !== undefined ? attachment : this.safeDeserializeAttachment(ws);
    if (!att?.deviceId || att.superseded) {
      return false;
    }
    return !this.isDeviceRevokedTombstone(att.deviceId);
  }

  private markSocketSuperseded(ws: WebSocket): void {
    try {
      const attachment = this.safeDeserializeAttachment(ws);
      if (attachment && !attachment.superseded) {
        ws.serializeAttachment({
          ...attachment,
          superseded: true,
        } satisfies MachineSocketAttachment);
      }
    } catch {
      // Ignore if socket is already closed and cannot serialize attachment
    }
  }

  private getLiveSockets(deviceId?: string): WebSocket[] {
    const sockets = deviceId ? this.ctx.getWebSockets(deviceId) : this.ctx.getWebSockets();
    return sockets.filter((ws) => this.isSocketLive(ws));
  }

  private isAttachmentNewer(
    candidate: MachineSocketAttachment,
    current: MachineSocketAttachment,
  ): boolean {
    const candMs = candidate.connectedAtMs ?? Date.parse(candidate.connectedAt);
    const currMs = current.connectedAtMs ?? Date.parse(current.connectedAt);
    if (Number.isFinite(candMs) && Number.isFinite(currMs) && candMs !== currMs) {
      return candMs > currMs;
    }
    const candSeq = candidate.connectedSeq ?? 0;
    const currSeq = current.connectedSeq ?? 0;
    if (candSeq !== currSeq) {
      return candSeq > currSeq;
    }
    return candidate.connectedAt > current.connectedAt;
  }

  private getLiveSocketMap(): Map<string, { ws: WebSocket; attachment: MachineSocketAttachment }> {
    const map = new Map<string, { ws: WebSocket; attachment: MachineSocketAttachment }>();
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState !== WebSocket.OPEN) {
        continue;
      }
      const attachment = this.safeDeserializeAttachment(ws);
      if (!this.isSocketLive(ws, attachment) || !attachment) {
        continue;
      }
      const existing = map.get(attachment.deviceId);
      if (!existing || this.isAttachmentNewer(attachment, existing.attachment)) {
        map.set(attachment.deviceId, { ws, attachment });
      }
    }
    return map;
  }

  private resolveTargetMachine(
    requestedMachine?: string,
  ):
    | { ok: true; ws: WebSocket; deviceId: string; machineName: string }
    | { ok: false; error: ProtocolError; deviceId?: string; machineName?: string } {
    const liveMap = this.getLiveSocketMap();
    const rows = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines ORDER BY is_default DESC, name ASC")
      .toArray();

    if (requestedMachine) {
      // 1. Exact match by device_id (globally unique primary key)
      const byId = rows.find((r) => r.device_id === requestedMachine);
      let matchedRow = byId;

      if (!matchedRow) {
        // 2. Case-insensitive exact match by name — reject ambiguous duplicate names explicitly
        const targetLower = requestedMachine.toLowerCase();
        const nameMatches = rows.filter((r) => r.name.toLowerCase() === targetLower);
        if (nameMatches.length > 1) {
          const candidates = nameMatches
            .map(
              (r) =>
                `${r.name} (${r.device_id}, ${liveMap.has(r.device_id) ? "online" : "offline"})`,
            )
            .join(", ");
          return {
            ok: false,
            machineName: requestedMachine,
            error: {
              code: ERROR_CODES.AMBIGUOUS_MACHINE,
              message: `Multiple machines match name '${requestedMachine}': ${candidates}. Specify the exact device_id or rename duplicate machines.`,
            },
          };
        }
        matchedRow = nameMatches[0];
      }

      if (!matchedRow) {
        // Fallback check against live attachments in case row wasn't created yet
        const liveById = liveMap.get(requestedMachine);
        if (liveById) {
          return {
            ok: true,
            ws: liveById.ws,
            deviceId: requestedMachine,
            machineName: liveById.attachment.name,
          };
        }
        const targetLower = requestedMachine.toLowerCase();
        const liveByName = Array.from(liveMap.entries()).filter(
          ([, entry]) => entry.attachment.name.toLowerCase() === targetLower,
        );
        if (liveByName.length > 1) {
          const candidates = liveByName
            .map(([deviceId, entry]) => `${entry.attachment.name} (${deviceId}, online)`)
            .join(", ");
          return {
            ok: false,
            machineName: requestedMachine,
            error: {
              code: ERROR_CODES.AMBIGUOUS_MACHINE,
              message: `Multiple machines match name '${requestedMachine}': ${candidates}. Specify the exact device_id or rename duplicate machines.`,
            },
          };
        }
        if (liveByName.length === 1) {
          const [deviceId, entry] = liveByName[0];
          return {
            ok: true,
            ws: entry.ws,
            deviceId,
            machineName: entry.attachment.name,
          };
        }
        return {
          ok: false,
          error: {
            code: ERROR_CODES.MACHINE_NOT_FOUND,
            message: `Machine '${requestedMachine}' was not found. Call list_machines to see available machines.`,
          },
        };
      }

      const live = liveMap.get(matchedRow.device_id);
      if (!live) {
        return {
          ok: false,
          deviceId: matchedRow.device_id,
          machineName: matchedRow.name,
          error: {
            code: ERROR_CODES.MACHINE_OFFLINE,
            message: `Machine '${matchedRow.name}' (${matchedRow.device_id}) is currently offline.`,
          },
        };
      }

      return {
        ok: true,
        ws: live.ws,
        deviceId: matchedRow.device_id,
        machineName: matchedRow.name,
      };
    }

    // `machine` parameter omitted:
    // 1. Prefer online default machine.
    const defaultRow = rows.find((r) => r.is_default === 1);
    if (defaultRow) {
      const liveDefault = liveMap.get(defaultRow.device_id);
      if (liveDefault) {
        return {
          ok: true,
          ws: liveDefault.ws,
          deviceId: defaultRow.device_id,
          machineName: defaultRow.name,
        };
      }
    }

    // 2. Otherwise, if exactly 1 machine is online, select it automatically.
    if (liveMap.size === 1) {
      const [deviceId, entry] = Array.from(liveMap.entries())[0];
      const row = rows.find((r) => r.device_id === deviceId);
      return {
        ok: true,
        ws: entry.ws,
        deviceId,
        machineName: row?.name ?? entry.attachment.name,
      };
    }

    // 3. Zero machines online.
    if (liveMap.size === 0) {
      return {
        ok: false,
        error: {
          code: ERROR_CODES.NO_MACHINES_ONLINE,
          message:
            "No Tether machines are currently online. Run `tether up` on your machine and try again.",
        },
      };
    }

    // 4. Multiple machines online and no online default set.
    const onlineNames = Array.from(liveMap.entries())
      .map(([deviceId, entry]) => {
        const row = rows.find((r) => r.device_id === deviceId);
        return row?.name ?? entry.attachment.name;
      })
      .sort();

    return {
      ok: false,
      error: {
        code: ERROR_CODES.AMBIGUOUS_MACHINE,
        message: `Multiple machines are online (${onlineNames.join(", ")}) and no online default machine is set. Specify the 'machine' parameter or call list_machines.`,
      },
    };
  }

  private safeSendJson(ws: WebSocket, payload: unknown): void {
    try {
      ws.send(JSON.stringify(payload));
    } catch {
      // Socket already closing/closed
    }
  }

  private parseRowWorkspaces(row: MachineRow): WorkspaceInfo[] | undefined {
    const fallbackRoot = row.root_dir ?? undefined;
    if (row.workspaces_json) {
      try {
        return sanitizeWorkspaces(JSON.parse(row.workspaces_json), fallbackRoot);
      } catch {
        return sanitizeWorkspaces(undefined, fallbackRoot);
      }
    }
    return sanitizeWorkspaces(undefined, fallbackRoot);
  }

  private rowToMachineInfo(row: MachineRow): MachineInfo {
    const workspaces = this.parseRowWorkspaces(row);
    return {
      device_id: row.device_id,
      name: row.name,
      online: row.online === 1,
      is_default: row.is_default === 1,
      os: row.os ?? undefined,
      arch: row.arch ?? undefined,
      root_dir: row.root_dir ?? workspaces?.[0]?.path,
      workspaces,
      agent_version: row.agent_version ?? undefined,
      connected_at: row.connected_at ?? undefined,
      last_seen_at: row.last_seen_at ?? undefined,
    };
  }
}
