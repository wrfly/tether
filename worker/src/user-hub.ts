import { DurableObject } from "cloudflare:workers";
import { decryptSecret, encryptSecret, maskApiKey, resolveSessionSecret } from "./crypto";
import { touchDeviceMetadata } from "./db";
import { logEvent, type TetherEnv } from "./env";
import {
  DEFAULT_APPROVAL_MODE,
  DEFAULT_REVIEWER_MODEL,
  DEFAULT_TOOL_TIMEOUT_MS,
  ERROR_CODES,
  HEARTBEAT_INTERVAL_SEC,
  HEARTBEAT_PING_TEXT,
  HEARTBEAT_PONG_TEXT,
  isApprovalMode,
  isValidReviewerModel,
  MAX_REVIEWER_CUSTOM_RULES_LENGTH,
  MAX_TOOL_OUTPUT_BYTES,
  PROTOCOL_VERSION,
  truncateToolOutput,
  WS_CLOSE_CODES,
  type AgentToolName,
  type ApprovalMode,
  type AuditLogEntry,
  type AuditStatus,
  type ErrorCode,
  type ErrorFrame,
  type HelloAckFrame,
  type HelloFrame,
  type MachineInfo,
  type ProtocolError,
  type ToolCallFrame,
  type ToolCancelFrame,
  type ToolName,
  type ToolResultFrame,
  type UserSettingsPublic,
} from "./protocol";

export const MAX_AUDIT_ROWS = 50;
export const DEFAULT_AUDIT_LIMIT = 10;
const MAX_INCOMING_FRAME_BYTES = 2 * 1024 * 1024; // 2 MiB defensive frame cap
const MAX_MACHINE_NAME_LENGTH = 64;
const MAX_META_SHORT_LENGTH = 32;
const MAX_ROOT_DIR_LENGTH = 512;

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

export interface MachineSocketAttachment {
  deviceId: string;
  userId: string;
  name: string;
  os?: string;
  arch?: string;
  rootDir?: string;
  agentVersion?: string;
  connectedAt: string;
}

interface MachineRow {
  [key: string]: SqlStorageValue;
  device_id: string;
  name: string;
  is_default: number;
  os: string | null;
  arch: string | null;
  root_dir: string | null;
  agent_version: string | null;
  online: number;
  connected_at: string | null;
  last_seen_at: string | null;
  updated_at: string;
}

interface AuditRow {
  [key: string]: SqlStorageValue;
  id: number;
  call_id: string;
  device_id: string | null;
  machine_name: string | null;
  tool_name: string;
  status: string;
  error_code: string | null;
  duration_ms: number;
  truncated: number;
  created_at: string;
}

interface UserSettingsRow {
  [key: string]: SqlStorageValue;
  id: number;
  approval_mode: string;
  reviewer_enabled: number;
  reviewer_model: string;
  reviewer_api_key_enc: string | null;
  reviewer_api_key_hint: string | null;
  reviewer_custom_rules: string;
  updated_at: string;
}

export interface UpdateUserSettingsInput {
  approval_mode?: ApprovalMode;
  reviewer_enabled?: boolean;
  reviewer_model?: string;
  /** Non-empty plaintext API key to encrypt and store; omit/undefined to preserve existing key. */
  reviewer_api_key?: string;
  /** Set true to remove the stored encrypted API key. */
  clear_api_key?: boolean;
  reviewer_custom_rules?: string;
}

export interface ReviewerRuntimeConfig {
  approval_mode: ApprovalMode;
  reviewer_enabled: boolean;
  reviewer_model: string;
  has_api_key: boolean;
  api_key: string | null;
  decrypt_error: boolean;
  reviewer_custom_rules: string;
}

export interface UpsertMachineInput {
  device_id: string;
  name: string;
  is_default?: boolean;
  os?: string;
  arch?: string;
  root_dir?: string;
  agent_version?: string;
  online?: boolean;
  connected_at?: string;
  last_seen_at?: string;
}

export interface RecordAuditInput {
  call_id: string;
  device_id?: string | null;
  machine_name?: string | null;
  tool_name: string;
  status: AuditStatus;
  error_code?: string | null;
  duration_ms: number;
  truncated?: boolean;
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
    `);

    // Upgrade existing DO audit_logs tables created before review_denied/review_error statuses existed.
    const auditTableMeta = this.ctx.storage.sql
      .exec<{ sql: string | null }>(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'audit_logs'",
      )
      .toArray()[0];
    if (auditTableMeta?.sql && !auditTableMeta.sql.includes("review_denied")) {
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(`
          DROP TABLE IF EXISTS audit_logs_v2;
          CREATE TABLE audit_logs_v2 (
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
          INSERT INTO audit_logs_v2 (
            id, call_id, device_id, machine_name, tool_name, status,
            error_code, duration_ms, truncated, created_at
          )
          SELECT
            id, call_id, device_id, machine_name, tool_name, status,
            error_code, duration_ms, truncated, created_at
          FROM audit_logs;
          DROP TABLE audit_logs;
          ALTER TABLE audit_logs_v2 RENAME TO audit_logs;
          CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
            ON audit_logs(created_at DESC);
        `);
      });
    }

    this.pruneAuditLogs();
  }

  private pruneAuditLogs(): void {
    this.ctx.storage.sql.exec(
      `DELETE FROM audit_logs WHERE id NOT IN (
        SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?
      )`,
      MAX_AUDIT_ROWS,
    );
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

    // Supersede any existing WebSocket connections for the same device_id with close code 4002.
    const existingSockets = this.ctx.getWebSockets(deviceId);
    for (const oldWs of existingSockets) {
      this.failPendingCallsForSocket(
        oldWs,
        ERROR_CODES.SESSION_SUPERSEDED,
        "Connection replaced by a newer agent session",
      );
      this.safeSendJson(oldWs, {
        type: "error",
        code: ERROR_CODES.SESSION_SUPERSEDED,
        message: "A newer connection for this device replaced this session.",
        fatal: false,
      } satisfies ErrorFrame);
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

    const now = new Date().toISOString();
    const existingRow = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", deviceId)
      .toArray()[0];

    const resolvedName =
      sanitizeMeta(deviceName, MAX_MACHINE_NAME_LENGTH) ||
      sanitizeMeta(existingRow?.name, MAX_MACHINE_NAME_LENGTH) ||
      "machine";
    const attachment: MachineSocketAttachment = {
      deviceId,
      userId,
      name: resolvedName,
      os: sanitizeMeta(os, MAX_META_SHORT_LENGTH) ?? existingRow?.os ?? undefined,
      arch: sanitizeMeta(arch, MAX_META_SHORT_LENGTH) ?? existingRow?.arch ?? undefined,
      rootDir: sanitizeMeta(existingRow?.root_dir, MAX_ROOT_DIR_LENGTH),
      agentVersion:
        sanitizeMeta(agentVersion, MAX_META_SHORT_LENGTH) ?? existingRow?.agent_version ?? undefined,
      connectedAt: now,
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
      superseded_count: existingSockets.length,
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

    this.ctx.storage.sql.exec(
      `INSERT INTO machines (
        device_id, name, is_default, os, arch, root_dir, agent_version,
        online, connected_at, last_seen_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET
        name = excluded.name,
        is_default = excluded.is_default,
        os = COALESCE(excluded.os, machines.os),
        arch = COALESCE(excluded.arch, machines.arch),
        root_dir = COALESCE(excluded.root_dir, machines.root_dir),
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
        online: this.ctx.getWebSockets(deviceId).length > 0,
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
      for (const ws of this.ctx.getWebSockets(deviceId)) {
        const attachment = ws.deserializeAttachment() as MachineSocketAttachment | null;
        if (attachment) {
          ws.serializeAttachment({ ...attachment, name: nextName } satisfies MachineSocketAttachment);
        }
      }
    }

    const row = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", deviceId)
      .one();
    const live = this.ctx.getWebSockets(deviceId).length > 0;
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
    for (const ws of sockets) {
      this.failPendingCallsForSocket(
        ws,
        ERROR_CODES.DEVICE_REVOKED,
        "Device token has been revoked",
      );
      this.safeSendJson(ws, {
        type: "error",
        code: ERROR_CODES.DEVICE_REVOKED,
        message: "This device has been revoked by the account owner.",
        fatal: true,
      } satisfies ErrorFrame);
      try {
        ws.close(WS_CLOSE_CODES.DEVICE_REVOKED, "DEVICE_REVOKED");
      } catch {
        // Ignore if already closed
      }
    }

    this.ctx.storage.sql.exec("DELETE FROM machines WHERE device_id = ?", deviceId);
    logEvent("info", "agent_device_revoked", {
      device_id: deviceId,
      kicked: sockets.length,
    });
    return { kicked: sockets.length };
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
      await this.recordAudit({
        call_id: params.callId,
        device_id: null,
        machine_name: null,
        tool_name: "list_machines",
        status: "ok",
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

    // Strip `machine` routing argument before forwarding to local Agent.
    const forwardArgs: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(params.args)) {
      if (k !== "machine") {
        forwardArgs[k] = v;
      }
    }

    const resolved = this.resolveTargetMachine(requestedMachine);
    if (!resolved.ok) {
      const durationMs = Date.now() - startedAt;
      await this.recordAudit({
        call_id: params.callId,
        device_id: resolved.deviceId ?? null,
        machine_name: resolved.machineName ?? requestedMachine ?? null,
        tool_name: params.tool,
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
      tool: params.tool,
      args: forwardArgs,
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
        tool: params.tool as AgentToolName,
        startedAt,
        timer,
        resolve,
      });

      try {
        ws.send(JSON.stringify(frame));
      } catch {
        clearTimeout(timer);
        this.pendingCalls.delete(params.callId);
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

    // Metadata-only audit log (NEVER stores args, paths, file contents, or command output).
    const auditStatus: AuditStatus = result.ok
      ? "ok"
      : result.error?.code === ERROR_CODES.TOOL_TIMEOUT
        ? "timeout"
        : result.error?.code === ERROR_CODES.TOOL_CANCELLED
          ? "cancelled"
          : "error";

    await this.recordAudit({
      call_id: params.callId,
      device_id: deviceId,
      machine_name: machineName,
      tool_name: params.tool,
      status: auditStatus,
      error_code: result.ok ? null : (result.error?.code ?? ERROR_CODES.INTERNAL_ERROR),
      duration_ms: result.durationMs,
      truncated: Boolean(result.truncated),
    });

    return result;
  }

  async recordAudit(input: RecordAuditInput): Promise<void> {
    const now = new Date().toISOString();
    this.ctx.storage.sql.exec(
      `INSERT INTO audit_logs (
        call_id, device_id, machine_name, tool_name, status,
        error_code, duration_ms, truncated, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      input.call_id,
      input.device_id ?? null,
      input.machine_name ?? null,
      input.tool_name,
      input.status,
      input.error_code ?? null,
      Math.max(0, Math.round(input.duration_ms)),
      input.truncated ? 1 : 0,
      now,
    );

    this.pruneAuditLogs();
  }

  async getAuditLogs(limit = DEFAULT_AUDIT_LIMIT): Promise<AuditLogEntry[]> {
    const capped = Math.min(Math.max(1, Math.floor(limit)), MAX_AUDIT_ROWS);
    const rows = this.ctx.storage.sql
      .exec<AuditRow>("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", capped)
      .toArray();

    return rows.map((row) => ({
      id: row.id,
      call_id: row.call_id,
      device_id: row.device_id,
      machine_name: row.machine_name,
      tool_name: row.tool_name,
      status: row.status as AuditStatus,
      error_code: row.error_code,
      duration_ms: row.duration_ms,
      truncated: row.truncated === 1,
      created_at: row.created_at,
    }));
  }

  async clearAuditLogs(): Promise<{ deleted: number }> {
    const countRow = this.ctx.storage.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM audit_logs")
      .one();
    const deleted = Number(countRow?.cnt ?? 0);
    if (deleted > 0) {
      this.ctx.storage.sql.exec("DELETE FROM audit_logs");
    }
    return { deleted };
  }

  private getSettingsRow(): UserSettingsRow | undefined {
    return this.ctx.storage.sql
      .exec<UserSettingsRow>("SELECT * FROM user_settings WHERE id = 1")
      .toArray()[0];
  }

  private rowToPublicSettings(row: UserSettingsRow | undefined): UserSettingsPublic {
    if (!row) {
      return {
        approval_mode: DEFAULT_APPROVAL_MODE,
        reviewer_enabled: false,
        reviewer_model: DEFAULT_REVIEWER_MODEL,
        has_api_key: false,
        api_key_hint: null,
        reviewer_custom_rules: "",
        updated_at: null,
      };
    }

    const hasKey = Boolean(row.reviewer_api_key_enc);
    return {
      approval_mode: isApprovalMode(row.approval_mode) ? row.approval_mode : DEFAULT_APPROVAL_MODE,
      reviewer_enabled: row.reviewer_enabled === 1,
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

    const nextMode: ApprovalMode =
      input.approval_mode !== undefined
        ? isApprovalMode(input.approval_mode)
          ? input.approval_mode
          : DEFAULT_APPROVAL_MODE
        : existing && isApprovalMode(existing.approval_mode)
          ? existing.approval_mode
          : DEFAULT_APPROVAL_MODE;

    const nextEnabled: boolean =
      input.reviewer_enabled !== undefined
        ? Boolean(input.reviewer_enabled)
        : existing
          ? existing.reviewer_enabled === 1
          : false;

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

    this.ctx.storage.sql.exec(
      `INSERT INTO user_settings (
        id, approval_mode, reviewer_enabled, reviewer_model,
        reviewer_api_key_enc, reviewer_api_key_hint, reviewer_custom_rules, updated_at
      ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        approval_mode = excluded.approval_mode,
        reviewer_enabled = excluded.reviewer_enabled,
        reviewer_model = excluded.reviewer_model,
        reviewer_api_key_enc = excluded.reviewer_api_key_enc,
        reviewer_api_key_hint = excluded.reviewer_api_key_hint,
        reviewer_custom_rules = excluded.reviewer_custom_rules,
        updated_at = excluded.updated_at`,
      nextMode,
      nextEnabled ? 1 : 0,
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
        approval_mode: pub.approval_mode,
        reviewer_enabled: pub.reviewer_enabled,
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
      approval_mode: pub.approval_mode,
      reviewer_enabled: pub.reviewer_enabled,
      reviewer_model: pub.reviewer_model,
      has_api_key: true,
      api_key: decrypted,
      decrypt_error: decrypted === null,
      reviewer_custom_rules: pub.reviewer_custom_rules,
    };
  }

  override async webSocketMessage(
    ws: WebSocket,
    message: string | ArrayBuffer,
  ): Promise<void> {
    const attachment = ws.deserializeAttachment() as MachineSocketAttachment | null;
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

    const now = new Date().toISOString();
    const existing = this.ctx.storage.sql
      .exec<MachineRow>("SELECT * FROM machines WHERE device_id = ?", attachment.deviceId)
      .toArray()[0];

    // Keep the server-authoritative machine name (e.g. after Web console rename) instead of
    // letting stale Agent local config overwrite it, and cap Agent-supplied metadata lengths.
    const name =
      sanitizeMeta(existing?.name, MAX_MACHINE_NAME_LENGTH) ||
      sanitizeMeta(attachment.name, MAX_MACHINE_NAME_LENGTH) ||
      sanitizeMeta(frame.name, MAX_MACHINE_NAME_LENGTH) ||
      "machine";
    const os = sanitizeMeta(frame.os, MAX_META_SHORT_LENGTH) ?? attachment.os;
    const arch = sanitizeMeta(frame.arch, MAX_META_SHORT_LENGTH) ?? attachment.arch;
    const rootDir = sanitizeMeta(frame.root_dir, MAX_ROOT_DIR_LENGTH) ?? attachment.rootDir;
    const agentVersion =
      sanitizeMeta(frame.agent_version, MAX_META_SHORT_LENGTH) ?? attachment.agentVersion;

    const updatedAttachment: MachineSocketAttachment = {
      ...attachment,
      name,
      os,
      arch,
      rootDir,
      agentVersion,
    };
    ws.serializeAttachment(updatedAttachment);

    const machine = await this.upsertMachine({
      device_id: attachment.deviceId,
      name,
      is_default: existing ? existing.is_default === 1 : false,
      os,
      arch,
      root_dir: rootDir,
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
    const attachment = ws.deserializeAttachment() as MachineSocketAttachment | null;
    this.failPendingCallsForSocket(
      ws,
      ERROR_CODES.MACHINE_OFFLINE,
      "Machine disconnected while executing tool call",
    );

    if (attachment?.deviceId) {
      const remaining = this.ctx
        .getWebSockets(attachment.deviceId)
        .filter((s) => s !== ws);
      if (remaining.length === 0) {
        const now = new Date().toISOString();
        this.ctx.storage.sql.exec(
          "UPDATE machines SET online = 0, last_seen_at = ?, updated_at = ? WHERE device_id = ?",
          now,
          now,
          attachment.deviceId,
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

  private getLiveSocketMap(): Map<string, { ws: WebSocket; attachment: MachineSocketAttachment }> {
    const map = new Map<string, { ws: WebSocket; attachment: MachineSocketAttachment }>();
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as MachineSocketAttachment | null;
      if (attachment?.deviceId) {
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

  private rowToMachineInfo(row: MachineRow): MachineInfo {
    return {
      device_id: row.device_id,
      name: row.name,
      online: row.online === 1,
      is_default: row.is_default === 1,
      os: row.os ?? undefined,
      arch: row.arch ?? undefined,
      root_dir: row.root_dir ?? undefined,
      agent_version: row.agent_version ?? undefined,
      connected_at: row.connected_at ?? undefined,
      last_seen_at: row.last_seen_at ?? undefined,
    };
  }
}
