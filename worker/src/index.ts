import { DurableObject } from "cloudflare:workers";
import {
  HEARTBEAT_PING_TEXT,
  HEARTBEAT_PONG_TEXT,
  MCP_TOOLS,
  PROTOCOL_VERSION,
  type AuditLogEntry,
  type AuditStatus,
  type MachineInfo,
} from "./protocol";

const MAX_AUDIT_ROWS = 1000;

export interface MachineSocketAttachment {
  deviceId: string;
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

/**
 * Per-user coordination Durable Object (SQLite-backed + WebSocket Hibernation).
 *
 * One instance per user, addressed deterministically via `env.USER_HUB.getByName(userId)`.
 */
export class UserHubDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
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
        status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'timeout', 'cancelled')),
        error_code TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
        ON audit_logs(created_at DESC);
    `);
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

  async listMachines(): Promise<MachineInfo[]> {
    const liveIds = new Set<string>();
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as MachineSocketAttachment | null;
      if (attachment?.deviceId) {
        liveIds.add(attachment.deviceId);
      }
    }

    const rows = this.ctx.storage.sql
      .exec<MachineRow>(
        "SELECT * FROM machines ORDER BY is_default DESC, online DESC, name ASC",
      )
      .toArray();

    return rows.map((row) => ({
      ...this.rowToMachineInfo(row),
      online: liveIds.size > 0 ? liveIds.has(row.device_id) : row.online === 1,
    }));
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

    this.ctx.storage.sql.exec(
      `DELETE FROM audit_logs WHERE id NOT IN (
        SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?
      )`,
      MAX_AUDIT_ROWS,
    );
  }

  async getAuditLogs(limit = 50): Promise<AuditLogEntry[]> {
    const capped = Math.min(Math.max(1, limit), 200);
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

  async webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): Promise<void> {
    // Phase 2 will handle hello / tool_result / error frames here.
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    const attachment = ws.deserializeAttachment() as MachineSocketAttachment | null;
    if (attachment?.deviceId && this.ctx.getWebSockets(attachment.deviceId).length <= 1) {
      const now = new Date().toISOString();
      this.ctx.storage.sql.exec(
        "UPDATE machines SET online = 0, last_seen_at = ?, updated_at = ? WHERE device_id = ?",
        now,
        now,
        attachment.deviceId,
      );
    }
    ws.close(code, reason);
  }

  async webSocketError(ws: WebSocket, error: unknown): Promise<void> {
    console.error(
      JSON.stringify({
        message: "user_hub_ws_error",
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    const attachment = ws.deserializeAttachment() as MachineSocketAttachment | null;
    if (attachment?.deviceId && this.ctx.getWebSockets(attachment.deviceId).length <= 1) {
      const now = new Date().toISOString();
      this.ctx.storage.sql.exec(
        "UPDATE machines SET online = 0, last_seen_at = ?, updated_at = ? WHERE device_id = ?",
        now,
        now,
        attachment.deviceId,
      );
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

export default {
  async fetch(request: Request, _env: Env, _ctx: ExecutionContext): Promise<Response> {
    try {
      const url = new URL(request.url);

      if (url.pathname === "/health" && request.method === "GET") {
        return Response.json({
          ok: true,
          service: "tether-gateway",
          protocol_version: PROTOCOL_VERSION,
          tools_count: MCP_TOOLS.length,
        });
      }

      if (url.pathname === "/mcp") {
        if (request.method === "GET") {
          return new Response("Method Not Allowed", {
            status: 405,
            headers: { Allow: "POST, DELETE" },
          });
        }
        if (request.method === "DELETE") {
          return new Response(null, { status: 204 });
        }
        return Response.json(
          { error: "unauthorized", message: "OAuth 2.1 bearer token required" },
          {
            status: 401,
            headers: {
              "WWW-Authenticate": `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource/mcp"`,
            },
          },
        );
      }

      return Response.json({ error: "not_found" }, { status: 404 });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "unhandled_worker_error",
          error: error instanceof Error ? error.message : String(error),
        }),
      );
      return Response.json({ error: "internal_error" }, { status: 500 });
    }
  },
} satisfies ExportedHandler<Env>;
