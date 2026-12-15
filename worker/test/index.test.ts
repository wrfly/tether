import { describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { evictDurableObject, runInDurableObject } from "cloudflare:test";
import {
  ERROR_CODES,
  MAX_TOOL_OUTPUT_BYTES,
  MCP_TOOLS,
  MCP_TOOLS_BY_NAME,
  PROTOCOL_VERSION,
  truncateToolOutput,
} from "../src/protocol";

describe("Tether Gateway Worker scaffold", () => {
  it("responds to GET /health with service metadata", async () => {
    const res = await exports.default.fetch("https://tether.example/health");
    expect(res.status).toBe(200);
    const body = await res.json<{
      ok: boolean;
      service: string;
      protocol_version: number;
      tools_count: number;
    }>();
    expect(body).toEqual({
      ok: true,
      service: "tether-gateway",
      protocol_version: PROTOCOL_VERSION,
      tools_count: 9,
    });
  });

  it("enforces Streamable HTTP methods and Bearer auth on /mcp", async () => {
    const getRes = await exports.default.fetch("https://tether.example/mcp", { method: "GET" });
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("Allow")).toBe("POST, DELETE");

    const delRes = await exports.default.fetch("https://tether.example/mcp", { method: "DELETE" });
    expect(delRes.status).toBe(204);

    const postRes = await exports.default.fetch("https://tether.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(postRes.status).toBe(401);
    expect(postRes.headers.get("WWW-Authenticate")).toContain(
      "/.well-known/oauth-protected-resource/mcp",
    );
  });
});

describe("UserHubDO SQLite persistence and isolation", () => {
  it("persists machines per user with strict tenant isolation and creates no audit_logs table", async () => {
    const userA = env.USER_HUB.getByName("user-a-test");
    const userB = env.USER_HUB.getByName("user-b-test");

    await userA.upsertMachine({
      device_id: "dev-1",
      name: "macbook",
      is_default: true,
      os: "darwin",
      arch: "arm64",
      root_dir: "/Users/alice/workspace",
      agent_version: "0.1.0",
      online: true,
    });

    const machinesA = await userA.listMachines();
    expect(machinesA).toHaveLength(1);
    expect(machinesA[0]).toMatchObject({
      device_id: "dev-1",
      name: "macbook",
      is_default: true,
      online: true,
    });

    // Verify SQLite state survives Durable Object eviction / hibernation.
    await evictDurableObject(userA);
    const machinesAfterEvict = await userA.listMachines();
    expect(machinesAfterEvict).toHaveLength(1);
    expect(machinesAfterEvict[0].name).toBe("macbook");

    // Verify audit_logs table is NOT created.
    const tables = await runInDurableObject(userA, (_instance, state) =>
      state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table'")
        .toArray()
        .map((r) => r.name),
    );
    expect(tables).toContain("machines");
    expect(tables).toContain("user_settings");
    expect(tables).not.toContain("audit_logs");

    // Strict tenant isolation: user B sees none of user A's state.
    expect(await userB.listMachines()).toHaveLength(0);
  });

  it("drops legacy audit_logs tables automatically when UserHubDO initializes", async () => {
    const userLegacy = env.USER_HUB.getByName("user-legacy-audit-drop-test");

    // Simulate a legacy DO SQLite database containing an old audit_logs table and rows.
    await runInDurableObject(userLegacy, (_instance, state) => {
      state.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS audit_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          call_id TEXT NOT NULL,
          tool_name TEXT NOT NULL,
          status TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        INSERT INTO audit_logs (call_id, tool_name, status, created_at)
        VALUES ('legacy-1', 'read', 'ok', '2026-01-01T00:00:00.000Z');
      `);
      const before = state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_logs'")
        .toArray();
      expect(before).toHaveLength(1);
    });

    // Evict and wake DO so constructor initSchema() runs DROP TABLE IF EXISTS audit_logs.
    await evictDurableObject(userLegacy);
    expect(await userLegacy.listMachines()).toEqual([]);

    const afterTables = await runInDurableObject(userLegacy, (_instance, state) =>
      state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table'")
        .toArray()
        .map((r) => r.name),
    );
    expect(afterTables).not.toContain("audit_logs");
    expect(afterTables).not.toContain("audit_logs_v2");
  });
});

describe("Protocol contract and 64 KiB truncation", () => {
  it("exposes all 9 MCP tools with strictly honest read-only vs destructive annotations", () => {
    expect(MCP_TOOLS).toHaveLength(9);

    const readOnlyTools = ["list_machines", "read", "glob", "grep", "bash_status"] as const;
    for (const name of readOnlyTools) {
      const tool = MCP_TOOLS_BY_NAME[name];
      expect(tool.annotations.readOnlyHint).toBe(true);
      expect(tool.annotations.destructiveHint).toBe(false);
      expect(tool.annotations.openWorldHint).toBe(false);
    }

    const destructiveTools = ["write", "edit", "bash", "bash_cancel"] as const;
    for (const name of destructiveTools) {
      const tool = MCP_TOOLS_BY_NAME[name];
      expect(tool.annotations.readOnlyHint).toBe(false);
      expect(tool.annotations.destructiveHint).toBe(true);
      const required = (tool.inputSchema as { required?: string[] }).required ?? [];
      expect(required).toContain("reason");
    }

    expect(ERROR_CODES.PATH_OUTSIDE_ROOT).toBe("PATH_OUTSIDE_ROOT");
  });

  it("truncates oversized UTF-8 text cleanly at 64 KiB boundary", () => {
    const small = truncateToolOutput("hello");
    expect(small.truncated).toBe(false);
    expect(small.text).toBe("hello");

    // Multi-byte UTF-8 characters (3 bytes each) exceeding 64 KiB.
    const big = "中".repeat(30_000);
    const res = truncateToolOutput(big);
    expect(res.truncated).toBe(true);
    expect(res.originalBytes).toBe(90_000);
    const outBytes = new TextEncoder().encode(res.text).byteLength;
    expect(outBytes).toBeLessThanOrEqual(MAX_TOOL_OUTPUT_BYTES);
    expect(res.text).toContain("[truncated:");
    // Ensure no replacement character introduced by splitting a rune.
    expect(res.text).not.toContain("\uFFFD");
  });
});
