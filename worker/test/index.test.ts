import { describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { evictDurableObject } from "cloudflare:test";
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
      tools_count: 8,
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
  it("persists machines and metadata-only audit logs per user", async () => {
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

    await userA.recordAudit({
      call_id: "call-1",
      device_id: "dev-1",
      machine_name: "macbook",
      tool_name: "read",
      status: "ok",
      duration_ms: 14,
      truncated: false,
    });

    const machinesA = await userA.listMachines();
    expect(machinesA).toHaveLength(1);
    expect(machinesA[0]).toMatchObject({
      device_id: "dev-1",
      name: "macbook",
      is_default: true,
      online: true,
    });

    const auditsA = await userA.getAuditLogs(10);
    expect(auditsA).toHaveLength(1);
    expect(auditsA[0]).toMatchObject({
      call_id: "call-1",
      tool_name: "read",
      status: "ok",
      duration_ms: 14,
      truncated: false,
    });

    // Verify SQLite state survives Durable Object eviction / hibernation.
    await evictDurableObject(userA);
    const machinesAfterEvict = await userA.listMachines();
    expect(machinesAfterEvict).toHaveLength(1);
    expect(machinesAfterEvict[0].name).toBe("macbook");

    // Strict tenant isolation: user B sees none of user A's state.
    expect(await userB.listMachines()).toHaveLength(0);
    expect(await userB.getAuditLogs(10)).toHaveLength(0);
  });

  it("caps audit_logs retention at 50 rows, defaults getAuditLogs to 10, and supports clearAuditLogs", async () => {
    const userTrim = env.USER_HUB.getByName("user-audit-cap-test");
    const userOther = env.USER_HUB.getByName("user-audit-other-test");

    await userOther.recordAudit({
      call_id: "other-1",
      device_id: "dev-other",
      machine_name: "other-box",
      tool_name: "read",
      status: "ok",
      duration_ms: 5,
      truncated: false,
    });

    for (let i = 1; i <= 65; i++) {
      await userTrim.recordAudit({
        call_id: `call-${i}`,
        device_id: "dev-1",
        machine_name: "macbook",
        tool_name: "read",
        status: "ok",
        duration_ms: i,
        truncated: false,
      });
    }

    // Default limit is 10, newest first
    const defaultLogs = await userTrim.getAuditLogs();
    expect(defaultLogs).toHaveLength(10);
    expect(defaultLogs[0].call_id).toBe("call-65");
    expect(defaultLogs[9].call_id).toBe("call-56");

    // Requesting > 50 is capped at 50, and older rows (1..15) were trimmed
    const allLogs = await userTrim.getAuditLogs(200);
    expect(allLogs).toHaveLength(50);
    expect(allLogs[0].call_id).toBe("call-65");
    expect(allLogs[49].call_id).toBe("call-16");

    // clearAuditLogs removes all rows for this user without affecting other users
    expect(await userTrim.clearAuditLogs()).toEqual({ deleted: 50 });
    expect(await userTrim.getAuditLogs(50)).toHaveLength(0);
    expect(await userTrim.clearAuditLogs()).toEqual({ deleted: 0 });
    expect(await userOther.getAuditLogs(10)).toHaveLength(1);
  });
});

describe("Protocol contract and 64 KiB truncation", () => {
  it("exposes all 8 MCP tools with strict read-only vs destructive annotations", () => {
    expect(MCP_TOOLS).toHaveLength(8);

    const readOnlyTools = ["list_machines", "read", "glob", "grep", "bash_status"] as const;
    for (const name of readOnlyTools) {
      const tool = MCP_TOOLS_BY_NAME[name];
      expect(tool.annotations.readOnlyHint).toBe(true);
      expect(tool.annotations.destructiveHint).toBe(false);
      expect(tool.annotations.openWorldHint).toBe(false);
    }

    const destructiveTools = ["write", "edit", "bash"] as const;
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
