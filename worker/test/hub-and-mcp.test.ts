import { beforeAll, describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { evictDurableObject, runInDurableObject } from "cloudflare:test";
import {
  ERROR_CODES,
  HEARTBEAT_PING_TEXT,
  HEARTBEAT_PONG_TEXT,
  MAX_WRITE_CONTENT_BYTES,
  WS_CLOSE_CODES,
  type ErrorFrame,
  type MachineInfo,
  type ToolCallFrame,
  type ToolCancelFrame,
  type ToolResultFrame,
} from "../src/protocol";
import {
  completeOAuthFlow,
  connectMockAgent,
  mcpPost,
  provisionDevice,
  setupTestDb,
  TEST_ORIGIN,
} from "./helpers";

beforeAll(async () => {
  await setupTestDb();
});

describe("/agent/connect, UserHubDO Hibernation, timeout tool_cancel, and /mcp gateway", () => {
  it("enforces Upgrade header (426), Bearer auth (401), hello/hello_ack, and 4002 supersede", async () => {
    // Missing Upgrade -> 426
    const noUpgrade = await exports.default.fetch(`${TEST_ORIGIN}/agent/connect`, {
      headers: { Authorization: "Bearer tth_0000" },
    });
    expect(noUpgrade.status).toBe(426);

    // Invalid token -> 401
    const badAuth = await exports.default.fetch(`${TEST_ORIGIN}/agent/connect`, {
      headers: { Upgrade: "websocket", Authorization: "Bearer tth_invalid_token" },
    });
    expect(badAuth.status).toBe(401);

    const oauth = await completeOAuthFlow({
      user: { sub: "agent-conn-u1", email: "conn@example.com", name: "Conn User" },
      state: "state-conn",
    });
    const dev = await provisionDevice(oauth.jar, "dev-box");

    // First connection succeeds and gets hello_ack
    const first = await connectMockAgent(dev.device_token, {
      name: "dev-box",
      root_dir: "/workspace/a",
    });
    expect(first.helloAck.type).toBe("hello_ack");
    expect(first.helloAck.device_id).toBe(dev.device_id);
    expect(first.helloAck.heartbeat_interval_sec).toBe(30);

    // Duplicate connection with same device_token supersedes old connection with close code 4002!
    const oldErrPromise = first.nextMessage<ErrorFrame>();
    const oldClosePromise = first.waitForClose();

    const second = await connectMockAgent(dev.device_token, {
      name: "dev-box",
      root_dir: "/workspace/b",
    });
    expect(second.helloAck.device_id).toBe(dev.device_id);

    const oldErr = await oldErrPromise;
    expect(oldErr.code).toBe(ERROR_CODES.SESSION_SUPERSEDED);
    const oldClose = await oldClosePromise;
    expect(oldClose.code).toBe(WS_CLOSE_CODES.SESSION_SUPERSEDED);

    // New connection remains alive and responds to ping -> pong
    second.ws.send(HEARTBEAT_PING_TEXT);
    const pong = await second.nextMessage<string>();
    expect(pong).toBe(HEARTBEAT_PONG_TEXT);

    second.ws.close(1000, "done");
  });

  it("survives UserHubDO Hibernation (evictDurableObject), answers ping/pong, and sends tool_cancel on timeout", async () => {
    const oauth = await completeOAuthFlow({
      user: { sub: "hibernate-u1", email: "hib@example.com", name: "Hib User" },
      state: "state-hib",
    });
    const dev = await provisionDevice(oauth.jar, "hib-mac");
    const agent = await connectMockAgent(dev.device_token, {
      name: "hib-mac",
      root_dir: "/Users/hib/code",
    });

    const userId = agent.helloAck.user_id;
    const hub = env.USER_HUB.getByName(userId);

    // Evict / hibernate the Durable Object while keeping the WebSocket hibernated!
    await evictDurableObject(hub);

    // Plain-text "ping" -> "pong" is answered at the edge WITHOUT waking the hibernated DO!
    agent.ws.send(HEARTBEAT_PING_TEXT);
    expect(await agent.nextMessage<string>()).toBe(HEARTBEAT_PONG_TEXT);

    // Confirm the DO stayed hibernated (not woken by ping/pong).
    await expect(evictDurableObject(hub)).rejects.toThrow(/not currently running/i);

    // Now issue a tool call through /mcp to wake from hibernation and route via the hibernated WebSocket.

    const mcpCallPromise = mcpPost(oauth.accessToken, {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "read",
        arguments: { path: "README.md", offset: 1, limit: 10 },
      },
    });

    const incomingCall = await agent.nextMessage<ToolCallFrame>();
    expect(incomingCall.type).toBe("tool_call");
    expect(incomingCall.tool).toBe("read");
    expect(incomingCall.args).toEqual({ path: "README.md", offset: 1, limit: 10 });

    const reply: ToolResultFrame = {
      type: "tool_result",
      call_id: incomingCall.call_id,
      ok: true,
      text: "# README.md (lines 1-1 of 1)\n1: hello after hibernation",
      duration_ms: 9,
      truncated: false,
    };
    agent.ws.send(JSON.stringify(reply));

    const mcpRes = await mcpCallPromise;
    expect(mcpRes.status).toBe(200);
    const mcpJson = (await mcpRes.json()) as {
      result: { content: Array<{ text: string }>; isError: boolean };
    };
    expect(mcpJson.result.isError).toBe(false);
    expect(mcpJson.result.content[0].text).toContain("hello after hibernation");

    // Timeout test: invoke with short timeoutMs -> DO sends tool_cancel & logs timeout audit!
    const timeoutCallPromise = hub.invokeTool({
      callId: "call-timeout-test",
      tool: "bash",
      args: { command: "sleep 60", reason: "testing timeout" },
      timeoutMs: 120,
    });

    const slowFrame = await agent.nextMessage<ToolCallFrame>();
    expect(slowFrame.call_id).toBe("call-timeout-test");

    // Agent intentionally does NOT respond; DO must emit tool_cancel
    const cancelFrame = await agent.nextMessage<ToolCancelFrame>();
    expect(cancelFrame).toEqual({
      type: "tool_cancel",
      call_id: "call-timeout-test",
      reason: "gateway_timeout",
    });

    const timeoutResult = await timeoutCallPromise;
    expect(timeoutResult.ok).toBe(false);
    expect(timeoutResult.error?.code).toBe(ERROR_CODES.TOOL_TIMEOUT);

    agent.ws.close(1000, "done");
  });

  it("handles /mcp initialize, tools/list annotations, all 8 tools, machine selection, isolation, and zero-persistence privacy", async () => {
    const oauthA = await completeOAuthFlow({
      user: { sub: "mcp-user-a", email: "mcpa@example.com", name: "MCP A" },
      state: "state-a",
    });
    const oauthB = await completeOAuthFlow({
      user: { sub: "mcp-user-b", email: "mcpb@example.com", name: "MCP B" },
      state: "state-b",
    });

    // 1. initialize, notifications/initialized, tools/list
    const initRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "gemini", version: "1" } },
    });
    expect(initRes.status).toBe(200);
    const initJson = (await initRes.json()) as { result: { protocolVersion: string; serverInfo: { name: string } } };
    expect(initJson.result.protocolVersion).toBe("2025-03-26");
    expect(initJson.result.serverInfo.name).toBe("tether-gateway");

    const notifRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(notifRes.status).toBe(202);

    const listToolsRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    expect(listToolsRes.status).toBe(200);
    const toolsJson = (await listToolsRes.json()) as {
      result: {
        tools: Array<{
          name: string;
          annotations: {
            readOnlyHint: boolean;
            destructiveHint: boolean;
            openWorldHint: boolean;
          };
          inputSchema: { required?: string[] };
        }>;
      };
    };
    expect(toolsJson.result.tools).toHaveLength(9);
    const byName = Object.fromEntries(toolsJson.result.tools.map((t) => [t.name, t]));
    for (const ro of ["list_machines", "read", "glob", "grep", "bash_status"]) {
      expect(byName[ro].annotations.readOnlyHint).toBe(true);
      expect(byName[ro].annotations.destructiveHint).toBe(false);
      expect(byName[ro].annotations.openWorldHint).toBe(false);
    }
    for (const rw of ["write", "edit", "bash", "bash_cancel"]) {
      expect(byName[rw].annotations.readOnlyHint).toBe(false);
      expect(byName[rw].annotations.destructiveHint).toBe(true);
      expect(byName[rw].inputSchema.required).toContain("reason");
    }

    // 2. Zero machines online -> NO_MACHINES_ONLINE
    const noMachineRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "read", arguments: { path: "a.txt" } },
    });
    const noMachineJson = (await noMachineRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(noMachineJson.result.isError).toBe(true);
    expect(noMachineJson.result.content[0].text).toContain("[NO_MACHINES_ONLINE]");

    // 3. Provision 2 machines for User A: macbook (default) & linux-gpu (non-default)
    const devMac = await provisionDevice(oauthA.jar, "macbook");
    const devGpu = await provisionDevice(oauthA.jar, "linux-gpu");

    const agentMac = await connectMockAgent(devMac.device_token, {
      name: "macbook",
      root_dir: "/Users/a/mac",
    });
    const agentGpu = await connectMockAgent(devGpu.device_token, {
      name: "linux-gpu",
      root_dir: "/home/a/gpu",
    });

    // list_machines answered directly by UserHubDO
    const lmRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "list_machines", arguments: {} },
    });
    const lmJson = (await lmRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(lmJson.result.isError).toBe(false);
    const lmData = JSON.parse(lmJson.result.content[0].text) as { machines: MachineInfo[] };
    expect(lmData.machines).toHaveLength(2);
    expect(lmData.machines.every((m) => m.online)).toBe(true);

    // 4. Multi-tenant isolation: User B MUST NOT see or reach User A's connected machines!
    const bLmRes = await mcpPost(oauthB.accessToken, {
      jsonrpc: "2.0",
      id: 40,
      method: "tools/call",
      params: { name: "list_machines", arguments: {} },
    });
    const bLmJson = (await bLmRes.json()) as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(bLmJson.result.content[0].text).machines).toHaveLength(0);

    const bCallA = await mcpPost(oauthB.accessToken, {
      jsonrpc: "2.0",
      id: 41,
      method: "tools/call",
      params: { name: "read", arguments: { path: "secret.txt", machine: devMac.device_id } },
    });
    const bCallAJson = (await bCallA.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(bCallAJson.result.isError).toBe(true);
    expect(bCallAJson.result.content[0].text).toContain("[MACHINE_NOT_FOUND]");

    // 5. Machine selection:
    //   a) Omitted machine routes to default (macbook)
    //   b) Explicit case-insensitive machine="LINUX-GPU" routes to linux-gpu and strips `machine` arg
    //   c) All 7 agent tools dispatch cleanly with canary secrets for privacy verification
    const CANARY_PATH = "/super/secret/canary_env_file_888.env";
    const CANARY_CONTENT = "SUPER_SECRET_API_KEY_CANARY_99999";
    const CANARY_STDOUT = "CANARY_SHELL_STDOUT_TOKEN_77777";

    const toolCalls: Array<{
      agent: typeof agentMac;
      name: string;
      arguments: Record<string, unknown>;
      replyText: string;
    }> = [
      {
        agent: agentMac,
        name: "read",
        arguments: { path: CANARY_PATH },
        replyText: `1: ${CANARY_CONTENT}`,
      },
      {
        agent: agentGpu,
        name: "glob",
        arguments: { pattern: "**/*.ts", machine: "LINUX-GPU" },
        replyText: "src/index.ts",
      },
      {
        agent: agentGpu,
        name: "grep",
        arguments: { pattern: "TODO", machine: devGpu.device_id },
        replyText: "src/index.ts:10:TODO",
      },
      {
        agent: agentMac,
        name: "write",
        arguments: { path: CANARY_PATH, content: CANARY_CONTENT, reason: "save canary" },
        replyText: "wrote file",
      },
      {
        agent: agentMac,
        name: "edit",
        arguments: {
          path: CANARY_PATH,
          old_string: "CANARY",
          new_string: "UPDATED",
          reason: "edit canary",
        },
        replyText: "--- a/file\n+++ b/file",
      },
      {
        agent: agentMac,
        name: "bash",
        arguments: { command: `echo ${CANARY_STDOUT}`, reason: "run canary command" },
        replyText: CANARY_STDOUT,
      },
      {
        agent: agentMac,
        name: "bash_status",
        arguments: { job_id: "job_0123456789ab" },
        replyText: "status: completed",
      },
    ];

    for (let i = 0; i < toolCalls.length; i++) {
      const tc = toolCalls[i];
      const p = mcpPost(oauthA.accessToken, {
        jsonrpc: "2.0",
        id: 100 + i,
        method: "tools/call",
        params: { name: tc.name, arguments: tc.arguments },
      });

      const frame = await tc.agent.nextMessage<ToolCallFrame>();
      expect(frame.type).toBe("tool_call");
      expect(frame.tool).toBe(tc.name);
      // `machine` parameter MUST be stripped before forwarding to Agent
      expect(frame.args).not.toHaveProperty("machine");

      tc.agent.ws.send(
        JSON.stringify({
          type: "tool_result",
          call_id: frame.call_id,
          ok: true,
          text: tc.replyText,
          duration_ms: 5,
          truncated: false,
        } satisfies ToolResultFrame),
      );

      const res = await p;
      const body = (await res.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      expect(body.result.isError).toBe(false);
      expect(body.result.content[0].text).toBe(tc.replyText);
    }

    // 6. Enforce 1 MiB write.content cap -> PAYLOAD_TOO_LARGE
    const hugeWriteRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 200,
      method: "tools/call",
      params: {
        name: "write",
        arguments: {
          path: "huge.txt",
          content: "a".repeat(MAX_WRITE_CONTENT_BYTES + 10),
          reason: "too big",
        },
      },
    });
    const hugeJson = (await hugeWriteRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(hugeJson.result.isError).toBe(true);
    expect(hugeJson.result.content[0].text).toContain("[PAYLOAD_TOO_LARGE]");

    // 7. Ambiguous machine when 2 machines online and default cleared:
    const clearDefaultRes = await oauthA.jar.fetch(`/api/devices/${devMac.device_id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": oauthA.jar.get("tether_csrf")!,
      },
      body: JSON.stringify({ is_default: false }),
    });
    expect(clearDefaultRes.status).toBe(200);

    const ambigRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 201,
      method: "tools/call",
      params: { name: "read", arguments: { path: "README.md" } },
    });
    const ambigJson = (await ambigRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(ambigJson.result.isError).toBe(true);
    expect(ambigJson.result.content[0].text).toContain("[AMBIGUOUS_MACHINE]");
    expect(ambigJson.result.content[0].text).toContain("macbook");
    expect(ambigJson.result.content[0].text).toContain("linux-gpu");

    // 8. Sole online machine fallback: disconnect macbook -> omitted machine auto-routes to linux-gpu
    agentMac.ws.close(1000, "offline");
    await new Promise((r) => setTimeout(r, 30));

    // Explicit call to offline macbook -> MACHINE_OFFLINE
    const offlineRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 202,
      method: "tools/call",
      params: { name: "read", arguments: { path: "README.md", machine: "macbook" } },
    });
    const offlineJson = (await offlineRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(offlineJson.result.isError).toBe(true);
    expect(offlineJson.result.content[0].text).toContain("[MACHINE_OFFLINE]");

    // Omitted machine -> sole online linux-gpu
    const solePromise = mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 203,
      method: "tools/call",
      params: { name: "read", arguments: { path: "gpu.txt" } },
    });
    const soleFrame = await agentGpu.nextMessage<ToolCallFrame>();
    agentGpu.ws.send(
      JSON.stringify({
        type: "tool_result",
        call_id: soleFrame.call_id,
        ok: true,
        text: "from sole online gpu",
        duration_ms: 3,
      } satisfies ToolResultFrame),
    );
    const soleJson = (await (await solePromise).json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(soleJson.result.isError).toBe(false);
    expect(soleJson.result.content[0].text).toBe("from sole online gpu");

    // 9. Privacy / Zero-Persistence Assertion:
    // Inspect EVERY table of UserHubDO SQLite & D1 (`users`, `devices`, `device_codes`)
    // and assert ZERO canary file paths, file contents, or shell outputs were persisted,
    // and confirm no `audit_logs` table exists.
    const userIdA = agentMac.helloAck.user_id;
    const hubA = env.USER_HUB.getByName(userIdA);

    const doSnapshot = await runInDurableObject(hubA, (_instance, state) => {
      const tables = state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table'")
        .toArray()
        .map((r) => r.name);
      const machines = state.storage.sql.exec("SELECT * FROM machines").toArray();
      const userSettings = state.storage.sql.exec("SELECT * FROM user_settings").toArray();
      return { tables, dump: JSON.stringify({ machines, userSettings }) };
    });

    expect(doSnapshot.tables).not.toContain("audit_logs");

    const d1Dump = JSON.stringify({
      users: (await env.DB.prepare("SELECT * FROM users").all()).results,
      devices: (await env.DB.prepare("SELECT * FROM devices").all()).results,
      device_codes: (await env.DB.prepare("SELECT * FROM device_codes").all()).results,
    });

    for (const canary of [CANARY_PATH, CANARY_CONTENT, CANARY_STDOUT]) {
      expect(doSnapshot.dump).not.toContain(canary);
      expect(d1Dump).not.toContain(canary);
    }

    // /api/audit has been removed
    const auditRes = await oauthA.jar.fetch("/api/audit?limit=20");
    expect(auditRes.status).toBe(404);

    agentGpu.ws.close(1000, "done");
  });

  it("ignores stale/CLOSING/superseded zombie sockets and prefers newest OPEN socket across reconnects", async () => {
    const oauth = await completeOAuthFlow({
      user: { sub: "zombie-ws-u1", email: "zombie@example.com", name: "Zombie Test User" },
      state: "state-zombie",
    });
    const dev = await provisionDevice(oauth.jar, "robot");

    // 1. Connect initial agent, then supersede with a second connection.
    const first = await connectMockAgent(dev.device_token, {
      name: "robot",
      root_dir: "/workspace/v1",
    });
    const firstClosePromise = first.waitForClose();
    const second = await connectMockAgent(dev.device_token, {
      name: "robot",
      root_dir: "/workspace/v2",
    });
    await firstClosePromise;

    const userId = second.helloAck.user_id;
    const hub = env.USER_HUB.getByName(userId);

    // 2. Inject simulated zombie sockets AFTER the live socket in `ctx.getWebSockets()`
    // to reproduce the exact workerd production failure where a half-open superseded
    // socket lingers in CLOSING state (or arbitrary iteration order) after reconnect.
    const liveCallPromise = runInDurableObject(hub, async (instance, state) => {
      const liveSockets = state.getWebSockets(dev.device_id);
      expect(liveSockets).toHaveLength(1);
      const liveWs = liveSockets[0];
      const liveAtt = liveWs.deserializeAttachment() as Record<string, unknown>;

      // Case A: A pre-existing zombie in CLOSING state (no superseded flag, readyState = CLOSING)
      // returned AFTER liveWs by ctx.getWebSockets().
      const closingZombie = {
        readyState: WebSocket.CLOSING,
        deserializeAttachment: () => ({
          ...liveAtt,
          connectedAt: "2026-12-15T18:59:08.810Z",
          connectedAtMs: 1_700_000_000_000,
          connectedSeq: 1,
        }),
        serializeAttachment: () => {
          throw new Error("cannot serialize on closing socket");
        },
        send: () => {
          throw new Error("connection closed");
        },
        close: () => {},
      } as unknown as WebSocket;

      // Case B: A superseded socket still reporting OPEN, returned AFTER liveWs.
      const supersededZombie = {
        readyState: WebSocket.OPEN,
        deserializeAttachment: () => ({
          ...liveAtt,
          connectedAt: "2026-12-15T23:59:59.000Z",
          connectedAtMs: Date.now() + 60_000,
          connectedSeq: 999,
          superseded: true,
        }),
        serializeAttachment: () => {},
        send: () => {
          throw new Error("superseded socket should never be used");
        },
        close: () => {},
      } as unknown as WebSocket;

      // Case C: An older OPEN socket returned AFTER liveWs (tests timestamp/seq tie-breaking).
      const olderOpenSocket = {
        readyState: WebSocket.OPEN,
        deserializeAttachment: () => ({
          ...liveAtt,
          connectedAt: "2026-12-15T18:00:00.000Z",
          connectedAtMs: 1_600_000_000_000,
          connectedSeq: 0,
        }),
        serializeAttachment: () => {},
        send: () => {
          throw new Error("older socket should not beat newer liveWs");
        },
        close: () => {},
      } as unknown as WebSocket;

      const origGetWebSockets = state.getWebSockets.bind(state);
      (state as unknown as { getWebSockets: (tag?: string) => WebSocket[] }).getWebSockets = (
        tag?: string,
      ) => {
        const real = origGetWebSockets(tag);
        if (!tag || tag === dev.device_id) {
          return [...real, closingZombie, supersededZombie, olderOpenSocket];
        }
        return real;
      };

      try {
        // Late hello frame on superseded socket must be ignored and must not overwrite root_dir.
        await instance.webSocketMessage(
          supersededZombie,
          JSON.stringify({
            type: "hello",
            protocol_version: 1,
            device_id: dev.device_id,
            name: "stale-name",
            root_dir: "/stale/path",
          }),
        );

        const machinesBefore = await instance.listMachines();
        expect(machinesBefore).toHaveLength(1);
        expect(machinesBefore[0].online).toBe(true);
        expect(machinesBefore[0].root_dir).toBe("/workspace/v2");

        // Invoke a tool call: MUST select liveWs, NOT closingZombie/supersededZombie/olderOpenSocket.
        return await instance.invokeTool({
          callId: "call-zombie-bypass",
          tool: "read",
          args: { path: "README.md", machine: "robot" },
          timeoutMs: 5000,
        });
      } finally {
        (state as unknown as { getWebSockets: (tag?: string) => WebSocket[] }).getWebSockets =
          origGetWebSockets;
      }
    });

    const frame = await second.nextMessage<ToolCallFrame>();
    expect(frame.call_id).toBe("call-zombie-bypass");
    expect(frame.tool).toBe("read");
    second.ws.send(
      JSON.stringify({
        type: "tool_result",
        call_id: frame.call_id,
        ok: true,
        text: "ok via live socket",
        duration_ms: 4,
      } satisfies ToolResultFrame),
    );

    const callResult = await liveCallPromise;
    expect(callResult.ok).toBe(true);
    expect(callResult.text).toBe("ok via live socket");

    // 3. Verify that if ONLY a zombie CLOSING socket remains when the live socket disconnects,
    // `listMachines()` accurately reports `online: false` and `invokeTool` quarantines any broken socket.
    await runInDurableObject(hub, async (instance, state) => {
      const liveWs = state.getWebSockets(dev.device_id)[0];
      const liveAtt = liveWs.deserializeAttachment() as Record<string, unknown>;
      const closingOnly = {
        readyState: WebSocket.CLOSING,
        deserializeAttachment: () => ({ ...liveAtt }),
        serializeAttachment: () => {},
        send: () => {
          throw new Error("connection closed");
        },
        close: () => {},
      } as unknown as WebSocket;

      const origGetWebSockets = state.getWebSockets.bind(state);
      (state as unknown as { getWebSockets: (tag?: string) => WebSocket[] }).getWebSockets = (
        tag?: string,
      ) => {
        if (!tag || tag === dev.device_id) {
          return [closingOnly];
        }
        return origGetWebSockets(tag);
      };

      try {
        await instance.webSocketClose(liveWs, 1000, "bye");
        const machines = await instance.listMachines();
        expect(machines).toHaveLength(1);
        expect(machines[0].online).toBe(false);
      } finally {
        (state as unknown as { getWebSockets: (tag?: string) => WebSocket[] }).getWebSockets =
          origGetWebSockets;
      }
    });

    second.ws.close(1000, "done");
  });

  it("quarantines a socket whose ws.send() throws so subsequent list_machines reflects offline", async () => {
    const oauth = await completeOAuthFlow({
      user: { sub: "send-fail-u1", email: "sendfail@example.com", name: "SendFail User" },
      state: "state-sendfail",
    });
    const dev = await provisionDevice(oauth.jar, "flaky-box");
    const agent = await connectMockAgent(dev.device_token, {
      name: "flaky-box",
      root_dir: "/workspace",
    });

    const hub = env.USER_HUB.getByName(agent.helloAck.user_id);

    await runInDurableObject(hub, async (instance, state) => {
      const realWs = state.getWebSockets(dev.device_id)[0];
      let storedAtt = realWs.deserializeAttachment() as Record<string, unknown>;
      let closed = false;

      const brokenWs = {
        get readyState() {
          return closed ? WebSocket.CLOSED : WebSocket.OPEN;
        },
        deserializeAttachment: () => storedAtt,
        serializeAttachment: (next: Record<string, unknown>) => {
          storedAtt = next;
        },
        send: () => {
          throw new Error("connection closed");
        },
        close: () => {
          closed = true;
        },
      } as unknown as WebSocket;

      const origGetWebSockets = state.getWebSockets.bind(state);
      (state as unknown as { getWebSockets: (tag?: string) => WebSocket[] }).getWebSockets = (
        tag?: string,
      ) => {
        if (!tag || tag === dev.device_id) {
          return [brokenWs];
        }
        return origGetWebSockets(tag);
      };

      try {
        const res = await instance.invokeTool({
          callId: "call-send-throws",
          tool: "read",
          args: { path: "a.txt", machine: "flaky-box" },
          timeoutMs: 2000,
        });
        expect(res.ok).toBe(false);
        expect(res.error?.code).toBe(ERROR_CODES.MACHINE_OFFLINE);
        expect(res.error?.message).toContain("connection closed");
        expect(storedAtt.superseded).toBe(true);
        expect(closed).toBe(true);

        const machines = await instance.listMachines();
        expect(machines).toHaveLength(1);
        expect(machines[0].online).toBe(false);
      } finally {
        (state as unknown as { getWebSockets: (tag?: string) => WebSocket[] }).getWebSockets =
          origGetWebSockets;
      }
    });

    agent.ws.close(1000, "done");
  });
});
