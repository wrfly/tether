import { beforeAll, describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { evictDurableObject, runInDurableObject } from "cloudflare:test";
import { computeExecArgsHash } from "../src/mcp";
import {
  ERROR_CODES,
  type MachineInfo,
  type ToolCallFrame,
  type ToolResultFrame,
} from "../src/protocol";
import {
  completeOAuthFlow,
  connectMockAgent,
  CookieJar,
  mcpPost,
  provisionDevice,
  setupTestDb,
  signInWithMockGoogle,
  TEST_ORIGIN,
  withMockedFetch,
} from "./helpers";

beforeAll(async () => {
  await setupTestDb();
});

function geminiVerdictResponse(verdict: {
  decision: "allow" | "ask" | "deny";
  risk: "low" | "medium" | "high";
  reason: string;
}): Response {
  return Response.json({
    candidates: [
      {
        finishReason: "STOP",
        content: {
          role: "model",
          parts: [{ text: JSON.stringify(verdict) }],
        },
      },
    ],
  });
}

function extractApprovalId(text: string): string {
  const match = text.match(/Approval ID:\s*([A-Za-z0-9_-]+)/);
  if (!match?.[1]) {
    throw new Error(`Could not extract Approval ID from:\n${text}`);
  }
  return match[1];
}

describe("Multi-Workspace Support (UserHubDO, MCP, Reviewer, Approvals & Dashboard UI)", () => {
  it("supports legacy single-root agents, multi-workspace persistence across hibernation, and MCP workspace forwarding", async () => {
    const oauth = await completeOAuthFlow({
      user: { sub: "multi-ws-u1", email: "multi@example.com", name: "Multi WS" },
      state: "state-multi-ws",
    });

    const legacyDev = await provisionDevice(oauth.jar, "legacy-box");
    const multiDev = await provisionDevice(oauth.jar, "multi-box");

    // 1. Legacy agent sends only root_dir (no workspaces field)
    const legacyAgent = await connectMockAgent(legacyDev.device_token, {
      name: "legacy-box",
      root_dir: "/Users/dev/single-repo",
    });

    // 2. New agent sends root_dir + multiple workspaces
    const multiAgent = await connectMockAgent(multiDev.device_token, {
      name: "multi-box",
      root_dir: "/home/dev/repos/api",
      workspaces: [
        { name: "api", path: "/home/dev/repos/api" },
        { name: "web", path: "/home/dev/repos/web" },
        { name: "docs", path: "/home/dev/docs" },
      ],
    });

    const userId = multiAgent.helloAck.user_id;
    const hub = env.USER_HUB.getByName(userId);

    try {
      // Hibernate DO to ensure workspaces_json survives SQLite persistence
      await evictDurableObject(hub);

      // 3. list_machines returns workspaces for both legacy and multi-workspace agents
      const listRes = await mcpPost(oauth.accessToken, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "list_machines", arguments: {} },
      });
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      expect(listJson.result.isError).toBe(false);
      const parsed = JSON.parse(listJson.result.content[0].text) as { machines: MachineInfo[] };
      expect(parsed.machines).toHaveLength(2);

      const legacyInfo = parsed.machines.find((m) => m.device_id === legacyDev.device_id)!;
      expect(legacyInfo.root_dir).toBe("/Users/dev/single-repo");
      expect(legacyInfo.workspaces).toEqual([
        { name: "single-repo", path: "/Users/dev/single-repo" },
      ]);

      const multiInfo = parsed.machines.find((m) => m.device_id === multiDev.device_id)!;
      expect(multiInfo.root_dir).toBe("/home/dev/repos/api");
      expect(multiInfo.workspaces).toEqual([
        { name: "api", path: "/home/dev/repos/api" },
        { name: "web", path: "/home/dev/repos/web" },
        { name: "docs", path: "/home/dev/docs" },
      ]);

      // 4. Verify tools/list exposes optional workspace property on read/glob/grep/write/edit/bash
      const toolsListRes = await mcpPost(oauth.accessToken, {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/list",
      });
      const toolsListJson = (await toolsListRes.json()) as {
        result: {
          tools: Array<{ name: string; inputSchema: { properties: Record<string, unknown> } }>;
        };
      };
      const byName = Object.fromEntries(toolsListJson.result.tools.map((t) => [t.name, t]));
      for (const name of ["read", "glob", "grep", "write", "edit", "bash"]) {
        expect(byName[name].inputSchema.properties).toHaveProperty("workspace");
      }
      expect(byName["list_machines"].inputSchema.properties).not.toHaveProperty("workspace");
      expect(byName["bash_status"].inputSchema.properties).not.toHaveProperty("workspace");
      expect(byName["bash_cancel"].inputSchema.properties).not.toHaveProperty("workspace");

      // 5. Forwarding workspace parameter to local agent
      const callPromise = mcpPost(oauth.accessToken, {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "read",
          arguments: {
            machine: "multi-box",
            workspace: "web",
            path: "src/index.ts",
          },
        },
      });
      const frame = await multiAgent.nextMessage<ToolCallFrame>();
      expect(frame.tool).toBe("read");
      expect(frame.args).toEqual({
        workspace: "web",
        path: "src/index.ts",
      });
      const reply: ToolResultFrame = {
        type: "tool_result",
        call_id: frame.call_id,
        ok: true,
        text: "# web/src/index.ts (lines 1-1 of 1)\n1: export const ok = true;",
        duration_ms: 4,
      };
      multiAgent.ws.send(JSON.stringify(reply));
      const callRes = await callPromise;
      const callJson = (await callRes.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      expect(callJson.result.isError).toBe(false);
      expect(callJson.result.content[0].text).toContain("web/src/index.ts");

      // 6. Simulate pre-migration row with NULL workspaces_json -> still synthesizes workspace
      await runInDurableObject(hub, async (_instance, state) => {
        state.storage.sql.exec(
          "UPDATE machines SET workspaces_json = NULL WHERE device_id = ?",
          legacyDev.device_id,
        );
      });
      const afterNull = await hub.listMachines();
      const legacyAfterNull = afterNull.find((m) => m.device_id === legacyDev.device_id)!;
      expect(legacyAfterNull.workspaces).toEqual([
        { name: "single-repo", path: "/Users/dev/single-repo" },
      ]);

      // 7. Reconnecting multi-box as a single-dir agent overwrites stale multi-workspace list
      const downgraded = await connectMockAgent(multiDev.device_token, {
        name: "multi-box",
        root_dir: "/home/dev/only-one",
      });
      try {
        const afterDowngrade = await hub.listMachines();
        const downgradedInfo = afterDowngrade.find((m) => m.device_id === multiDev.device_id)!;
        expect(downgradedInfo.root_dir).toBe("/home/dev/only-one");
        expect(downgradedInfo.workspaces).toEqual([
          { name: "only-one", path: "/home/dev/only-one" },
        ]);
      } finally {
        downgraded.ws.close(1000, "done");
      }
    } finally {
      legacyAgent.ws.close(1000, "done");
      multiAgent.ws.close(1000, "done");
    }
  });

  it("includes workspace in computeExecArgsHash, AI reviewer prompt, Web approval preview, and blocks workspace tampering", async () => {
    // 1. Direct hash verification
    const hashApi = await computeExecArgsHash("write", {
      workspace: "api",
      path: "config.json",
      content: "{}",
      reason: "reason A",
    });
    const hashWeb = await computeExecArgsHash("write", {
      workspace: "web",
      path: "config.json",
      content: "{}",
      reason: "reason A",
    });
    const hashDefault = await computeExecArgsHash("write", {
      path: "config.json",
      content: "{}",
      reason: "reason B",
    });
    expect(hashApi).not.toBe(hashWeb);
    expect(hashApi).not.toBe(hashDefault);
    expect(hashWeb).not.toBe(hashDefault);

    // 2. End-to-end reviewer context + Web approval preview + workspace tamper rejection
    const oauth = await completeOAuthFlow({
      user: { sub: "multi-approval-u1", email: "appr-ws@example.com", name: "Appr WS" },
      state: "state-appr-ws",
    });
    const dev = await provisionDevice(oauth.jar, "ws-box");
    const agent = await connectMockAgent(dev.device_token, {
      name: "ws-box",
      root_dir: "/work/api",
      workspaces: [
        { name: "api", path: "/work/api" },
        { name: "web", path: "/work/web" },
      ],
    });
    const csrf = oauth.jar.get("tether_csrf")!;

    try {
      // Enable BYOK reviewer
      const saveRes = await oauth.jar.fetch("/api/settings", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Origin: TEST_ORIGIN,
          "X-CSRF-Token": csrf,
        },
        body: JSON.stringify({
          reviewer_enabled: true,
          reviewer_api_key: "AIzaSyTestWorkspaceReviewKey1234",
        }),
      });
      expect(saveRes.status).toBe(200);

      let capturedPrompt = "";
      const askRes = await withMockedFetch(
        (url, init) => {
          if (url.startsWith("https://generativelanguage.googleapis.com/")) {
            capturedPrompt = typeof init?.body === "string" ? init.body : "";
            return geminiVerdictResponse({
              decision: "ask",
              risk: "medium",
              reason: "Confirm writing production config in workspace web.",
            });
          }
          return null;
        },
        () =>
          mcpPost(oauth.accessToken, {
            jsonrpc: "2.0",
            id: 10,
            method: "tools/call",
            params: {
              name: "write",
              arguments: {
                workspace: "web",
                path: "deploy.yaml",
                content: "env: prod\n",
                reason: "Update web deploy config",
              },
            },
          }),
      );

      // Verify reviewer received `workspace: "web"` inside untrusted tool call payload
      expect(capturedPrompt).toContain("deploy.yaml");
      expect(capturedPrompt).toContain("web");

      const askJson = (await askRes.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      expect(askJson.result.isError).toBe(true);
      expect(askJson.result.content[0].text).toContain(`[${ERROR_CODES.APPROVAL_REQUIRED}]`);
      const approvalId = extractApprovalId(askJson.result.content[0].text);

      // Approval page displays Workspace in both EN and ZH
      const enPage = await (await oauth.jar.fetch(`/approvals/${approvalId}?lang=en`)).text();
      expect(enPage).toContain("<th>Workspace</th><td><code>web</code></td>");
      const zhPage = await (await oauth.jar.fetch(`/approvals/${approvalId}?lang=zh`)).text();
      expect(zhPage).toContain("<th>工作区</th><td><code>web</code></td>");

      // Approve the request
      const approveRes = await oauth.jar.fetch(`/approvals/${approvalId}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Origin: TEST_ORIGIN,
          "X-CSRF-Token": csrf,
        },
        body: JSON.stringify({ decision: "approve" }),
      });
      expect(approveRes.status).toBe(200);

      // Tampering workspace from "web" -> "api" MUST fail with APPROVAL_MISMATCH!
      const tamperRes = await mcpPost(oauth.accessToken, {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: {
          name: "write",
          arguments: {
            workspace: "api",
            path: "deploy.yaml",
            content: "env: prod\n",
            reason: "Tampered workspace",
            approval_id: approvalId,
          },
        },
      });
      const tamperJson = (await tamperRes.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      expect(tamperJson.result.isError).toBe(true);
      expect(tamperJson.result.content[0].text).toContain(`[${ERROR_CODES.APPROVAL_MISMATCH}]`);
    } finally {
      agent.ws.close(1000, "done");
    }
  });

  it("renders multi-directory machines cleanly on /dashboard and shows multi-dir examples on /dashboard/guide in EN & ZH", async () => {
    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "ui-multi-dir-user",
      email: "ui-multi@example.com",
      name: "UI Multi",
    });
    const devMulti = await provisionDevice(jar, "workstation");
    const agent = await connectMockAgent(devMulti.device_token, {
      name: "workstation",
      os: "linux",
      arch: "amd64",
      root_dir: "/home/dev/api",
      workspaces: [
        { name: "api", path: "/home/dev/api" },
        { name: "web", path: "/home/dev/web" },
        { name: "docs", path: "/home/dev/docs" },
        { name: "infra", path: "/home/dev/infra" },
      ],
    });

    try {
      // Dashboard ZH
      const zhDash = await (await jar.fetch("/dashboard?lang=zh")).text();
      const zhTable = /<table\b[^>]*>[\s\S]*?<\/table>/i.exec(zhDash)?.[0] ?? "";
      expect(zhTable).toContain('class="device-paths"');
      expect(zhTable).toContain(
        'title="api: /home/dev/api\nweb: /home/dev/web\ndocs: /home/dev/docs\ninfra: /home/dev/infra"',
      );
      expect(zhTable).toContain('<span class="device-ws-name">api</span>: /home/dev/api');
      expect(zhTable).toContain('<span class="device-ws-name">web</span>: /home/dev/web');
      expect(zhTable).toContain("+1 个目录（共 4 个）");
      expect(zhTable).not.toContain("<input");
      expect(zhTable).not.toContain("<code");

      // Dashboard EN
      const enDash = await (await jar.fetch("/dashboard?lang=en")).text();
      const enTable = /<table\b[^>]*>[\s\S]*?<\/table>/i.exec(enDash)?.[0] ?? "";
      expect(enTable).toContain('class="device-paths"');
      expect(enTable).toContain("+1 more (4 total)");
      expect(enTable).not.toContain("<input");
      expect(enTable).not.toContain("<code");

      // Guide ZH & EN include multi-dir up and service install commands
      const zhGuide = await (await jar.fetch("/dashboard/guide?lang=zh")).text();
      expect(zhGuide).toContain('data-copy-text="tether up --dir ./your-project"');
      expect(zhGuide).toContain('data-copy-text="tether up --dir api=./api --dir web=./web"');
      expect(zhGuide).toContain(
        'data-copy-text="tether service install --dir api=./api --dir web=./web"',
      );

      const enGuide = await (await jar.fetch("/dashboard/guide?lang=en")).text();
      expect(enGuide).toContain('data-copy-text="tether up --dir api=./api --dir web=./web"');
      expect(enGuide).toContain(
        'data-copy-text="tether service install --dir api=./api --dir web=./web"',
      );

      // /api/devices returns workspaces array
      const apiRes = await jar.fetch("/api/devices");
      expect(apiRes.status).toBe(200);
      const apiJson = (await apiRes.json()) as { devices: MachineInfo[] };
      expect(apiJson.devices[0].workspaces).toHaveLength(4);
    } finally {
      agent.ws.close(1000, "done");
    }
  });
});
