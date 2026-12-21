import { beforeAll, describe, expect, it } from "vitest";
import { exports } from "cloudflare:workers";
import { parseCookies } from "../src/crypto";
import { getPublicOrigin, isSecureOrigin, type TetherEnv } from "../src/env";
import { MAX_MCP_BATCH_SIZE, mcpApiHandler } from "../src/mcp";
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
} from "./helpers";

beforeAll(async () => {
  await setupTestDb();
});

describe("Security review regression tests (H1, H2, M1, M2, M3, M5)", () => {
  it("[H1] removes inline onclick/script, tightens CSP, and safely renders single-quote & XSS machine names", async () => {
    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "sec-h1-user",
      email: "sec-h1@example.com",
      name: "Sec H1",
    });

    const hostileName = `Alice's Mac');alert(1);//"><img src=x>`;
    const dev = await provisionDevice(jar, hostileName);

    const dashRes = await jar.fetch("/dashboard");
    expect(dashRes.status).toBe(200);

    const csp = dashRes.headers.get("Content-Security-Policy") ?? "";
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain("script-src 'unsafe-inline'");

    const html = await dashRes.text();
    // No inline onclick handlers and no inline <script> blocks
    expect(html).not.toMatch(/\bonclick=/i);
    expect(html).not.toMatch(/<script(?:\s[^>]*)?>\s*[^<\s]/i);
    expect(html).toContain('<script src="/assets/dashboard.js" defer></script>');
    expect(html).toContain(`data-action="rename"`);
    expect(html).toContain(`data-action="revoke"`);
    expect(html).toContain(`data-device-id="${dev.device_id}"`);
    expect(html).toContain(
      `data-device-name="Alice&#39;s Mac&#39;);alert(1);//&quot;&gt;&lt;img src=x&gt;"`,
    );
    expect(html).not.toContain("<img src=x>");

    // External same-origin dashboard script is served cleanly with event delegation, CORP, and HEAD support
    const jsRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/dashboard.js`);
    expect(jsRes.status).toBe(200);
    expect(jsRes.headers.get("Content-Type")).toContain("application/javascript");
    expect(jsRes.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
    const jsBody = await jsRes.text();
    expect(jsBody).toContain("addEventListener('click'");
    expect(jsBody).toContain("button[data-action]");
    expect(jsBody).toContain('meta[name="csrf-token"]');

    const headJsRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/dashboard.js`, {
      method: "HEAD",
    });
    expect(headJsRes.status).toBe(200);
    expect(headJsRes.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
    expect(headJsRes.headers.get("Content-Length")).toBe(
      String(new TextEncoder().encode(jsBody).byteLength),
    );
    expect(await headJsRes.text()).toBe("");

    const postJsRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/dashboard.js`, {
      method: "POST",
    });
    expect(postJsRes.status).toBe(405);
    expect(postJsRes.headers.get("Allow")).toBe("GET, HEAD");
  });

  it("[H2] rejects malformed tether_csrf cookies, re-issues 64-hex token, and never interpolates CSRF into <script>", async () => {
    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "sec-h2-user",
      email: "sec-h2@example.com",
      name: "Sec H2",
    });

    const dev = await provisionDevice(jar, "clean-box");
    const sessionCookie = jar.get("tether_session")!;

    // 1. Tossed XSS payload in tether_csrf cookie on GET /dashboard
    const maliciousCsrf = `</script><script>alert(1)</script>`;
    const dashRes = await exports.default.fetch(`${TEST_ORIGIN}/dashboard`, {
      headers: {
        Cookie: `tether_session=${encodeURIComponent(sessionCookie)}; tether_csrf=${encodeURIComponent(maliciousCsrf)}`,
      },
    });
    expect(dashRes.status).toBe(200);
    const html = await dashRes.text();
    expect(html).not.toContain(maliciousCsrf);
    expect(html).not.toContain("const CSRF");

    const metaMatch = /<meta name="csrf-token" content="([^"]+)" \/>/.exec(html);
    expect(metaMatch).not.toBeNull();
    expect(metaMatch![1]).toMatch(/^[0-9a-f]{64}$/);

    const setCookies = dashRes.headers.getSetCookie?.() ?? [];
    const csrfSetCookie = setCookies.find((c) => c.startsWith("tether_csrf="));
    expect(csrfSetCookie).toBeDefined();
    expect(csrfSetCookie).toContain(`tether_csrf=${metaMatch![1]}`);

    // 2. Submitting matching non-64-hex CSRF token in Cookie + header MUST fail with 403
    const forgeRes = await exports.default.fetch(`${TEST_ORIGIN}/api/devices/${dev.device_id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        Cookie: `tether_session=${encodeURIComponent(sessionCookie)}; tether_csrf=not-a-valid-64-hex-token`,
        "X-CSRF-Token": "not-a-valid-64-hex-token",
      },
      body: JSON.stringify({ name: "pwned" }),
    });
    expect(forgeRes.status).toBe(403);
  });

  it("[M1] preserves Web-renamed name across Agent reconnects, caps hello metadata, and returns AMBIGUOUS_MACHINE on duplicate names", async () => {
    const oauth = await completeOAuthFlow({
      user: { sub: "sec-m1-user", email: "sec-m1@example.com", name: "Sec M1" },
      state: "state-m1",
    });

    const dev1 = await provisionDevice(oauth.jar, "orig-mac");
    const firstConn = await connectMockAgent(dev1.device_token, {
      name: "orig-mac",
      root_dir: "/workspace/orig",
    });
    expect(firstConn.helloAck.name).toBe("orig-mac");

    // Rename device from Web console API
    const patchRes = await oauth.jar.fetch(`/api/devices/${dev1.device_id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": oauth.jar.get("tether_csrf")!,
      },
      body: JSON.stringify({ name: "web-renamed-mac" }),
    });
    expect(patchRes.status).toBe(200);

    firstConn.ws.close(1000, "reconnect");
    await firstConn.waitForClose();

    // Agent reconnects with stale local name and oversized metadata fields
    const reconnected = await connectMockAgent(dev1.device_token, {
      name: "orig-mac",
      os: "darwin-" + "x".repeat(200),
      arch: "arm64-" + "y".repeat(200),
      agent_version: "1.0.0-" + "z".repeat(200),
      root_dir: "/" + "a".repeat(1200),
    });

    // Server-authoritative renamed name MUST win over stale Agent hello.name
    expect(reconnected.helloAck.name).toBe("web-renamed-mac");

    const lmRes = await mcpPost(oauth.accessToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "list_machines", arguments: {} },
    });
    const lmBody = (await lmRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(lmBody.result.isError).toBe(false);
    const machines = (JSON.parse(lmBody.result.content[0].text) as { machines: MachineInfo[] })
      .machines;
    const listed = machines.find((m) => m.device_id === dev1.device_id)!;
    expect(listed.name).toBe("web-renamed-mac");
    expect(listed.os!.length).toBeLessThanOrEqual(32);
    expect(listed.arch!.length).toBeLessThanOrEqual(32);
    expect(listed.agent_version!.length).toBeLessThanOrEqual(32);
    expect(listed.root_dir!.length).toBeLessThanOrEqual(512);

    // Duplicate machine names: provision two devices named "dup-box" (only second online)
    const dupA = await provisionDevice(oauth.jar, "dup-box");
    const dupB = await provisionDevice(oauth.jar, "dup-box");
    const connDupB = await connectMockAgent(dupB.device_token, {
      name: "dup-box",
      root_dir: "/tmp/dup-b",
    });

    // Calling by ambiguous name MUST return AMBIGUOUS_MACHINE (never silently route or report MACHINE_OFFLINE)
    const ambigRes = await mcpPost(oauth.accessToken, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "read", arguments: { path: "README.md", machine: "dup-box" } },
    });
    const ambigBody = (await ambigRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(ambigBody.result.isError).toBe(true);
    expect(ambigBody.result.content[0].text).toContain(`[${ERROR_CODES.AMBIGUOUS_MACHINE}]`);
    expect(ambigBody.result.content[0].text).toContain(dupA.device_id);
    expect(ambigBody.result.content[0].text).toContain(dupB.device_id);

    // Addressing by unique device_id still works cleanly
    const directPromise = mcpPost(oauth.accessToken, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "read", arguments: { path: "ok.txt", machine: dupB.device_id } },
    });
    const frame = await connDupB.nextMessage<ToolCallFrame>();
    connDupB.ws.send(
      JSON.stringify({
        type: "tool_result",
        call_id: frame.call_id,
        ok: true,
        text: "1: disambiguated",
        duration_ms: 2,
      } satisfies ToolResultFrame),
    );
    const directBody = (await (await directPromise).json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(directBody.result.isError).toBe(false);
    expect(directBody.result.content[0].text).toBe("1: disambiguated");

    reconnected.ws.close(1000, "done");
    connDupB.ws.close(1000, "done");
  });

  it("[M2] enforces MCP JSON-RPC batch size cap and isolates per-item exceptions with try/catch", async () => {
    const oauth = await completeOAuthFlow({
      user: { sub: "sec-m2-user", email: "sec-m2@example.com", name: "Sec M2" },
      state: "state-m2",
    });

    // Oversized batch (> MAX_MCP_BATCH_SIZE) is rejected with 400 -32600
    const tooLargeBatch = Array.from({ length: MAX_MCP_BATCH_SIZE + 1 }, (_, idx) => ({
      jsonrpc: "2.0",
      id: idx + 1,
      method: "ping",
    }));
    const rejectRes = await mcpPost(oauth.accessToken, tooLargeBatch);
    expect(rejectRes.status).toBe(400);
    const rejectJson = (await rejectRes.json()) as { error: { code: number; message: string } };
    expect(rejectJson.error.code).toBe(-32600);
    expect(rejectJson.error.message).toContain(String(MAX_MCP_BATCH_SIZE));

    // Batch within limit succeeds
    const validBatch = [
      { jsonrpc: "2.0", id: "a", method: "ping" },
      { jsonrpc: "2.0", id: "b", method: "ping" },
    ];
    const okRes = await mcpPost(oauth.accessToken, validBatch);
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as Array<{ id: string; result: unknown }>;
    expect(okJson).toHaveLength(2);

    // Per-item exception inside a batch is caught and converted to JSON-RPC -32603 without failing sibling items
    const fakeEnv = {
      USER_HUB: {
        getByName: () => ({
          invokeTool: async () => {
            throw new Error("simulated DO failure");
          },
        }),
      },
    } as unknown as TetherEnv;
    const fakeCtx = {
      props: { userId: "user-batch-catch" },
    } as unknown as ExecutionContext;
    const req = new Request(`${TEST_ORIGIN}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify([
        { jsonrpc: "2.0", id: 1, method: "ping" },
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_machines", arguments: {} } },
      ]),
    });
    const batchRes = await mcpApiHandler.fetch(
      req as unknown as Parameters<typeof mcpApiHandler.fetch>[0],
      fakeEnv,
      fakeCtx,
    );
    expect(batchRes.status).toBe(200);
    const batchJson = (await batchRes.json()) as Array<{
      id: number;
      result?: unknown;
      error?: { code: number; message: string };
    }>;
    expect(batchJson).toHaveLength(2);
    expect(batchJson[0]).toEqual({ jsonrpc: "2.0", id: 1, result: {} });
    expect(batchJson[1]).toEqual({
      jsonrpc: "2.0",
      id: 2,
      error: { code: -32603, message: "Internal server error" },
    });
  });

  it("[M3] handles malformed percent-encoding in Cookies without throwing 500", async () => {
    const req = new Request(`${TEST_ORIGIN}/`, {
      headers: { Cookie: "bad=%ZZ; ok=hello%20world; trunc=%E0%A4%A" },
    });
    expect(parseCookies(req)).toEqual({
      bad: "%ZZ",
      ok: "hello world",
      trunc: "%E0%A4%A",
    });

    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "sec-m3-user",
      email: "sec-m3@example.com",
      name: "Sec M3",
    });
    const sessionCookie = jar.get("tether_session")!;

    for (const path of [
      "/",
      "/dashboard",
      "/dashboard/guide",
      "/dashboard/settings",
      "/api/devices",
      "/api/settings",
    ]) {
      const res = await exports.default.fetch(`${TEST_ORIGIN}${path}`, {
        headers: {
          Cookie: `malformed=%ZZ; tether_session=${encodeURIComponent(sessionCookie)}`,
        },
      });
      expect(res.status).toBe(200);
    }
  });

  it("[M5] handles non-loopback plaintext HTTP cleanly and never downgrades public origin to loopback/http", async () => {
    // 1. /health works even on plaintext non-loopback HTTP probes
    const healthRes = await exports.default.fetch("http://tether.example/health");
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json<{ ok: boolean }>()).toMatchObject({ ok: true });

    // 2. Safe browser GET on non-loopback HTTP redirects 301 to HTTPS
    const browserRes = await exports.default.fetch("http://tether.example/dashboard?tab=1", {
      redirect: "manual",
    });
    expect(browserRes.status).toBe(301);
    expect(browserRes.headers.get("Location")).toBe("https://tether.example/dashboard?tab=1");

    // 3. API / MCP / WebSocket on non-loopback HTTP are rejected with 400 (never 500)
    const mcpHttpRes = await exports.default.fetch("http://tether.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(mcpHttpRes.status).toBe(400);
    expect(await mcpHttpRes.json<{ error: string }>()).toMatchObject({ error: "https_required" });

    const wsHttpRes = await exports.default.fetch("http://tether.example/agent/connect", {
      headers: { Upgrade: "websocket", Authorization: "Bearer tth_test" },
    });
    expect(wsHttpRes.status).toBe(400);

    // 4. Loopback HTTP continues to work for local development
    const localHealth = await exports.default.fetch("http://127.0.0.1:8787/health");
    expect(localHealth.status).toBe(200);
    const localRoot = await exports.default.fetch("http://127.0.0.1:8787/");
    expect(localRoot.status).toBe(200);

    // 5. Even if GATEWAY_PUBLIC_URL is set to loopback, non-loopback requests never downgrade
    const req = new Request("http://prod.example.com/dashboard");
    const envWithLoopback = { GATEWAY_PUBLIC_URL: "http://127.0.0.1:8787" } as TetherEnv;
    expect(getPublicOrigin(req, envWithLoopback)).toBe("https://prod.example.com");
    expect(isSecureOrigin(req, envWithLoopback)).toBe(true);
  });

  it("[L4] attaches CORS headers to pre-intercepted GET /mcp (405) and DELETE /mcp (204) when Origin is present", async () => {
    const origin = "https://gemini.google.com";

    const getRes = await exports.default.fetch(`${TEST_ORIGIN}/mcp`, {
      method: "GET",
      headers: { Origin: origin },
    });
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("Allow")).toBe("POST, DELETE");
    expect(getRes.headers.get("Access-Control-Allow-Origin")).toBe(origin);
    expect(getRes.headers.get("Access-Control-Allow-Methods")).toContain("POST");
    expect(getRes.headers.get("Vary")).toContain("Origin");

    const delRes = await exports.default.fetch(`${TEST_ORIGIN}/mcp`, {
      method: "DELETE",
      headers: { Origin: origin },
    });
    expect(delRes.status).toBe(204);
    expect(delRes.headers.get("Access-Control-Allow-Origin")).toBe(origin);
    expect(delRes.headers.get("Vary")).toContain("Origin");

    // Without Origin header, Access-Control-Allow-Origin is omitted
    const noOriginRes = await exports.default.fetch(`${TEST_ORIGIN}/mcp`, { method: "DELETE" });
    expect(noOriginRes.status).toBe(204);
    expect(noOriginRes.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });
});
