import { beforeAll, describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import {
  WS_CLOSE_CODES,
  type DeviceCodeResponse,
  type DeviceTokenErrorResponse,
  type DeviceTokenResponse,
  type MachineInfo,
} from "../src/protocol";
import {
  connectMockAgent,
  CookieJar,
  provisionDevice,
  setupTestDb,
  signInWithMockGoogle,
  TEST_ORIGIN,
} from "./helpers";

beforeAll(async () => {
  await setupTestDb();
});

describe("CLI Device Flow & Web Device Management Console", () => {
  it("handles pending, slow_down, atomic single-use redemption, anti-replay, and hash-only storage", async () => {
    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "devflow-user-1",
      email: "devflow1@example.com",
      name: "DevFlow One",
    });

    // 1. Issue device_code & user_code
    const codeRes = await exports.default.fetch(`${TEST_ORIGIN}/api/device/code`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_name: "work-mbp",
        os: "darwin",
        arch: "arm64",
        agent_version: "0.1.0",
      }),
    });
    expect(codeRes.status).toBe(200);
    const issued = (await codeRes.json()) as DeviceCodeResponse;
    expect(issued.user_code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(issued.verification_uri).toBe(`${TEST_ORIGIN}/device`);
    expect(issued.verification_uri_complete).toContain(issued.user_code);
    expect(issued.expires_in).toBe(600);
    expect(issued.interval).toBe(5);

    // 2. First poll -> authorization_pending
    const poll1 = await exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_code: issued.device_code }),
    });
    expect(poll1.status).toBe(400);
    expect(await poll1.json<DeviceTokenErrorResponse>()).toEqual({
      error: "authorization_pending",
      interval: 5,
    });

    // 3. Immediate second poll -> slow_down
    const poll2 = await exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_code: issued.device_code }),
    });
    expect(poll2.status).toBe(400);
    expect(await poll2.json<DeviceTokenErrorResponse>()).toEqual({
      error: "slow_down",
      interval: 10,
    });

    // 4. Unauthenticated GET /device redirects to /login preserving code
    const unauthDevicePage = await exports.default.fetch(
      `${TEST_ORIGIN}/device?code=${issued.user_code}`,
      { redirect: "manual" },
    );
    expect(unauthDevicePage.status).toBe(302);
    expect(unauthDevicePage.headers.get("Location")).toContain("/login?next=");

    // 5. Authenticated GET /device renders approval HTML with CSRF token
    const devicePage = await jar.fetch(`/device?code=${issued.user_code}`);
    expect(devicePage.status).toBe(200);
    const html = await devicePage.text();
    expect(html).toContain(issued.user_code);
    expect(html).toContain("work-mbp");

    // 6. POST /device without valid CSRF is rejected with 403
    const badCsrfRes = await jar.fetch("/device", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: TEST_ORIGIN },
      body: JSON.stringify({
        user_code: issued.user_code,
        decision: "approve",
        csrf_token: "bad-csrf",
      }),
    });
    expect(badCsrfRes.status).toBe(403);

    // 7. Approve with valid CSRF token
    const csrf = jar.get("tether_csrf")!;
    const approveRes = await jar.fetch("/device/decision", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": csrf,
      },
      body: JSON.stringify({
        user_code: issued.user_code,
        decision: "approve",
        device_name: "macbook-pro",
      }),
    });
    expect(approveRes.status).toBe(200);

    // 8. Concurrent double-redemption: ONLY ONE may succeed; the other gets expired_token!
    const [r1, r2] = await Promise.all([
      exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ device_code: issued.device_code }),
      }),
      exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ device_code: issued.device_code }),
      }),
    ]);

    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 400]);

    const okRes = r1.status === 200 ? r1 : r2;
    const failRes = r1.status === 200 ? r2 : r1;
    const redeemed = await okRes.json<DeviceTokenResponse>();
    expect(redeemed.device_token).toMatch(/^tth_[0-9a-f]{64}$/);
    expect(redeemed.device_name).toBe("macbook-pro");
    expect(redeemed.user_email).toBe("devflow1@example.com");
    expect(await failRes.json<DeviceTokenErrorResponse>()).toEqual({ error: "expired_token" });

    // 9. Subsequent replay MUST fail with expired_token
    const replay = await exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_code: issued.device_code }),
    });
    expect(replay.status).toBe(400);
    expect(await replay.json<DeviceTokenErrorResponse>()).toEqual({ error: "expired_token" });

    // 10. Plaintext device_token MUST NOT exist anywhere in D1 tables
    const allDevices = await env.DB.prepare("SELECT * FROM devices").all();
    const allCodes = await env.DB.prepare("SELECT * FROM device_codes").all();
    const serializedDb = JSON.stringify({ devices: allDevices.results, codes: allCodes.results });
    expect(serializedDb).not.toContain(redeemed.device_token);
    expect(serializedDb).not.toContain(issued.device_code);
  });

  it("returns access_denied when user denies a Device Flow code and expired_token when expired", async () => {
    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "devflow-user-deny",
      email: "deny@example.com",
      name: "Deny User",
    });

    const codeRes = await exports.default.fetch(`${TEST_ORIGIN}/api/device/code`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_name: "suspicious-box" }),
    });
    const issued = await codeRes.json<DeviceCodeResponse>();

    const denyRes = await jar.fetch("/device", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": jar.get("tether_csrf")!,
      },
      body: JSON.stringify({ user_code: issued.user_code, decision: "deny" }),
    });
    expect(denyRes.status).toBe(200);

    const pollDenied = await exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_code: issued.device_code }),
    });
    expect(pollDenied.status).toBe(400);
    expect(await pollDenied.json<DeviceTokenErrorResponse>()).toEqual({
      error: "access_denied",
    });

    // Expired code check
    const expCodeRes = await exports.default.fetch(`${TEST_ORIGIN}/api/device/code`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_name: "expiring-box" }),
    });
    const expIssued = await expCodeRes.json<DeviceCodeResponse>();
    await env.DB.prepare("UPDATE device_codes SET expires_at = ? WHERE user_code = ?")
      .bind("2020-01-01T00:00:00.000Z", expIssued.user_code)
      .run();

    const pollExpired = await exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_code: expIssued.device_code }),
    });
    expect(pollExpired.status).toBe(400);
    expect(await pollExpired.json<DeviceTokenErrorResponse>()).toEqual({
      error: "expired_token",
    });
  });

  it("supports Web console device listing, rename, set default, tenant isolation, and revocation kicking WSS with 4001", async () => {
    const jarA = new CookieJar();
    await signInWithMockGoogle(jarA, {
      sub: "console-user-a",
      email: "console-a@example.com",
      name: "Console A",
    });

    const jarB = new CookieJar();
    await signInWithMockGoogle(jarB, {
      sub: "console-user-b",
      email: "console-b@example.com",
      name: "Console B",
    });

    // Unauthenticated API calls rejected with 401
    expect((await exports.default.fetch(`${TEST_ORIGIN}/api/devices`)).status).toBe(401);
    expect((await exports.default.fetch(`${TEST_ORIGIN}/api/audit`)).status).toBe(401);

    const dev1 = await provisionDevice(jarA, "laptop-1");
    const dev2 = await provisionDevice(jarA, "linux-box");
    const agent1 = await connectMockAgent(dev1.device_token, {
      name: "laptop-1",
      root_dir: "/Users/a/proj",
    });

    // GET / renders console HTML with device
    const rootHtmlRes = await jarA.fetch("/");
    expect(rootHtmlRes.status).toBe(200);
    expect(await rootHtmlRes.text()).toContain("laptop-1");

    // GET /api/devices merges live online state
    const listRes = await jarA.fetch("/api/devices");
    expect(listRes.status).toBe(200);
    const { devices } = await listRes.json<{ devices: MachineInfo[] }>();
    expect(devices).toHaveLength(2);
    const listed1 = devices.find((d) => d.device_id === dev1.device_id)!;
    const listed2 = devices.find((d) => d.device_id === dev2.device_id)!;
    expect(listed1.online).toBe(true);
    expect(listed1.is_default).toBe(true);
    expect(listed2.online).toBe(false);
    expect(listed2.is_default).toBe(false);

    // User B cannot rename or delete User A's device
    const crossPatch = await jarB.fetch(`/api/devices/${dev1.device_id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": jarB.get("tether_csrf")!,
      },
      body: JSON.stringify({ name: "hijacked" }),
    });
    expect(crossPatch.status).toBe(404);

    // User A renames dev2 and promotes it to default
    const patchRes = await jarA.fetch(`/api/devices/${dev2.device_id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": jarA.get("tether_csrf")!,
      },
      body: JSON.stringify({ name: "prod-server", is_default: true }),
    });
    expect(patchRes.status).toBe(200);
    const patched = await patchRes.json<{ device: MachineInfo }>();
    expect(patched.device.name).toBe("prod-server");
    expect(patched.device.is_default).toBe(true);

    // Revoking dev1 writes revoked_at in D1 AND kicks live WSS with close code 4001!
    const closePromise = agent1.waitForClose();
    const errFramePromise = agent1.nextMessage<{ type: string; code: string }>();

    const delRes = await jarA.fetch(`/api/devices/${dev1.device_id}`, {
      method: "DELETE",
      headers: {
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": jarA.get("tether_csrf")!,
      },
    });
    expect(delRes.status).toBe(200);
    expect(await delRes.json()).toEqual({ revoked: true, device_id: dev1.device_id });

    const errFrame = await errFramePromise;
    expect(errFrame.type).toBe("error");
    expect(errFrame.code).toBe("DEVICE_REVOKED");

    const closeInfo = await closePromise;
    expect(closeInfo.code).toBe(WS_CLOSE_CODES.DEVICE_REVOKED);

    // Revoked device token cannot reconnect
    const reconnectRes = await exports.default.fetch(`${TEST_ORIGIN}/agent/connect`, {
      headers: {
        Upgrade: "websocket",
        Authorization: `Bearer ${dev1.device_token}`,
      },
    });
    expect(reconnectRes.status).toBe(401);
  });
});
