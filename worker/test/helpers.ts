import { vi } from "vitest";
import { env, exports } from "cloudflare:workers";
import { applyD1Migrations, type D1Migration } from "cloudflare:test";
import { pkceS256Challenge, randomBase64Url } from "../src/crypto";
import {
  PROTOCOL_VERSION,
  type AgentToolName,
  type DeviceCodeResponse,
  type DeviceTokenResponse,
  type HelloAckFrame,
  type HelloFrame,
  type WorkspaceInfo,
} from "../src/protocol";

export const TEST_ORIGIN = "https://tether.example";

export async function setupTestDb(): Promise<void> {
  const migrations = (env as unknown as { TEST_MIGRATIONS: D1Migration[] }).TEST_MIGRATIONS;
  await applyD1Migrations(env.DB, migrations);
}

export class CookieJar {
  private readonly cookies = new Map<string, string>();

  absorb(response: Response): void {
    const rawCookies = response.headers.getSetCookie?.() ?? [];
    for (const raw of rawCookies) {
      const [pair, ...attrs] = raw.split(";").map((s) => s.trim());
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      const maxAgeAttr = attrs.find((a) => a.toLowerCase().startsWith("max-age="));
      if (maxAgeAttr && Number.parseInt(maxAgeAttr.split("=")[1] ?? "", 10) <= 0) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  header(): string {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
  }

  get(name: string): string | undefined {
    const val = this.cookies.get(name);
    return val !== undefined ? decodeURIComponent(val) : undefined;
  }

  async fetch(pathOrUrl: string, init: RequestInit = {}): Promise<Response> {
    const url = pathOrUrl.startsWith("http") ? pathOrUrl : `${TEST_ORIGIN}${pathOrUrl}`;
    const headers = new Headers(init.headers);
    const cookieHeader = this.header();
    if (cookieHeader) {
      headers.set("Cookie", cookieHeader);
    }
    const res = await exports.default.fetch(url, {
      ...init,
      headers,
      redirect: "manual",
    });
    this.absorb(res);
    return res;
  }
}

export async function withMockedFetch<T>(
  handler: (url: string, init?: RequestInit) => Response | Promise<Response> | null,
  fn: () => Promise<T>,
): Promise<T> {
  const realFetch = globalThis.fetch;
  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    // Validate RequestInit against the real workerd Request constructor so
    // unsupported options (e.g. `redirect: "error"` without compat flag) fail
    // in unit tests instead of only in production Workers.
    if (init !== undefined && (typeof input === "string" || input instanceof URL)) {
      new Request(input, init);
    }
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const mocked = await handler(url, init);
    if (mocked) {
      return mocked;
    }
    return realFetch(input, init);
  });
  try {
    return await fn();
  } finally {
    spy.mockRestore();
  }
}

export async function signInWithMockGoogle(
  jar: CookieJar,
  user: { sub: string; email: string; name: string },
  query = "",
): Promise<Response> {
  const startRes = await jar.fetch(`/auth/google${query}`);
  if (startRes.status !== 302) {
    throw new Error(`Expected 302 from /auth/google, got ${startRes.status}`);
  }
  const redirectUrl = new URL(startRes.headers.get("Location")!);
  const upstreamState = redirectUrl.searchParams.get("state")!;

  return withMockedFetch(
    (url) => {
      if (url === "https://oauth2.googleapis.com/token") {
        return Response.json({ access_token: `google-tok-${user.sub}` });
      }
      if (url === "https://openidconnect.googleapis.com/v1/userinfo") {
        return Response.json({
          sub: user.sub,
          email: user.email,
          email_verified: true,
          name: user.name,
          picture: "https://example.com/avatar.png",
        });
      }
      return null;
    },
    () =>
      jar.fetch(
        `/oauth/callback/google?code=mock-google-code&state=${encodeURIComponent(upstreamState)}`,
      ),
  );
}

export interface FullOAuthResult {
  accessToken: string;
  refreshToken?: string;
  clientId: string;
  returnedState: string;
  upstreamStateSentToIdp: string;
  jar: CookieJar;
}

/**
 * Executes a full OAuth 2.1 flow: DCR -> PKCE S256 -> /authorize -> Google IdP ->
 * consent approval -> /oauth/token exchange.
 */
export async function completeOAuthFlow(options: {
  user: { sub: string; email: string; name: string };
  state: string;
  clientName?: string;
  redirectUri?: string;
}): Promise<FullOAuthResult> {
  const redirectUri = options.redirectUri ?? "https://gemini.google.com/oauth/callback";
  const regRes = await exports.default.fetch(`${TEST_ORIGIN}/oauth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: options.clientName ?? "Gemini Test Client",
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    }),
  });
  if (regRes.status !== 201) {
    throw new Error(`DCR failed: ${regRes.status} ${await regRes.text()}`);
  }
  const client = (await regRes.json()) as { client_id: string };

  const codeVerifier = randomBase64Url(32);
  const codeChallenge = await pkceS256Challenge(codeVerifier);

  const jar = new CookieJar();
  const authUrl = new URL(`${TEST_ORIGIN}/authorize`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", client.client_id);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", "mcp:tools");
  authUrl.searchParams.set("state", options.state);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const authPageRes = await jar.fetch(authUrl.toString());
  if (authPageRes.status !== 200) {
    throw new Error(`/authorize GET failed: ${authPageRes.status} ${await authPageRes.text()}`);
  }
  const authHtml = await authPageRes.text();
  const txnMatch = /href="\/auth\/google\?txn=([^"]+)"/.exec(authHtml);
  if (!txnMatch) {
    throw new Error("Could not locate txn link in /authorize HTML");
  }
  const txnId = decodeURIComponent(txnMatch[1]);

  // Start Google login and capture the tiny upstream state sent to Google
  const startRes = await jar.fetch(`/auth/google?txn=${encodeURIComponent(txnId)}`);
  if (startRes.status !== 302) {
    throw new Error(`/auth/google failed: ${startRes.status}`);
  }
  const googleUrl = new URL(startRes.headers.get("Location")!);
  const upstreamStateSentToIdp = googleUrl.searchParams.get("state")!;

  const cbRes = await withMockedFetch(
    (url) => {
      if (url === "https://oauth2.googleapis.com/token") {
        return Response.json({ access_token: `gtok-${options.user.sub}` });
      }
      if (url === "https://openidconnect.googleapis.com/v1/userinfo") {
        return Response.json({ ...options.user, email_verified: true });
      }
      return null;
    },
    () =>
      jar.fetch(
        `/oauth/callback/google?code=g-code&state=${encodeURIComponent(upstreamStateSentToIdp)}`,
      ),
  );
  if (cbRes.status !== 302) {
    throw new Error(`Callback failed: ${cbRes.status} ${await cbRes.text()}`);
  }
  const consentRes = await jar.fetch(cbRes.headers.get("Location")!);
  if (consentRes.status !== 200) {
    throw new Error(`Consent page failed: ${consentRes.status} ${await consentRes.text()}`);
  }
  const consentHtml = await consentRes.text();
  const csrfMatch = /name="csrf_token"\s+value="([^"]+)"/.exec(consentHtml);
  if (!csrfMatch) {
    throw new Error("Missing csrf_token on consent page");
  }

  const approveForm = new URLSearchParams({
    txn_id: txnId,
    csrf_token: csrfMatch[1],
    decision: "approve",
  });
  const approveRes = await jar.fetch("/authorize", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: TEST_ORIGIN,
    },
    body: approveForm.toString(),
  });
  if (approveRes.status !== 302) {
    throw new Error(`Consent approve failed: ${approveRes.status} ${await approveRes.text()}`);
  }

  const clientRedirect = new URL(approveRes.headers.get("Location")!);
  const authCode = clientRedirect.searchParams.get("code")!;
  const returnedState = clientRedirect.searchParams.get("state") ?? "";

  // Exchange authorization code for access_token + refresh_token
  const tokenRes = await exports.default.fetch(`${TEST_ORIGIN}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: authCode,
      client_id: client.client_id,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    }).toString(),
  });
  if (tokenRes.status !== 200) {
    throw new Error(`Token exchange failed: ${tokenRes.status} ${await tokenRes.text()}`);
  }
  const tokenJson = (await tokenRes.json()) as {
    access_token: string;
    refresh_token?: string;
  };

  return {
    accessToken: tokenJson.access_token,
    refreshToken: tokenJson.refresh_token,
    clientId: client.client_id,
    returnedState,
    upstreamStateSentToIdp,
    jar,
  };
}

export async function provisionDevice(
  jar: CookieJar,
  deviceName: string,
  meta: { os?: string; arch?: string; agent_version?: string } = {},
): Promise<DeviceTokenResponse> {
  const codeRes = await exports.default.fetch(`${TEST_ORIGIN}/api/device/code`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      device_name: deviceName,
      os: meta.os ?? "darwin",
      arch: meta.arch ?? "arm64",
      agent_version: meta.agent_version ?? "0.1.0",
    }),
  });
  if (codeRes.status !== 200) {
    throw new Error(`Device code failed: ${codeRes.status}`);
  }
  const codeBody = (await codeRes.json()) as DeviceCodeResponse;

  const csrf = jar.get("tether_csrf")!;
  const approveRes = await jar.fetch("/device", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      Origin: TEST_ORIGIN,
      "X-CSRF-Token": csrf,
    },
    body: JSON.stringify({
      user_code: codeBody.user_code,
      decision: "approve",
      device_name: deviceName,
    }),
  });
  if (approveRes.status !== 200) {
    throw new Error(`Device approve failed: ${approveRes.status} ${await approveRes.text()}`);
  }

  const tokenRes = await exports.default.fetch(`${TEST_ORIGIN}/api/device/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ device_code: codeBody.device_code }),
  });
  if (tokenRes.status !== 200) {
    throw new Error(`Device token failed: ${tokenRes.status} ${await tokenRes.text()}`);
  }
  return (await tokenRes.json()) as DeviceTokenResponse;
}

export interface ConnectedAgent {
  ws: WebSocket;
  helloAck: HelloAckFrame;
  nextMessage: <T = unknown>(timeoutMs?: number) => Promise<T>;
  waitForClose: (timeoutMs?: number) => Promise<{ code: number; reason: string }>;
}

export async function connectMockAgent(
  deviceToken: string,
  helloOpts: {
    name: string;
    os?: string;
    arch?: string;
    root_dir?: string;
    workspaces?: WorkspaceInfo[];
    agent_version?: string;
  },
): Promise<ConnectedAgent> {
  const res = await exports.default.fetch(`${TEST_ORIGIN}/agent/connect`, {
    headers: {
      Upgrade: "websocket",
      Authorization: `Bearer ${deviceToken}`,
      "X-Tether-Protocol": "1",
    },
  });
  if (res.status !== 101 || !res.webSocket) {
    throw new Error(`Agent WS upgrade failed: status=${res.status}`);
  }
  const ws = res.webSocket;
  ws.accept();

  const messageQueue: string[] = [];
  const waiters: Array<(msg: string) => void> = [];
  let closedInfo: { code: number; reason: string } | null = null;
  const closeWaiters: Array<(info: { code: number; reason: string }) => void> = [];

  ws.addEventListener("message", (evt) => {
    const data = typeof evt.data === "string" ? evt.data : "";
    const waiter = waiters.shift();
    if (waiter) {
      waiter(data);
    } else {
      messageQueue.push(data);
    }
  });

  ws.addEventListener("close", (evt) => {
    closedInfo = { code: evt.code, reason: evt.reason };
    while (closeWaiters.length > 0) {
      closeWaiters.shift()!(closedInfo);
    }
  });

  const nextRawMessage = (timeoutMs = 3000): Promise<string> => {
    const queued = messageQueue.shift();
    if (queued !== undefined) {
      return Promise.resolve(queued);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.indexOf(onMsg);
        if (idx >= 0) waiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for WebSocket message after ${timeoutMs}ms`));
      }, timeoutMs);
      const onMsg = (msg: string) => {
        clearTimeout(timer);
        resolve(msg);
      };
      waiters.push(onMsg);
    });
  };

  const nextMessage = async <T = unknown>(timeoutMs = 3000): Promise<T> => {
    const raw = await nextRawMessage(timeoutMs);
    if (raw === "pong") {
      return raw as unknown as T;
    }
    return JSON.parse(raw) as T;
  };

  const waitForClose = (timeoutMs = 3000): Promise<{ code: number; reason: string }> => {
    if (closedInfo) {
      return Promise.resolve(closedInfo);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for WebSocket close after ${timeoutMs}ms`));
      }, timeoutMs);
      closeWaiters.push((info) => {
        clearTimeout(timer);
        resolve(info);
      });
    });
  };

  const hello: HelloFrame = {
    type: "hello",
    protocol_version: PROTOCOL_VERSION,
    name: helloOpts.name,
    os: helloOpts.os ?? "darwin",
    arch: helloOpts.arch ?? "arm64",
    root_dir: helloOpts.root_dir ?? helloOpts.workspaces?.[0]?.path ?? "/Users/alice/workspace",
    ...(helloOpts.workspaces ? { workspaces: helloOpts.workspaces } : {}),
    agent_version: helloOpts.agent_version ?? "0.1.0",
    capabilities: [
      "read",
      "glob",
      "grep",
      "write",
      "edit",
      "bash",
      "bash_status",
    ] as AgentToolName[],
  };
  ws.send(JSON.stringify(hello));
  const helloAck = await nextMessage<HelloAckFrame>();

  return { ws, helloAck, nextMessage, waitForClose };
}

export async function mcpPost(
  accessToken: string,
  payload: unknown,
): Promise<Response> {
  return exports.default.fetch(`${TEST_ORIGIN}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessToken}`,
    },
    body: JSON.stringify(payload),
  });
}
