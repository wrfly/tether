import { beforeAll, describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import workerEntry from "../src/index";
import { MAX_OAUTH_STATE_BYTES } from "../src/protocol";
import { pkceS256Challenge, randomBase64Url } from "../src/crypto";
import {
  completeOAuthFlow,
  CookieJar,
  mcpPost,
  setupTestDb,
  TEST_ORIGIN,
  withMockedFetch,
} from "./helpers";

beforeAll(async () => {
  await setupTestDb();
});

describe("OAuth 2.1 Discovery, DCR, PKCE, 8KB state, and upstream IdPs", () => {
  it("serves RFC 9728 Protected Resource Metadata and RFC 8414 AS Metadata", async () => {
    const prRoot = await exports.default.fetch(
      `${TEST_ORIGIN}/.well-known/oauth-protected-resource`,
    );
    expect(prRoot.status).toBe(200);
    const prRootBody = await prRoot.json<{
      resource: string;
      authorization_servers: string[];
      scopes_supported: string[];
      bearer_methods_supported: string[];
    }>();
    expect(prRootBody.resource).toBe(`${TEST_ORIGIN}/mcp`);
    expect(prRootBody.authorization_servers).toContain(TEST_ORIGIN);
    expect(prRootBody.scopes_supported).toContain("mcp:tools");
    expect(prRootBody.bearer_methods_supported).toContain("header");

    const prPath = await exports.default.fetch(
      `${TEST_ORIGIN}/.well-known/oauth-protected-resource/mcp`,
    );
    expect(prPath.status).toBe(200);
    expect(await prPath.json()).toEqual(prRootBody);

    const asMeta = await exports.default.fetch(
      `${TEST_ORIGIN}/.well-known/oauth-authorization-server`,
    );
    expect(asMeta.status).toBe(200);
    const asBody = await asMeta.json<{
      issuer: string;
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
      code_challenge_methods_supported: string[];
      scopes_supported: string[];
    }>();
    expect(asBody.issuer).toBe(TEST_ORIGIN);
    expect(asBody.authorization_endpoint).toBe(`${TEST_ORIGIN}/authorize`);
    expect(asBody.token_endpoint).toBe(`${TEST_ORIGIN}/oauth/token`);
    expect(asBody.registration_endpoint).toBe(`${TEST_ORIGIN}/oauth/register`);
    expect(asBody.code_challenge_methods_supported).toContain("S256");
    expect(asBody.scopes_supported).toContain("mcp:tools");
  });

  it("round-trips an 8 KiB (8192-byte) Gemini state byte-for-byte via KV indirection and supports refresh tokens", async () => {
    // Construct an exact 8,192-byte URL-safe state payload.
    const geminiState = "G".repeat(MAX_OAUTH_STATE_BYTES - 16) + "-END-GEMINI-8K!!";
    expect(new TextEncoder().encode(geminiState).byteLength).toBe(MAX_OAUTH_STATE_BYTES);

    const oauth = await completeOAuthFlow({
      user: {
        sub: "google-8k-user",
        email: "alice8k@example.com",
        name: "Alice 8K",
      },
      state: geminiState,
    });

    // Upstream IdP (Google) MUST only receive the tiny 64-char opaque state, never the 8KB state.
    expect(oauth.upstreamStateSentToIdp.length).toBe(64);
    expect(oauth.upstreamStateSentToIdp).not.toContain("GEMINI");

    // Client redirect MUST receive the exact untouched 8,192-byte Gemini state.
    expect(oauth.returnedState).toBe(geminiState);
    expect(oauth.accessToken).toBeTruthy();
    expect(oauth.refreshToken).toBeTruthy();

    // Verify access token works on /mcp
    const pingRes = await mcpPost(oauth.accessToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "ping",
    });
    expect(pingRes.status).toBe(200);
    expect(await pingRes.json()).toEqual({ jsonrpc: "2.0", id: 1, result: {} });

    // Verify refresh_token grant issues a new valid access token
    const refreshRes = await exports.default.fetch(`${TEST_ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: oauth.refreshToken!,
        client_id: oauth.clientId,
      }).toString(),
    });
    expect(refreshRes.status).toBe(200);
    const refreshed = (await refreshRes.json()) as {
      access_token: string;
      refresh_token?: string;
    };
    expect(refreshed.access_token).toBeTruthy();
    expect(refreshed.access_token).not.toBe(oauth.accessToken);

    const ping2 = await mcpPost(refreshed.access_token, {
      jsonrpc: "2.0",
      id: 2,
      method: "ping",
    });
    expect(ping2.status).toBe(200);
  });

  it("rejects state larger than 8192 bytes and enforces PKCE S256", async () => {
    const redirectUri = "https://gemini.google.com/oauth/callback";
    const regRes = await exports.default.fetch(`${TEST_ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Strict Client",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_post",
      }),
    });
    expect(regRes.status).toBe(201);
    const client = (await regRes.json()) as { client_id: string };

    // 1. Oversized state (8193 bytes) -> rejected with invalid_request redirect
    const verifier = randomBase64Url(32);
    const challenge = await pkceS256Challenge(verifier);
    const oversizedUrl = new URL(`${TEST_ORIGIN}/authorize`);
    oversizedUrl.searchParams.set("response_type", "code");
    oversizedUrl.searchParams.set("client_id", client.client_id);
    oversizedUrl.searchParams.set("redirect_uri", redirectUri);
    oversizedUrl.searchParams.set("state", "x".repeat(MAX_OAUTH_STATE_BYTES + 1));
    oversizedUrl.searchParams.set("code_challenge", challenge);
    oversizedUrl.searchParams.set("code_challenge_method", "S256");

    const oversizedRes = await exports.default.fetch(oversizedUrl.toString(), {
      redirect: "manual",
    });
    expect(oversizedRes.status).toBe(302);
    expect(new URL(oversizedRes.headers.get("Location")!).searchParams.get("error")).toBe(
      "invalid_request",
    );

    // 2. Confidential client omitting PKCE -> rejected with invalid_request redirect (OAuth 2.1)
    const noPkceUrl = new URL(`${TEST_ORIGIN}/authorize`);
    noPkceUrl.searchParams.set("response_type", "code");
    noPkceUrl.searchParams.set("client_id", client.client_id);
    noPkceUrl.searchParams.set("redirect_uri", redirectUri);
    noPkceUrl.searchParams.set("state", "abc");

    const noPkceRes = await exports.default.fetch(noPkceUrl.toString(), {
      redirect: "manual",
    });
    expect(noPkceRes.status).toBe(302);
    expect(new URL(noPkceRes.headers.get("Location")!).searchParams.get("error")).toBe(
      "invalid_request",
    );
  });

  it("handles GitHub upstream OAuth callback with /user/emails fallback and rejects tampered state", async () => {
    const jar = new CookieJar();
    const startRes = await jar.fetch("/auth/github?next=/dashboard");
    expect(startRes.status).toBe(302);
    const ghUrl = new URL(startRes.headers.get("Location")!);
    expect(ghUrl.origin).toBe("https://github.com");
    const state = ghUrl.searchParams.get("state")!;

    // Tampered state must be rejected with 400
    const badCb = await jar.fetch("/oauth/callback/github?code=gh123&state=wrong-state");
    expect(badCb.status).toBe(400);

    // Mock GitHub token + /user (null email) + /user/emails fallback
    const goodCb = await withMockedFetch(
      (url) => {
        if (url === "https://github.com/login/oauth/access_token") {
          return Response.json({ access_token: "gh-access-tok" });
        }
        if (url === "https://api.github.com/user") {
          return Response.json({ id: 424242, login: "octocat", email: null, name: "Octo" });
        }
        if (url === "https://api.github.com/user/emails") {
          return Response.json([
            { email: "octo@github.example", primary: true, verified: true },
          ]);
        }
        return null;
      },
      () =>
        jar.fetch(`/oauth/callback/github?code=gh123&state=${encodeURIComponent(state)}`),
    );
    expect(goodCb.status).toBe(302);
    expect(goodCb.headers.get("Location")).toBe(`${TEST_ORIGIN}/dashboard`);
    expect(jar.get("tether_session")).toBeTruthy();

    // Authenticated dashboard renders user email
    const dashRes = await jar.fetch("/dashboard");
    expect(dashRes.status).toBe(200);
    expect(await dashRes.text()).toContain("octo@github.example");
  });

  it("gates /auth/dev/login strictly behind DEV_MODE === 'true'", async () => {
    // Production/default env (DEV_MODE unset) MUST return 404
    const prodRes = await exports.default.fetch(`${TEST_ORIGIN}/auth/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "hacker@evil.example" }),
    });
    expect(prodRes.status).toBe(404);

    // Explicit DEV_MODE === "true" allows local dev login
    const ctx = createExecutionContext();
    const devEnv = { ...env, DEV_MODE: "true" };
    const devReq = new Request(`${TEST_ORIGIN}/auth/dev/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ email: "localdev@tether.local", name: "Local Dev" }),
    });
    const devRes = await workerEntry.fetch(devReq, devEnv, ctx);
    await waitOnExecutionContext(ctx);
    expect(devRes.status).toBe(200);
    const body = (await devRes.json()) as { ok: boolean; user: { email: string } };
    expect(body.ok).toBe(true);
    expect(body.user.email).toBe("localdev@tether.local");
    const setCookies = devRes.headers.getSetCookie().join("; ");
    expect(setCookies).toContain("tether_session=");
    expect(setCookies).toContain("HttpOnly");
    expect(setCookies).toContain("SameSite=Lax");
  });
});
