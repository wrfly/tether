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

  it("omits CSP form-action on OAuth consent pages so cross-origin Gemini redirect_uri 302s are never blocked while keeping txn binding strict", async () => {
    const geminiRedirectUri =
      "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test";
    const regRes = await exports.default.fetch(`${TEST_ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Gemini Custom MCP",
        redirect_uris: [geminiRedirectUri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
    });
    expect(regRes.status).toBe(201);
    const client = (await regRes.json()) as { client_id: string };

    const codeVerifier = randomBase64Url(32);
    const codeChallenge = await pkceS256Challenge(codeVerifier);
    const authUrl = new URL(`${TEST_ORIGIN}/authorize`);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", client.client_id);
    authUrl.searchParams.set("redirect_uri", geminiRedirectUri);
    authUrl.searchParams.set("scope", "mcp:tools");
    authUrl.searchParams.set("resource", `${TEST_ORIGIN}/mcp`);
    authUrl.searchParams.set("code_challenge", codeChallenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("state", "gemini-cross-site-state-123");

    // 1. Unauthenticated cross-site entry from Gemini -> sign-in page keeps form-action 'self'
    const jar = new CookieJar();
    const unauthAuthRes = await jar.fetch(`${authUrl.pathname}${authUrl.search}`, {
      headers: { "Sec-Fetch-Site": "cross-site" },
    });
    expect(unauthAuthRes.status).toBe(200);
    expect(unauthAuthRes.headers.get("Content-Security-Policy")).toContain("form-action 'self'");
    const signInHtml = await unauthAuthRes.text();
    const txnMatch = /\/auth\/github\?txn=([^"&]+)/.exec(signInHtml);
    expect(txnMatch).not.toBeNull();
    const txnFromSignIn = decodeURIComponent(txnMatch![1]);

    // 2. Complete GitHub sign-in -> redirects to /authorize/consent?txn=...
    const ghStart = await jar.fetch(`/auth/github?txn=${encodeURIComponent(txnFromSignIn)}`);
    expect(ghStart.status).toBe(302);
    const upstreamState = new URL(ghStart.headers.get("Location")!).searchParams.get("state")!;
    const ghCb = await withMockedFetch(
      (url) => {
        if (url === "https://github.com/login/oauth/access_token") {
          return Response.json({ access_token: "gho_gemini_test" });
        }
        if (url === "https://api.github.com/user") {
          return Response.json({
            id: 909090,
            login: "gemini-tester",
            name: "Gemini Tester",
            email: "gemini-tester@example.com",
            avatar_url: null,
          });
        }
        if (url === "https://api.github.com/user/emails") {
          return Response.json([
            { email: "gemini-tester@example.com", primary: true, verified: true },
          ]);
        }
        return null;
      },
      () =>
        jar.fetch(`/oauth/callback/github?code=gh-code&state=${encodeURIComponent(upstreamState)}`),
    );
    expect(ghCb.status).toBe(302);
    const consentLoc = new URL(ghCb.headers.get("Location")!);
    expect(consentLoc.pathname).toBe("/authorize/consent");

    // 3. Consent page via /authorize/consent MUST omit form-action (while keeping strict script-src/frame-ancestors)
    const consentAfterLogin = await jar.fetch(`${consentLoc.pathname}${consentLoc.search}`);
    expect(consentAfterLogin.status).toBe(200);
    const consentCsp1 = consentAfterLogin.headers.get("Content-Security-Policy") ?? "";
    expect(consentCsp1).not.toContain("form-action");
    expect(consentCsp1).toContain("script-src 'self'");
    expect(consentCsp1).toContain("frame-ancestors 'none'");

    // 4. Already-authenticated cross-site entry to GET /authorize directly renders consent page without form-action
    const directConsentRes = await jar.fetch(`${authUrl.pathname}${authUrl.search}`, {
      headers: { "Sec-Fetch-Site": "cross-site" },
    });
    expect(directConsentRes.status).toBe(200);
    const consentCsp2 = directConsentRes.headers.get("Content-Security-Policy") ?? "";
    expect(consentCsp2).not.toContain("form-action");
    expect(consentCsp2).toContain("script-src 'self'");
    expect(consentCsp2).toContain("frame-ancestors 'none'");
    expect(directConsentRes.headers.get("Referrer-Policy")).toBe("same-origin");

    const consentHtml = await directConsentRes.text();
    const formTxn = /name="txn_id"\s+value="([^"]+)"/.exec(consentHtml)![1];
    const formCsrf = /name="csrf_token"\s+value="([^"]+)"/.exec(consentHtml)![1];
    expect(jar.get("tether_oauth_txn")).toBe(formTxn);

    // 5. POST /authorize Approve -> 302 to oauth-redirect.googleusercontent.com + clears txn cookie
    const approveRes = await jar.fetch("/authorize", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: TEST_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
      },
      body: new URLSearchParams({
        txn_id: formTxn,
        csrf_token: formCsrf,
        decision: "approve",
      }).toString(),
    });
    expect(approveRes.status).toBe(302);
    const redirectBack = new URL(approveRes.headers.get("Location")!);
    expect(redirectBack.origin).toBe("https://oauth-redirect.googleusercontent.com");
    expect(redirectBack.searchParams.get("state")).toBe("gemini-cross-site-state-123");
    const authCode = redirectBack.searchParams.get("code")!;
    expect(authCode).toBeTruthy();

    // 6. Replay of consumed POST /authorize is still rejected by txn binding check (400)
    const replayRes = await jar.fetch("/authorize", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: TEST_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
      },
      body: new URLSearchParams({
        txn_id: formTxn,
        csrf_token: formCsrf,
        decision: "approve",
      }).toString(),
    });
    expect(replayRes.status).toBe(400);

    // 7. Token exchange completes cleanly
    const tokenRes = await exports.default.fetch(`${TEST_ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: authCode,
        redirect_uri: geminiRedirectUri,
        client_id: client.client_id,
        code_verifier: codeVerifier,
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as { access_token?: string };
    expect(tokens.access_token).toBeTruthy();
  });

  it("[L1] only persists verified email from Google and GitHub while keeping (provider, provider_subject) isolation", async () => {
    // 1. Google user with email_verified: false -> created by (provider, provider_subject) with email=null
    const gJar = new CookieJar();
    const gStart = await gJar.fetch("/auth/google?next=/dashboard");
    const gState = new URL(gStart.headers.get("Location")!).searchParams.get("state")!;
    const gCb = await withMockedFetch(
      (url) => {
        if (url === "https://oauth2.googleapis.com/token") {
          return Response.json({ access_token: "g-unverified-tok" });
        }
        if (url === "https://openidconnect.googleapis.com/v1/userinfo") {
          return Response.json({
            sub: "google-unverified-sub-1",
            email: "unverified@google.example",
            email_verified: false,
            name: "Unverified Google",
          });
        }
        return null;
      },
      () =>
        gJar.fetch(`/oauth/callback/google?code=g-code&state=${encodeURIComponent(gState)}`),
    );
    expect(gCb.status).toBe(302);
    const gRow = await env.DB.prepare(
      "SELECT email, name FROM users WHERE provider = 'google' AND provider_subject = ?",
    )
      .bind("google-unverified-sub-1")
      .first<{ email: string | null; name: string | null }>();
    expect(gRow).toEqual({ email: null, name: "Unverified Google" });

    // 2. GitHub user with public /user email unverified -> email=null
    const ghJar = new CookieJar();
    const ghStart = await ghJar.fetch("/auth/github?next=/dashboard");
    const ghState = new URL(ghStart.headers.get("Location")!).searchParams.get("state")!;
    const ghCb = await withMockedFetch(
      (url) => {
        if (url === "https://github.com/login/oauth/access_token") {
          return Response.json({ access_token: "gh-unverified-tok" });
        }
        if (url === "https://api.github.com/user") {
          return Response.json({
            id: 777001,
            login: "unverified-octo",
            email: "spoofed@evil.example",
            name: "Unverified Octo",
          });
        }
        if (url === "https://api.github.com/user/emails") {
          return Response.json([
            { email: "spoofed@evil.example", primary: true, verified: false },
          ]);
        }
        return null;
      },
      () =>
        ghJar.fetch(`/oauth/callback/github?code=gh-code&state=${encodeURIComponent(ghState)}`),
    );
    expect(ghCb.status).toBe(302);
    const ghRow = await env.DB.prepare(
      "SELECT email, name FROM users WHERE provider = 'github' AND provider_subject = ?",
    )
      .bind("777001")
      .first<{ email: string | null; name: string | null }>();
    expect(ghRow).toEqual({ email: null, name: "Unverified Octo" });

    // 3. GitHub user with unverified public email + verified /user/emails -> stores only verified email
    const ghJar2 = new CookieJar();
    const ghStart2 = await ghJar2.fetch("/auth/github?next=/dashboard");
    const ghState2 = new URL(ghStart2.headers.get("Location")!).searchParams.get("state")!;
    const ghCb2 = await withMockedFetch(
      (url) => {
        if (url === "https://github.com/login/oauth/access_token") {
          return Response.json({ access_token: "gh-mixed-tok" });
        }
        if (url === "https://api.github.com/user") {
          return Response.json({
            id: 777002,
            login: "mixed-octo",
            email: "unverified-public@example.com",
            name: "Mixed Octo",
          });
        }
        if (url === "https://api.github.com/user/emails") {
          return Response.json([
            { email: "unverified-public@example.com", primary: false, verified: false },
            { email: "verified-primary@example.com", primary: true, verified: true },
          ]);
        }
        return null;
      },
      () =>
        ghJar2.fetch(`/oauth/callback/github?code=gh-code&state=${encodeURIComponent(ghState2)}`),
    );
    expect(ghCb2.status).toBe(302);
    const ghRow2 = await env.DB.prepare(
      "SELECT email FROM users WHERE provider = 'github' AND provider_subject = ?",
    )
      .bind("777002")
      .first<{ email: string | null }>();
    expect(ghRow2).toEqual({ email: "verified-primary@example.com" });
  });

  it("[L6] POST /auth/logout clears session, CSRF, tether_oauth_txn, and tether_upstream_state cookies", async () => {
    const jar = new CookieJar();
    // Sign in and also start an upstream flow so all four cookies are present.
    const startRes = await jar.fetch("/auth/google?next=/dashboard");
    const state = new URL(startRes.headers.get("Location")!).searchParams.get("state")!;
    await withMockedFetch(
      (url) => {
        if (url === "https://oauth2.googleapis.com/token") {
          return Response.json({ access_token: "logout-tok" });
        }
        if (url === "https://openidconnect.googleapis.com/v1/userinfo") {
          return Response.json({
            sub: "logout-user-l6",
            email: "logout@example.com",
            email_verified: true,
            name: "Logout User",
          });
        }
        return null;
      },
      () =>
        jar.fetch(`/oauth/callback/google?code=c&state=${encodeURIComponent(state)}`),
    );

    const csrf = jar.get("tether_csrf")!;
    const logoutRes = await jar.fetch("/auth/logout", {
      method: "POST",
      headers: {
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": csrf,
      },
    });
    expect(logoutRes.status).toBe(302);
    const setCookies = logoutRes.headers.getSetCookie();
    for (const cookieName of [
      "tether_session",
      "tether_csrf",
      "tether_oauth_txn",
      "tether_upstream_state",
    ]) {
      const clearing = setCookies.find(
        (c) => c.startsWith(`${cookieName}=`) && c.includes("Max-Age=0"),
      );
      expect(clearing, `expected Set-Cookie clearing ${cookieName}`).toBeDefined();
    }
  });
});
