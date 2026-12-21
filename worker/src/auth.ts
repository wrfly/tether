import {
  AuthorizationError,
  authorizationErrorRedirect,
  type AuthRequest,
} from "@cloudflare/workers-oauth-provider";
import {
  buildClearCookie,
  buildCsrfCookie,
  buildSessionCookie,
  CSRF_COOKIE_NAME,
  generateCsrfToken,
  getAuthenticatedSession,
  isSameOriginRequest,
  OAUTH_TXN_COOKIE_NAME,
  parseCookies,
  pkceS256Challenge,
  randomBase64Url,
  randomHex,
  resolveSessionSecret,
  sanitizeNextPath,
  serializeCookie,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  signSessionToken,
  timingSafeEqualStrings,
  UPSTREAM_STATE_COOKIE_NAME,
  verifyCsrf,
  type SessionPayload,
} from "./crypto";
import { getUserById, upsertUser, type UserRecord } from "./db";
import {
  getPublicOrigin,
  isDevMode,
  isSecureOrigin,
  logEvent,
  type IdentityProvider,
  type OAuthUserProps,
  type TetherEnv,
} from "./env";
import { resolvePageLocale, withLocaleCookie } from "./i18n";
import { MAX_OAUTH_STATE_BYTES } from "./protocol";
import {
  htmlResponse,
  renderConsentPage,
  renderErrorPage,
  renderSignInPage,
} from "./ui";

const OAUTH_TXN_TTL_SECONDS = 600;
const UPSTREAM_STATE_TTL_SECONDS = 600;
const SUPPORTED_SCOPES = ["mcp:tools"] as const;

const utf8Encoder = new TextEncoder();

interface StoredOAuthTransaction {
  authRequest: AuthRequest;
  csrfToken: string;
  clientName: string;
  clientDomain?: string;
  redirectHost: string;
  redirectIsLoopback: boolean;
  createdAt: string;
}

interface StoredUpstreamState {
  provider: IdentityProvider;
  txnId?: string;
  next?: string;
  codeVerifier?: string;
  createdAt: string;
}

function isGoogleConfigured(env: TetherEnv): boolean {
  return Boolean(env.GOOGLE_CLIENT_ID?.trim() && env.GOOGLE_CLIENT_SECRET?.trim());
}

function isGitHubConfigured(env: TetherEnv): boolean {
  return Boolean(env.GITHUB_CLIENT_ID?.trim() && env.GITHUB_CLIENT_SECRET?.trim());
}

async function createSessionHeaders(
  user: UserRecord,
  request: Request,
  env: TetherEnv,
): Promise<{ headers: Headers; csrfToken: string }> {
  const secret = resolveSessionSecret(env);
  const nowSec = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    userId: user.id,
    email: user.email,
    name: user.name,
    provider: user.provider,
    sid: randomHex(16),
    exp: nowSec + SESSION_TTL_SECONDS,
  };
  const sessionToken = await signSessionToken(payload, secret);
  const csrfToken = generateCsrfToken();
  const headers = new Headers();
  headers.append("Set-Cookie", buildSessionCookie(sessionToken, request, env));
  headers.append("Set-Cookie", buildCsrfCookie(csrfToken, request, env));
  return { headers, csrfToken };
}

function buildOAuthTxnCookie(txnId: string, request: Request, env: TetherEnv): string {
  return serializeCookie(OAUTH_TXN_COOKIE_NAME, txnId, {
    httpOnly: true,
    secure: isSecureOrigin(request, env),
    sameSite: "Lax",
    path: "/",
    maxAge: OAUTH_TXN_TTL_SECONDS,
  });
}

function buildUpstreamStateCookie(
  state: string,
  request: Request,
  env: TetherEnv,
): string {
  return serializeCookie(UPSTREAM_STATE_COOKIE_NAME, state, {
    httpOnly: true,
    secure: isSecureOrigin(request, env),
    sameSite: "Lax",
    path: "/",
    maxAge: UPSTREAM_STATE_TTL_SECONDS,
  });
}

/**
 * GET /authorize — OAuth 2.1 Authorization Endpoint.
 *
 * Stores the full AuthRequest (including up to 8 KiB Gemini `state`) in OAUTH_KV
 * under a short random `txn_id` so upstream Google/GitHub redirects never touch
 * or truncate the client's `state`.
 */
export async function handleAuthorizeGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const oauthProvider = env.OAUTH_PROVIDER;
  if (!oauthProvider) {
    return htmlResponse(
      renderErrorPage("Configuration Error", "OAuth provider helper is unavailable."),
      500,
    );
  }

  let authRequest: AuthRequest;
  try {
    authRequest = await oauthProvider.parseAuthRequest(request);
  } catch (err) {
    if (err instanceof AuthorizationError) {
      if (err.redirectTo) {
        return Response.redirect(err.redirectTo, 302);
      }
      return htmlResponse(renderErrorPage("Invalid Authorization Request", err.description), 400);
    }
    logEvent("warn", "oauth_parse_auth_request_failed", {
      error: err instanceof Error ? err.message : String(err),
    });
    return htmlResponse(
      renderErrorPage("Invalid Authorization Request", "Could not validate OAuth parameters."),
      400,
    );
  }

  // Enforce Gemini-compatible state upper bound (up to 8,192 UTF-8 bytes).
  const stateBytes = utf8Encoder.encode(authRequest.state).byteLength;
  if (stateBytes > MAX_OAUTH_STATE_BYTES) {
    return Response.redirect(
      authorizationErrorRedirect(
        authRequest,
        "invalid_request",
        `state parameter exceeds maximum size of ${MAX_OAUTH_STATE_BYTES} bytes`,
      ),
      302,
    );
  }

  // Enforce strict OAuth 2.1 PKCE with S256 for all clients.
  if (!authRequest.codeChallenge || authRequest.codeChallengeMethod !== "S256") {
    return Response.redirect(
      authorizationErrorRedirect(
        authRequest,
        "invalid_request",
        "PKCE with code_challenge_method=S256 is required",
      ),
      302,
    );
  }

  const consentDesc = await oauthProvider.describeConsent(authRequest);
  const txnId = randomHex(32);
  const csrfToken = generateCsrfToken();
  const storedTxn: StoredOAuthTransaction = {
    authRequest,
    csrfToken,
    clientName: consentDesc.clientName,
    clientDomain: consentDesc.clientDomain,
    redirectHost: consentDesc.redirectHost,
    redirectIsLoopback: consentDesc.redirectIsLoopback,
    createdAt: new Date().toISOString(),
  };

  await env.OAUTH_KV.put(`oauth_txn:${txnId}`, JSON.stringify(storedTxn), {
    expirationTtl: OAUTH_TXN_TTL_SECONDS,
  });

  const localeCtx = resolvePageLocale(request, env, {
    overrideTogglePath: `/authorize/consent?txn=${encodeURIComponent(txnId)}`,
  });
  const headers = withLocaleCookie(localeCtx);
  headers.append("Set-Cookie", buildOAuthTxnCookie(txnId, request, env));

  const session = await getAuthenticatedSession(request, env);
  if (session) {
    return htmlResponse(
      renderConsentPage({
        clientName: storedTxn.clientName,
        clientDomain: storedTxn.clientDomain,
        redirectHost: storedTxn.redirectHost,
        redirectIsLoopback: storedTxn.redirectIsLoopback,
        scopes: authRequest.scope.length > 0 ? authRequest.scope : [...SUPPORTED_SCOPES],
        userEmail: session.email ?? session.name ?? session.userId,
        txnId,
        csrfToken,
        locale: localeCtx.locale,
        toggleHref: localeCtx.toggleHref,
      }),
      200,
      headers,
      { allowCrossOriginFormRedirect: true },
    );
  }

  return htmlResponse(
    renderSignInPage({
      heading: localeCtx.locale === "zh" ? "登录以授权 Tether" : "Sign in to authorize Tether",
      subtitle:
        localeCtx.locale === "zh"
          ? `登录后可将「${storedTxn.clientName}」连接到你的 Tether 设备。`
          : `Sign in to connect "${storedTxn.clientName}" to your Tether machines.`,
      txnId,
      googleEnabled: isGoogleConfigured(env),
      githubEnabled: isGitHubConfigured(env),
      devMode: isDevMode(env),
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    headers,
  );
}

/**
 * GET /authorize/consent?txn=<txnId> — Renders OAuth consent page after upstream sign-in.
 */
export async function handleAuthorizeConsentGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const localeCtx = resolvePageLocale(request, env);
  const localeHeaders = withLocaleCookie(localeCtx);
  const url = new URL(request.url);
  const txnId = url.searchParams.get("txn")?.trim() ?? "";
  if (!txnId) {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "缺少授权事务" : "Missing Transaction",
        localeCtx.locale === "zh" ? "缺少 OAuth 授权事务参数。" : "Missing authorization transaction.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      400,
      localeHeaders,
    );
  }

  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return htmlResponse(
      renderSignInPage({
        heading: localeCtx.locale === "zh" ? "登录以继续" : "Sign in to continue",
        txnId,
        googleEnabled: isGoogleConfigured(env),
        githubEnabled: isGitHubConfigured(env),
        devMode: isDevMode(env),
        locale: localeCtx.locale,
        toggleHref: localeCtx.toggleHref,
      }),
      200,
      localeHeaders,
    );
  }

  const cookies = parseCookies(request);
  const cookieTxn = cookies[OAUTH_TXN_COOKIE_NAME] ?? "";
  if (!cookieTxn || !(await timingSafeEqualStrings(cookieTxn, txnId))) {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "会话不匹配" : "Session Mismatch",
        localeCtx.locale === "zh"
          ? "授权事务 Cookie 不匹配或已过期。"
          : "Authorization transaction cookie mismatch or expired.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      400,
      localeHeaders,
    );
  }

  const storedTxn = await env.OAUTH_KV.get<StoredOAuthTransaction>(`oauth_txn:${txnId}`, "json");
  if (!storedTxn) {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "授权请求已过期" : "Transaction Expired",
        localeCtx.locale === "zh"
          ? "此授权请求已过期，请重新发起。"
          : "This authorization request has expired. Please start again.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      400,
      localeHeaders,
    );
  }

  return htmlResponse(
    renderConsentPage({
      clientName: storedTxn.clientName,
      clientDomain: storedTxn.clientDomain,
      redirectHost: storedTxn.redirectHost,
      redirectIsLoopback: storedTxn.redirectIsLoopback,
      scopes:
        storedTxn.authRequest.scope.length > 0
          ? storedTxn.authRequest.scope
          : [...SUPPORTED_SCOPES],
      userEmail: session.email ?? session.name ?? session.userId,
      txnId,
      csrfToken: storedTxn.csrfToken,
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    localeHeaders,
    { allowCrossOriginFormRedirect: true },
  );
}

/**
 * POST /authorize — Processes user's Approve / Deny decision and completes OAuth 2.1 grant.
 */
export async function handleAuthorizePost(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const oauthProvider = env.OAUTH_PROVIDER;
  if (!oauthProvider) {
    return htmlResponse(
      renderErrorPage("Configuration Error", "OAuth provider helper is unavailable."),
      500,
    );
  }

  const publicOrigin = getPublicOrigin(request, env);
  if (!isSameOriginRequest(request, publicOrigin)) {
    return htmlResponse(renderErrorPage("Forbidden", "Cross-origin submission rejected."), 403);
  }

  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return htmlResponse(renderErrorPage("Unauthorized", "Please sign in first."), 401);
  }

  const form = await request.formData();
  const txnId = String(form.get("txn_id") ?? "").trim();
  const csrfToken = String(form.get("csrf_token") ?? "").trim();
  const decision = String(form.get("decision") ?? "").trim();

  const cookies = parseCookies(request);
  const cookieTxn = cookies[OAUTH_TXN_COOKIE_NAME] ?? "";
  if (!txnId || !cookieTxn || !(await timingSafeEqualStrings(cookieTxn, txnId))) {
    return htmlResponse(
      renderErrorPage("Invalid Request", "Authorization transaction binding check failed."),
      400,
    );
  }

  const kvKey = `oauth_txn:${txnId}`;
  const storedTxn = await env.OAUTH_KV.get<StoredOAuthTransaction>(kvKey, "json");
  if (!storedTxn) {
    return htmlResponse(
      renderErrorPage("Transaction Expired", "Authorization request expired or already used."),
      400,
    );
  }

  if (!csrfToken || !(await timingSafeEqualStrings(storedTxn.csrfToken, csrfToken))) {
    return htmlResponse(renderErrorPage("Invalid CSRF Token", "CSRF verification failed."), 403);
  }

  // Consume transaction immediately so it cannot be replayed.
  await env.OAUTH_KV.delete(kvKey);

  const clearTxnCookie = buildClearCookie(OAUTH_TXN_COOKIE_NAME, request, env, true);

  if (decision !== "approve") {
    const redirectUrl = authorizationErrorRedirect(
      storedTxn.authRequest,
      "access_denied",
      "The user denied the authorization request",
    );
    const headers = new Headers({ Location: redirectUrl });
    headers.append("Set-Cookie", clearTxnCookie);
    return new Response(null, { status: 302, headers });
  }

  const user = await getUserById(env.DB, session.userId);
  if (!user) {
    return htmlResponse(renderErrorPage("User Not Found", "User account no longer exists."), 401);
  }

  const requestedSupported = storedTxn.authRequest.scope.filter((s) =>
    (SUPPORTED_SCOPES as readonly string[]).includes(s),
  );
  const grantedScopes =
    requestedSupported.length > 0 ? requestedSupported : [...SUPPORTED_SCOPES];

  const props: OAuthUserProps = {
    userId: user.id,
    email: user.email,
    name: user.name,
    avatarUrl: user.avatar_url,
    provider: user.provider,
  };

  const { redirectTo } = await oauthProvider.completeAuthorization({
    request: storedTxn.authRequest,
    userId: user.id,
    metadata: { label: "Tether MCP" },
    scope: grantedScopes,
    props,
  });

  logEvent("info", "oauth_authorization_completed", {
    user_id: user.id,
    client_id: storedTxn.authRequest.clientId,
    state_bytes: utf8Encoder.encode(storedTxn.authRequest.state).byteLength,
  });

  const headers = new Headers({ Location: redirectTo });
  headers.append("Set-Cookie", clearTxnCookie);
  return new Response(null, { status: 302, headers });
}

/**
 * GET /login — Renders standalone sign-in page (for /device or /dashboard).
 */
export async function handleLoginPage(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const url = new URL(request.url);
  const next = sanitizeNextPath(url.searchParams.get("next"), "/dashboard");
  const session = await getAuthenticatedSession(request, env);
  if (session) {
    return Response.redirect(new URL(next, getPublicOrigin(request, env)).toString(), 302);
  }
  const localeCtx = resolvePageLocale(request, env);
  return htmlResponse(
    renderSignInPage({
      next,
      googleEnabled: isGoogleConfigured(env),
      githubEnabled: isGitHubConfigured(env),
      devMode: isDevMode(env),
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    withLocaleCookie(localeCtx),
  );
}

/**
 * GET /auth/google or /auth/github — Starts upstream IdP OAuth redirect using a short opaque state.
 */
export async function handleUpstreamLoginStart(
  request: Request,
  env: TetherEnv,
  provider: IdentityProvider,
): Promise<Response> {
  const configured =
    provider === "google" ? isGoogleConfigured(env) : isGitHubConfigured(env);
  if (!configured) {
    return htmlResponse(
      renderErrorPage(
        "Provider Not Configured",
        `${provider === "google" ? "Google" : "GitHub"} OAuth is not configured on this gateway.`,
      ),
      503,
    );
  }

  const url = new URL(request.url);
  const txnId = url.searchParams.get("txn")?.trim() || undefined;
  const next = txnId ? undefined : sanitizeNextPath(url.searchParams.get("next"), "/dashboard");

  // If carrying a txnId, verify browser already holds the matching txn cookie.
  if (txnId) {
    const cookies = parseCookies(request);
    const cookieTxn = cookies[OAUTH_TXN_COOKIE_NAME] ?? "";
    if (!cookieTxn || !(await timingSafeEqualStrings(cookieTxn, txnId))) {
      return htmlResponse(
        renderErrorPage("Session Mismatch", "Authorization transaction cookie missing or invalid."),
        400,
      );
    }
  }

  const upstreamState = randomHex(32); // Tiny 64-char opaque state (never passes 4-8KB Gemini state upstream)
  const codeVerifier = provider === "google" ? randomBase64Url(32) : undefined;
  const stored: StoredUpstreamState = {
    provider,
    txnId,
    next,
    codeVerifier,
    createdAt: new Date().toISOString(),
  };

  await env.OAUTH_KV.put(`upstream_state:${upstreamState}`, JSON.stringify(stored), {
    expirationTtl: UPSTREAM_STATE_TTL_SECONDS,
  });

  const publicOrigin = getPublicOrigin(request, env);
  const redirectUri = `${publicOrigin}/oauth/callback/${provider}`;

  let authorizeUrl: URL;
  if (provider === "google") {
    authorizeUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    authorizeUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID!.trim());
    authorizeUrl.searchParams.set("redirect_uri", redirectUri);
    authorizeUrl.searchParams.set("response_type", "code");
    authorizeUrl.searchParams.set("scope", "openid email profile");
    authorizeUrl.searchParams.set("state", upstreamState);
    if (codeVerifier) {
      authorizeUrl.searchParams.set("code_challenge", await pkceS256Challenge(codeVerifier));
      authorizeUrl.searchParams.set("code_challenge_method", "S256");
    }
  } else {
    authorizeUrl = new URL("https://github.com/login/oauth/authorize");
    authorizeUrl.searchParams.set("client_id", env.GITHUB_CLIENT_ID!.trim());
    authorizeUrl.searchParams.set("redirect_uri", redirectUri);
    authorizeUrl.searchParams.set("scope", "read:user user:email");
    authorizeUrl.searchParams.set("state", upstreamState);
  }

  const headers = new Headers({ Location: authorizeUrl.toString() });
  headers.append("Set-Cookie", buildUpstreamStateCookie(upstreamState, request, env));
  return new Response(null, { status: 302, headers });
}

interface UpstreamProfile {
  subject: string;
  email: string | null;
  name: string | null;
  avatarUrl: string | null;
}

async function exchangeGoogleCode(
  code: string,
  redirectUri: string,
  codeVerifier: string | undefined,
  env: TetherEnv,
): Promise<UpstreamProfile> {
  const tokenParams = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: env.GOOGLE_CLIENT_ID!.trim(),
    client_secret: env.GOOGLE_CLIENT_SECRET!.trim(),
  });
  if (codeVerifier) {
    tokenParams.set("code_verifier", codeVerifier);
  }

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: tokenParams.toString(),
  });
  if (!tokenRes.ok) {
    throw new Error(`Google token exchange failed (${tokenRes.status})`);
  }
  const tokenData = (await tokenRes.json()) as { access_token?: string };
  if (!tokenData.access_token) {
    throw new Error("Google token response missing access_token");
  }

  const userRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
    headers: { Authorization: `Bearer ${tokenData.access_token}`, Accept: "application/json" },
  });
  if (!userRes.ok) {
    throw new Error(`Google userinfo fetch failed (${userRes.status})`);
  }
  const profile = (await userRes.json()) as {
    sub?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
    picture?: string;
  };
  if (!profile.sub) {
    throw new Error("Google userinfo missing sub");
  }

  const verifiedEmail =
    profile.email_verified === true &&
    typeof profile.email === "string" &&
    profile.email.trim().length > 0
      ? profile.email.trim()
      : null;

  return {
    subject: profile.sub,
    email: verifiedEmail,
    name: profile.name ?? null,
    avatarUrl: profile.picture ?? null,
  };
}

async function exchangeGitHubCode(
  code: string,
  redirectUri: string,
  env: TetherEnv,
): Promise<UpstreamProfile> {
  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": "tether-gateway/0.1.0",
    },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID!.trim(),
      client_secret: env.GITHUB_CLIENT_SECRET!.trim(),
      code,
      redirect_uri: redirectUri,
    }),
  });
  if (!tokenRes.ok) {
    throw new Error(`GitHub token exchange failed (${tokenRes.status})`);
  }
  const tokenData = (await tokenRes.json()) as { access_token?: string; error?: string };
  if (!tokenData.access_token) {
    throw new Error(`GitHub token response missing access_token (${tokenData.error ?? "unknown"})`);
  }

  const userRes = await fetch("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${tokenData.access_token}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "tether-gateway/0.1.0",
    },
  });
  if (!userRes.ok) {
    throw new Error(`GitHub user fetch failed (${userRes.status})`);
  }
  const profile = (await userRes.json()) as {
    id?: number | string;
    email?: string | null;
    name?: string | null;
    login?: string;
    avatar_url?: string | null;
  };
  if (profile.id === undefined || profile.id === null) {
    throw new Error("GitHub user response missing id");
  }

  // Only persist an email address explicitly marked verified by GitHub (/user/emails).
  // Account identity remains strictly isolated by (provider, provider_subject).
  let email: string | null = null;
  const emailRes = await fetch("https://api.github.com/user/emails", {
    headers: {
      Authorization: `Bearer ${tokenData.access_token}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "tether-gateway/0.1.0",
    },
  });
  if (emailRes.ok) {
    const emails = (await emailRes.json()) as Array<{
      email?: string;
      primary?: boolean;
      verified?: boolean;
    }>;
    if (Array.isArray(emails)) {
      const verifiedEmails = emails.filter(
        (e) =>
          Boolean(e) &&
          e.verified === true &&
          typeof e.email === "string" &&
          e.email.trim().length > 0,
      );
      const profileEmailLower =
        typeof profile.email === "string" ? profile.email.trim().toLowerCase() : "";
      const matchingProfile = profileEmailLower
        ? verifiedEmails.find((e) => e.email!.trim().toLowerCase() === profileEmailLower)
        : undefined;
      const chosen =
        verifiedEmails.find((e) => e.primary) ?? matchingProfile ?? verifiedEmails[0];
      email = chosen?.email?.trim() ?? null;
    }
  }

  return {
    subject: String(profile.id),
    email,
    name: profile.name ?? profile.login ?? null,
    avatarUrl: profile.avatar_url ?? null,
  };
}

/**
 * GET /oauth/callback/google | /oauth/callback/github (and /auth/{provider}/callback aliases).
 */
export async function handleUpstreamCallback(
  request: Request,
  env: TetherEnv,
  provider: IdentityProvider,
): Promise<Response> {
  const url = new URL(request.url);
  const state = url.searchParams.get("state")?.trim() ?? "";
  const code = url.searchParams.get("code")?.trim() ?? "";
  const upstreamError = url.searchParams.get("error")?.trim() ?? "";

  const cookies = parseCookies(request);
  const cookieState = cookies[UPSTREAM_STATE_COOKIE_NAME] ?? "";

  if (!state || !cookieState || !(await timingSafeEqualStrings(cookieState, state))) {
    return htmlResponse(
      renderErrorPage("Invalid OAuth State", "State verification failed. Please retry sign-in."),
      400,
    );
  }

  const stateKey = `upstream_state:${state}`;
  const stored = await env.OAUTH_KV.get<StoredUpstreamState>(stateKey, "json");
  if (!stored || stored.provider !== provider) {
    return htmlResponse(
      renderErrorPage("Expired OAuth State", "Sign-in session expired or provider mismatch."),
      400,
    );
  }
  await env.OAUTH_KV.delete(stateKey);

  const clearUpstreamCookie = buildClearCookie(UPSTREAM_STATE_COOKIE_NAME, request, env, true);

  if (upstreamError || !code) {
    if (stored.txnId) {
      const txn = await env.OAUTH_KV.get<StoredOAuthTransaction>(`oauth_txn:${stored.txnId}`, "json");
      await env.OAUTH_KV.delete(`oauth_txn:${stored.txnId}`);
      if (txn) {
        const headers = new Headers({
          Location: authorizationErrorRedirect(
            txn.authRequest,
            "access_denied",
            "Upstream authentication was cancelled",
          ),
        });
        headers.append("Set-Cookie", clearUpstreamCookie);
        headers.append("Set-Cookie", buildClearCookie(OAUTH_TXN_COOKIE_NAME, request, env, true));
        return new Response(null, { status: 302, headers });
      }
    }
    const headers = new Headers();
    headers.append("Set-Cookie", clearUpstreamCookie);
    return htmlResponse(
      renderErrorPage("Authentication Cancelled", "Upstream sign-in did not complete."),
      400,
      headers,
    );
  }

  const publicOrigin = getPublicOrigin(request, env);
  const redirectUri = `${publicOrigin}/oauth/callback/${provider}`;

  let profile: UpstreamProfile;
  try {
    profile =
      provider === "google"
        ? await exchangeGoogleCode(code, redirectUri, stored.codeVerifier, env)
        : await exchangeGitHubCode(code, redirectUri, env);
  } catch (err) {
    logEvent("error", "upstream_oauth_exchange_failed", {
      provider,
      error: err instanceof Error ? err.message : String(err),
    });
    const headers = new Headers();
    headers.append("Set-Cookie", clearUpstreamCookie);
    return htmlResponse(
      renderErrorPage("Upstream Login Failed", "Could not complete upstream authentication."),
      502,
      headers,
    );
  }

  const user = await upsertUser(env.DB, {
    provider,
    providerSubject: profile.subject,
    email: profile.email,
    name: profile.name,
    avatarUrl: profile.avatarUrl,
  });

  const { headers } = await createSessionHeaders(user, request, env);
  headers.append("Set-Cookie", clearUpstreamCookie);

  const destination = stored.txnId
    ? `${publicOrigin}/authorize/consent?txn=${encodeURIComponent(stored.txnId)}`
    : new URL(sanitizeNextPath(stored.next, "/dashboard"), publicOrigin).toString();
  headers.set("Location", destination);

  logEvent("info", "user_signed_in", { provider, user_id: user.id });
  return new Response(null, { status: 302, headers });
}

/**
 * Local development sign-in endpoint, strictly gated by `env.DEV_MODE === "true"`.
 * Returns 404 when DEV_MODE is not explicitly "true".
 */
export async function handleDevLogin(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  if (!isDevMode(env)) {
    return Response.json({ error: "not_found" }, { status: 404 });
  }

  if (request.method === "GET") {
    const url = new URL(request.url);
    const localeCtx = resolvePageLocale(request, env);
    return htmlResponse(
      renderSignInPage({
        heading: localeCtx.locale === "zh" ? "本地开发登录" : "Local Dev Sign-In",
        txnId: url.searchParams.get("txn")?.trim() || undefined,
        next: sanitizeNextPath(url.searchParams.get("next"), "/dashboard"),
        googleEnabled: isGoogleConfigured(env),
        githubEnabled: isGitHubConfigured(env),
        devMode: true,
        locale: localeCtx.locale,
        toggleHref: localeCtx.toggleHref,
      }),
      200,
      withLocaleCookie(localeCtx),
    );
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, POST" } });
  }

  let email = "dev@tether.local";
  let name = "Local Developer";
  let provider: IdentityProvider = "github";
  let txnId: string | undefined;
  let next: string | undefined;

  const contentType = request.headers.get("Content-Type") ?? "";
  if (contentType.includes("application/json")) {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    if (typeof body.email === "string" && body.email.trim()) {
      email = body.email.trim().toLowerCase();
    }
    if (typeof body.name === "string" && body.name.trim()) {
      name = body.name.trim();
    }
    if (body.provider === "google" || body.provider === "github") {
      provider = body.provider;
    }
    if (typeof body.txn_id === "string" && body.txn_id.trim()) {
      txnId = body.txn_id.trim();
    }
    if (typeof body.next === "string" && body.next.trim()) {
      next = body.next.trim();
    }
  } else {
    const form = await request.formData();
    const rawEmail = String(form.get("email") ?? "").trim().toLowerCase();
    const rawName = String(form.get("name") ?? "").trim();
    const rawProvider = String(form.get("provider") ?? "").trim();
    const rawTxn = String(form.get("txn_id") ?? "").trim();
    const rawNext = String(form.get("next") ?? "").trim();
    if (rawEmail) email = rawEmail;
    if (rawName) name = rawName;
    if (rawProvider === "google" || rawProvider === "github") provider = rawProvider;
    if (rawTxn) txnId = rawTxn;
    if (rawNext) next = rawNext;
  }

  const user = await upsertUser(env.DB, {
    provider,
    providerSubject: `dev:${email}`,
    email,
    name,
    avatarUrl: null,
  });

  const { headers, csrfToken } = await createSessionHeaders(user, request, env);
  logEvent("info", "dev_mode_user_signed_in", { user_id: user.id, provider });

  const accept = request.headers.get("Accept") ?? "";
  if (accept.includes("application/json")) {
    headers.set("Content-Type", "application/json");
    return new Response(
      JSON.stringify({
        ok: true,
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          provider: user.provider,
        },
        csrf_token: csrfToken,
      }),
      { status: 200, headers },
    );
  }

  const publicOrigin = getPublicOrigin(request, env);
  const destination = txnId
    ? `${publicOrigin}/authorize/consent?txn=${encodeURIComponent(txnId)}`
    : new URL(sanitizeNextPath(next, "/dashboard"), publicOrigin).toString();
  headers.set("Location", destination);
  return new Response(null, { status: 302, headers });
}

/**
 * POST /auth/logout — Clears session and CSRF cookies.
 */
export async function handleLogout(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const publicOrigin = getPublicOrigin(request, env);
  let submittedCsrf = request.headers.get("X-CSRF-Token");
  if (!submittedCsrf) {
    const ct = request.headers.get("Content-Type") ?? "";
    if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
      const form = await request.formData();
      submittedCsrf = String(form.get("csrf_token") ?? "");
    }
  }
  const csrfOk = await verifyCsrf(request, publicOrigin, submittedCsrf);
  if (!csrfOk) {
    return htmlResponse(renderErrorPage("Invalid CSRF Token", "CSRF verification failed."), 403);
  }

  const headers = new Headers({ Location: `${publicOrigin}/` });
  headers.append("Set-Cookie", buildClearCookie(SESSION_COOKIE_NAME, request, env, true));
  headers.append("Set-Cookie", buildClearCookie(CSRF_COOKIE_NAME, request, env, false));
  headers.append("Set-Cookie", buildClearCookie(OAUTH_TXN_COOKIE_NAME, request, env, true));
  headers.append("Set-Cookie", buildClearCookie(UPSTREAM_STATE_COOKIE_NAME, request, env, true));
  return new Response(null, { status: 302, headers });
}
