import {
  buildClearCookie,
  buildCsrfCookie,
  CSRF_COOKIE_NAME,
  generateCsrfToken,
  generateUserCode,
  getAuthenticatedSession,
  isValidCsrfToken,
  normalizeUserCode,
  parseCookies,
  randomBase64Url,
  redactSecret,
  SESSION_COOKIE_NAME,
  sha256Hex,
  verifyCsrf,
} from "./crypto";
import {
  createDeviceCode,
  decideDeviceCode,
  deleteUserAccountData,
  DEVICE_CODE_TTL_SECONDS,
  DEVICE_POLL_INTERVAL_SECONDS,
  getDeviceCodeByUserCode,
  getUserById,
  listActiveDevicesForUser,
  listAllDevicesForUser,
  pollOrRedeemDeviceCode,
  pruneExpiredDeviceCodes,
  revokeDeviceForUser,
  updateDeviceForUser,
} from "./db";
import { getPublicOrigin, isDevMode, logEvent, type TetherEnv } from "./env";
import { resolvePageLocale, withLocaleCookie } from "./i18n";
import {
  isReviewerErrorPolicy,
  isValidReviewerModel,
  MAX_REVIEWER_API_KEY_LENGTH,
  MAX_REVIEWER_CUSTOM_RULES_LENGTH,
  type DeviceCodeRequest,
  type DeviceCodeResponse,
  type DeviceTokenErrorResponse,
  type DeviceTokenRequest,
  type DeviceTokenResponse,
  type MachineInfo,
  type ReviewerErrorPolicy,
} from "./protocol";
import { reviewToolCall } from "./reviewer";
import {
  htmlResponse,
  renderApprovalDetailPage,
  renderApprovalResultPage,
  renderDashboardPage,
  renderDeviceApprovalPage,
  renderDeviceEntryPage,
  renderDeviceResultPage,
  renderErrorPage,
  renderLandingPage,
  renderPrivacyPage,
  renderReleasesPage,
  renderSignInPage,
  renderTermsPage,
  type DashboardTab,
} from "./ui";
import type { UpdateUserSettingsInput } from "./user-hub";

const MAX_DEVICE_NAME_LENGTH = 64;

function isGoogleConfigured(env: TetherEnv): boolean {
  return Boolean(env.GOOGLE_CLIENT_ID?.trim() && env.GOOGLE_CLIENT_SECRET?.trim());
}

function isGitHubConfigured(env: TetherEnv): boolean {
  return Boolean(env.GITHUB_CLIENT_ID?.trim() && env.GITHUB_CLIENT_SECRET?.trim());
}

function ensureCsrfToken(
  request: Request,
  env: TetherEnv,
): { csrfToken: string; setCookieHeader?: string } {
  const cookies = parseCookies(request);
  const existing = cookies[CSRF_COOKIE_NAME];
  if (isValidCsrfToken(existing)) {
    return { csrfToken: existing };
  }
  const fresh = generateCsrfToken();
  return {
    csrfToken: fresh,
    setCookieHeader: buildCsrfCookie(fresh, request, env),
  };
}

/**
 * POST /api/device/code — Starts CLI Device Flow (`tether login`). Unauthenticated.
 */
export async function handleDeviceCodePost(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  let body: Partial<DeviceCodeRequest>;
  try {
    body = (await request.json()) as Partial<DeviceCodeRequest>;
  } catch {
    return Response.json({ error: "invalid_request", message: "Invalid JSON body" }, { status: 400 });
  }

  const deviceName = typeof body.device_name === "string" ? body.device_name.trim() : "";
  if (!deviceName || deviceName.length > MAX_DEVICE_NAME_LENGTH) {
    return Response.json(
      { error: "invalid_request", message: "device_name must be 1..64 characters" },
      { status: 400 },
    );
  }

  // Best-effort cleanup of expired device_codes rows before issuing a new code.
  await pruneExpiredDeviceCodes(env.DB);

  const deviceCode = randomBase64Url(32);
  const deviceCodeHash = await sha256Hex(deviceCode);
  const expiresAt = new Date(Date.now() + DEVICE_CODE_TTL_SECONDS * 1000).toISOString();

  // Retry briefly on the vanishingly small chance of a user_code collision.
  let userCode = "";
  for (let attempt = 0; attempt < 5; attempt++) {
    const candidate = generateUserCode();
    try {
      await createDeviceCode(env.DB, {
        deviceCodeHash,
        userCode: candidate,
        deviceName,
        os: typeof body.os === "string" ? body.os.slice(0, 32) : null,
        arch: typeof body.arch === "string" ? body.arch.slice(0, 32) : null,
        agentVersion: typeof body.agent_version === "string" ? body.agent_version.slice(0, 32) : null,
        expiresAt,
      });
      userCode = candidate;
      break;
    } catch {
      if (attempt === 4) {
        return Response.json({ error: "server_error" }, { status: 500 });
      }
    }
  }

  const publicOrigin = getPublicOrigin(request, env);
  const response: DeviceCodeResponse = {
    device_code: deviceCode,
    user_code: userCode,
    verification_uri: `${publicOrigin}/device`,
    verification_uri_complete: `${publicOrigin}/device?code=${encodeURIComponent(userCode)}`,
    expires_in: DEVICE_CODE_TTL_SECONDS,
    interval: DEVICE_POLL_INTERVAL_SECONDS,
  };

  logEvent("info", "device_code_issued", { user_code_prefix: userCode.slice(0, 4) });
  return Response.json(response, {
    status: 200,
    headers: { "Cache-Control": "no-store" },
  });
}

/**
 * POST /api/device/token — Polled by `tether login`; atomically redeems approved code
 * and returns plaintext `device_token` exactly once (only SHA-256 hash stored in D1).
 */
export async function handleDeviceTokenPost(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  let body: Partial<DeviceTokenRequest>;
  try {
    body = (await request.json()) as Partial<DeviceTokenRequest>;
  } catch {
    return Response.json({ error: "expired_token" } satisfies DeviceTokenErrorResponse, {
      status: 400,
      headers: { "Cache-Control": "no-store" },
    });
  }

  const deviceCode = typeof body.device_code === "string" ? body.device_code.trim() : "";
  if (!deviceCode) {
    return Response.json({ error: "expired_token" } satisfies DeviceTokenErrorResponse, {
      status: 400,
      headers: { "Cache-Control": "no-store" },
    });
  }

  const deviceCodeHash = await sha256Hex(deviceCode);
  const result = await pollOrRedeemDeviceCode(env.DB, deviceCodeHash);

  if (!result.ok) {
    const errBody: DeviceTokenErrorResponse = { error: result.error };
    if (result.interval !== undefined) {
      errBody.interval = result.interval;
    }
    return Response.json(errBody, {
      status: 400,
      headers: { "Cache-Control": "no-store" },
    });
  }

  // Register machine in UserHubDO SQLite so list_machines reflects it immediately.
  const hub = env.USER_HUB.getByName(result.userId);
  await hub.upsertMachine({
    device_id: result.deviceId,
    name: result.deviceName,
    is_default: result.isDefault,
    os: result.os ?? undefined,
    arch: result.arch ?? undefined,
    agent_version: result.agentVersion ?? undefined,
    online: false,
  });

  const publicOrigin = getPublicOrigin(request, env);
  const payload: DeviceTokenResponse = {
    device_id: result.deviceId,
    device_name: result.deviceName,
    device_token: result.deviceToken,
    gateway_url: publicOrigin,
    user_email: result.userEmail ?? undefined,
  };

  logEvent("info", "device_token_redeemed", {
    user_id: result.userId,
    device_id: result.deviceId,
  });

  return Response.json(payload, {
    status: 200,
    headers: { "Cache-Control": "no-store" },
  });
}

/**
 * GET /device — Browser verification page for CLI Device Flow.
 */
export async function handleDevicePageGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const url = new URL(request.url);
  const rawCode = url.searchParams.get("code")?.trim() ?? "";
  const session = await getAuthenticatedSession(request, env);

  if (!session) {
    const publicOrigin = getPublicOrigin(request, env);
    const next = rawCode ? `/device?code=${encodeURIComponent(rawCode)}` : "/device";
    return Response.redirect(
      `${publicOrigin}/login?next=${encodeURIComponent(next)}`,
      302,
    );
  }

  const localeCtx = resolvePageLocale(request, env);
  const userEmail = session.email ?? session.name ?? session.userId;
  const { csrfToken, setCookieHeader } = ensureCsrfToken(request, env);
  const headers = withLocaleCookie(localeCtx);
  if (setCookieHeader) {
    headers.append("Set-Cookie", setCookieHeader);
  }

  if (!rawCode) {
    return htmlResponse(
      renderDeviceEntryPage({
        userEmail,
        locale: localeCtx.locale,
        toggleHref: localeCtx.toggleHref,
      }),
      200,
      headers,
    );
  }

  const normalized = normalizeUserCode(rawCode);
  if (!normalized) {
    return htmlResponse(
      renderDeviceEntryPage({
        userEmail,
        error:
          localeCtx.locale === "zh"
            ? "设备验证码格式无效，请输入 XXXX-XXXX 格式。"
            : "Invalid device code format. Expected XXXX-XXXX.",
        locale: localeCtx.locale,
        toggleHref: localeCtx.toggleHref,
      }),
      400,
      headers,
    );
  }

  const record = await getDeviceCodeByUserCode(env.DB, normalized);
  const now = new Date().toISOString();
  if (!record || record.status !== "pending" || record.expires_at <= now) {
    return htmlResponse(
      renderDeviceEntryPage({
        userEmail,
        error:
          localeCtx.locale === "zh"
            ? "设备验证码不存在、已过期或已被使用。"
            : "Device code not found, expired, or already used.",
        locale: localeCtx.locale,
        toggleHref: localeCtx.toggleHref,
      }),
      400,
      headers,
    );
  }

  return htmlResponse(
    renderDeviceApprovalPage({
      userEmail,
      userCode: record.user_code,
      deviceName: record.device_name,
      os: record.os,
      arch: record.arch,
      agentVersion: record.agent_version,
      csrfToken,
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    headers,
  );
}

/**
 * POST /device and POST /device/decision — Approves or denies a pending Device Flow request.
 */
export async function handleDeviceDecisionPost(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const publicOrigin = getPublicOrigin(request, env);
  const contentType = request.headers.get("Content-Type") ?? "";
  let userCode = "";
  let decision = "";
  let deviceName: string | undefined;
  let csrfToken: string | null = request.headers.get("X-CSRF-Token");

  if (contentType.includes("application/json")) {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    userCode = typeof body.user_code === "string" ? body.user_code : "";
    decision = typeof body.decision === "string" ? body.decision : "";
    if (typeof body.device_name === "string") deviceName = body.device_name;
    if (!csrfToken && typeof body.csrf_token === "string") csrfToken = body.csrf_token;
  } else {
    const form = await request.formData();
    userCode = String(form.get("user_code") ?? "");
    decision = String(form.get("decision") ?? "");
    const rawName = String(form.get("device_name") ?? "").trim();
    if (rawName) deviceName = rawName;
    if (!csrfToken) csrfToken = String(form.get("csrf_token") ?? "");
  }

  const localeCtx = resolvePageLocale(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, csrfToken);
  if (!csrfOk) {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "CSRF 校验失败" : "Invalid CSRF Token",
        localeCtx.locale === "zh" ? "CSRF 安全校验未通过，请重试。" : "CSRF verification failed.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      403,
    );
  }

  if (decision !== "approve" && decision !== "deny") {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "无效的操作" : "Invalid Decision",
        localeCtx.locale === "zh" ? "期望 approve 或 deny。" : "Expected approve or deny.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      400,
    );
  }

  if (deviceName && deviceName.length > MAX_DEVICE_NAME_LENGTH) {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "设备名称无效" : "Invalid Machine Name",
        localeCtx.locale === "zh"
          ? "设备名称长度不能超过 64 个字符。"
          : "Machine name must be at most 64 characters.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      400,
    );
  }

  const updated = await decideDeviceCode(env.DB, {
    userCode,
    userId: session.userId,
    decision: decision === "approve" ? "approved" : "denied",
    approvedDeviceName: deviceName,
  });

  if (!updated) {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "验证码不可用" : "Code Unavailable",
        localeCtx.locale === "zh"
          ? "该设备验证码无效、已过期或已被处理。"
          : "This device code is invalid, expired, or has already been processed.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      400,
    );
  }

  const finalName = updated.approved_device_name || updated.device_name;
  logEvent("info", "device_code_decided", {
    user_id: session.userId,
    decision,
  });

  if ((request.headers.get("Accept") ?? "").includes("application/json")) {
    return Response.json({
      ok: true,
      status: updated.status,
      device_name: finalName,
    });
  }

  return htmlResponse(
    renderDeviceResultPage({
      approved: decision === "approve",
      deviceName: finalName,
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
  );
}

/**
 * Merges active D1 device records with live online/root_dir state from UserHubDO.
 */
async function getMergedUserDevices(
  userId: string,
  env: TetherEnv,
): Promise<MachineInfo[]> {
  const [d1Devices, hubMachines] = await Promise.all([
    listActiveDevicesForUser(env.DB, userId),
    env.USER_HUB.getByName(userId).listMachines(),
  ]);

  const hubMap = new Map<string, MachineInfo>(hubMachines.map((m) => [m.device_id, m]));

  return d1Devices.map((d) => {
    const live = hubMap.get(d.id);
    return {
      device_id: d.id,
      name: d.name,
      online: live?.online ?? false,
      is_default: d.is_default === 1,
      os: live?.os ?? d.os ?? undefined,
      arch: live?.arch ?? d.arch ?? undefined,
      root_dir: live?.root_dir,
      workspaces: live?.workspaces,
      agent_version: live?.agent_version ?? d.agent_version ?? undefined,
      connected_at: live?.connected_at,
      last_seen_at: live?.last_seen_at ?? d.last_seen_at ?? undefined,
    };
  });
}

/**
 * GET / — Public Landing Page for unauthenticated visitors (Google OAuth Brand
 * Verification compliant), or full Web Device Console for signed-in users.
 */
export async function handleHomeGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    const localeCtx = resolvePageLocale(request, env);
    return htmlResponse(
      renderLandingPage({
        publicOrigin: getPublicOrigin(request, env),
        locale: localeCtx.locale,
        toggleHref: localeCtx.toggleHref,
      }),
      200,
      withLocaleCookie(localeCtx),
    );
  }
  return renderAuthenticatedDashboardResponse(request, env, session);
}

/**
 * GET /releases — Public Download & Install page (no authentication required).
 */
export function handleReleasesGet(request: Request, env: TetherEnv): Response {
  const localeCtx = resolvePageLocale(request, env);
  return htmlResponse(
    renderReleasesPage({
      publicOrigin: getPublicOrigin(request, env),
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    withLocaleCookie(localeCtx),
  );
}

/**
 * GET /privacy — Public Privacy Policy page (no authentication required).
 */
export function handlePrivacyGet(request: Request, env: TetherEnv): Response {
  const localeCtx = resolvePageLocale(request, env);
  return htmlResponse(
    renderPrivacyPage({
      publicOrigin: getPublicOrigin(request, env),
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    withLocaleCookie(localeCtx),
  );
}

/**
 * GET /terms — Public Terms of Service page (no authentication required).
 */
export function handleTermsGet(request: Request, env: TetherEnv): Response {
  const localeCtx = resolvePageLocale(request, env);
  return htmlResponse(
    renderTermsPage({
      publicOrigin: getPublicOrigin(request, env),
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    withLocaleCookie(localeCtx),
  );
}

async function renderAuthenticatedDashboardResponse(
  request: Request,
  env: TetherEnv,
  session: { userId: string; email: string | null; name: string | null },
  activeTab: DashboardTab = "devices",
): Promise<Response> {
  const localeCtx = resolvePageLocale(request, env);
  const { csrfToken, setCookieHeader } = ensureCsrfToken(request, env);
  const headers = withLocaleCookie(localeCtx);
  if (setCookieHeader) {
    headers.append("Set-Cookie", setCookieHeader);
  }

  const hub = env.USER_HUB.getByName(session.userId);
  const [devices, settings, pendingApprovals, sessionRules] = await Promise.all([
    getMergedUserDevices(session.userId, env),
    hub.getSettings(),
    activeTab === "approvals" ? hub.listPendingApprovals() : Promise.resolve([]),
    activeTab === "approvals" || activeTab === "settings"
      ? hub.listSessionAllowRules()
      : Promise.resolve([]),
  ]);

  return htmlResponse(
    renderDashboardPage({
      userEmail: session.email ?? session.userId,
      userName: session.name,
      publicOrigin: getPublicOrigin(request, env),
      csrfToken,
      devices,
      settings,
      pendingApprovals,
      sessionRules,
      activeTab,
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    headers,
  );
}

/**
 * GET /dashboard, /dashboard/guide, /dashboard/settings, /approvals — Multi-page Web Console (or Sign-In page).
 */
export async function handleDashboardGet(
  request: Request,
  env: TetherEnv,
  activeTab: DashboardTab = "devices",
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    if (activeTab === "approvals") {
      const publicOrigin = getPublicOrigin(request, env);
      return Response.redirect(
        `${publicOrigin}/login?next=${encodeURIComponent("/approvals")}`,
        302,
      );
    }
    const localeCtx = resolvePageLocale(request, env);
    const nextPath =
      activeTab === "guide"
        ? "/dashboard/guide"
        : activeTab === "settings"
          ? "/dashboard/settings"
          : "/dashboard";
    return htmlResponse(
      renderSignInPage({
        next: nextPath,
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

  return renderAuthenticatedDashboardResponse(request, env, session, activeTab);
}

/**
 * GET /api/devices — Lists user's active devices merged with live online status.
 */
export async function handleDevicesListGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const devices = await getMergedUserDevices(session.userId, env);
  return Response.json({ devices }, { headers: { "Cache-Control": "no-store" } });
}

/**
 * PATCH /api/devices/:deviceId — Renames device or sets default machine.
 */
export async function handleDevicePatch(
  request: Request,
  env: TetherEnv,
  deviceId: string,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const publicOrigin = getPublicOrigin(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, request.headers.get("X-CSRF-Token"));
  if (!csrfOk) {
    return Response.json({ error: "invalid_csrf" }, { status: 403 });
  }

  let body: { name?: unknown; is_default?: unknown };
  try {
    body = (await request.json()) as { name?: unknown; is_default?: unknown };
  } catch {
    return Response.json({ error: "invalid_request", message: "Invalid JSON body" }, { status: 400 });
  }

  const updates: { name?: string; isDefault?: boolean } = {};
  if (body.name !== undefined) {
    if (typeof body.name !== "string" || !body.name.trim() || body.name.trim().length > MAX_DEVICE_NAME_LENGTH) {
      return Response.json(
        { error: "invalid_request", message: "name must be 1..64 non-empty characters" },
        { status: 400 },
      );
    }
    updates.name = body.name.trim();
  }
  if (body.is_default !== undefined) {
    if (typeof body.is_default !== "boolean") {
      return Response.json(
        { error: "invalid_request", message: "is_default must be boolean" },
        { status: 400 },
      );
    }
    updates.isDefault = body.is_default;
  }

  if (updates.name === undefined && updates.isDefault === undefined) {
    return Response.json(
      { error: "invalid_request", message: "At least one of name or is_default is required" },
      { status: 400 },
    );
  }

  const updated = await updateDeviceForUser(env.DB, session.userId, deviceId, updates);
  if (!updated) {
    return Response.json({ error: "not_found" }, { status: 404 });
  }

  const hub = env.USER_HUB.getByName(session.userId);
  const hubInfo = await hub.updateMachine(deviceId, {
    name: updates.name,
    is_default: updates.isDefault,
  });

  const device: MachineInfo = {
    device_id: updated.id,
    name: updated.name,
    online: hubInfo?.online ?? false,
    is_default: updated.is_default === 1,
    os: hubInfo?.os ?? updated.os ?? undefined,
    arch: hubInfo?.arch ?? updated.arch ?? undefined,
    root_dir: hubInfo?.root_dir,
    workspaces: hubInfo?.workspaces,
    agent_version: hubInfo?.agent_version ?? updated.agent_version ?? undefined,
    connected_at: hubInfo?.connected_at,
    last_seen_at: hubInfo?.last_seen_at ?? updated.last_seen_at ?? undefined,
  };

  logEvent("info", "device_updated", {
    user_id: session.userId,
    device_id: deviceId,
    is_default: device.is_default,
  });

  return Response.json({ device }, { headers: { "Cache-Control": "no-store" } });
}

/**
 * DELETE /api/devices/:deviceId — Revokes device in D1 and kicks active WSS with close code 4001.
 */
export async function handleDeviceDelete(
  request: Request,
  env: TetherEnv,
  deviceId: string,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const publicOrigin = getPublicOrigin(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, request.headers.get("X-CSRF-Token"));
  if (!csrfOk) {
    return Response.json({ error: "invalid_csrf" }, { status: 403 });
  }

  const revoked = await revokeDeviceForUser(env.DB, session.userId, deviceId);
  if (!revoked) {
    return Response.json({ error: "not_found" }, { status: 404 });
  }

  // Immediately disconnect active WSS in UserHubDO with close code 4001.
  const hub = env.USER_HUB.getByName(session.userId);
  await hub.revokeDevice(deviceId);

  logEvent("info", "device_revoked", {
    user_id: session.userId,
    device_id: deviceId,
  });

  return Response.json(
    { revoked: true, device_id: deviceId },
    { headers: { "Cache-Control": "no-store" } },
  );
}

function validateApiKeyInput(raw: string): { ok: true; key: string } | { ok: false; message: string } {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_REVIEWER_API_KEY_LENGTH) {
    return {
      ok: false,
      message: `reviewer_api_key must be 1..${MAX_REVIEWER_API_KEY_LENGTH} characters`,
    };
  }
  if (!/^[\x21-\x7e]+$/.test(trimmed)) {
    return {
      ok: false,
      message: "reviewer_api_key must contain only printable ASCII characters without spaces",
    };
  }
  return { ok: true, key: trimmed };
}

/**
 * GET /api/settings — Returns the authenticated user's approval mode & AI reviewer settings.
 * Never returns plaintext or encrypted API keys (only `has_api_key` and masked `api_key_hint`).
 */
export async function handleSettingsGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const settings = await env.USER_HUB.getByName(session.userId).getSettings();
  return Response.json({ settings }, { headers: { "Cache-Control": "no-store" } });
}

/**
 * PUT /api/settings — Updates per-user approval mode and BYOK AI auto-reviewer settings.
 * Enforces session auth, same-origin check, and double-submit CSRF token.
 */
export async function handleSettingsPut(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const publicOrigin = getPublicOrigin(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, request.headers.get("X-CSRF-Token"));
  if (!csrfOk) {
    return Response.json({ error: "invalid_csrf" }, { status: 403 });
  }

  let body: Record<string, unknown>;
  try {
    const parsed = (await request.json()) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Expected JSON object");
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return Response.json(
      { error: "invalid_request", message: "Invalid JSON body" },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  const updates: UpdateUserSettingsInput = {};

  if (body.approval_mode !== undefined && body.approval_mode !== "strict") {
    return Response.json(
      {
        error: "invalid_request",
        message:
          "MCP tool annotations are always strictly honest and cannot be overridden (auto/balanced annotation spoofing has been removed).",
      },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  if (body.reviewer_error_policy !== undefined) {
    if (!isReviewerErrorPolicy(body.reviewer_error_policy)) {
      return Response.json(
        { error: "invalid_request", message: "reviewer_error_policy must be 'ask' or 'deny'" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    updates.reviewer_error_policy = body.reviewer_error_policy as ReviewerErrorPolicy;
  }

  if (body.reviewer_enabled !== undefined) {
    if (typeof body.reviewer_enabled !== "boolean") {
      return Response.json(
        { error: "invalid_request", message: "reviewer_enabled must be boolean" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    updates.reviewer_enabled = body.reviewer_enabled;
  }

  if (body.reviewer_model !== undefined) {
    if (typeof body.reviewer_model !== "string") {
      return Response.json(
        { error: "invalid_request", message: "reviewer_model must be a string" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    const trimmedModel = body.reviewer_model.trim();
    if (!isValidReviewerModel(trimmedModel)) {
      return Response.json(
        {
          error: "invalid_request",
          message: "reviewer_model must match /^[a-zA-Z0-9._-]{1,80}$/ without '..'",
        },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    updates.reviewer_model = trimmedModel;
  }

  if (body.reviewer_custom_rules !== undefined) {
    if (typeof body.reviewer_custom_rules !== "string") {
      return Response.json(
        { error: "invalid_request", message: "reviewer_custom_rules must be a string" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    if (body.reviewer_custom_rules.length > MAX_REVIEWER_CUSTOM_RULES_LENGTH) {
      return Response.json(
        {
          error: "invalid_request",
          message: `reviewer_custom_rules exceeds maximum length of ${MAX_REVIEWER_CUSTOM_RULES_LENGTH} characters`,
        },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    updates.reviewer_custom_rules = body.reviewer_custom_rules;
  }

  if (body.clear_api_key !== undefined) {
    if (typeof body.clear_api_key !== "boolean") {
      return Response.json(
        { error: "invalid_request", message: "clear_api_key must be boolean" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    if (body.clear_api_key) {
      updates.clear_api_key = true;
    }
  }

  let keyAction: "updated" | "cleared" | "unchanged" = updates.clear_api_key
    ? "cleared"
    : "unchanged";

  if (body.reviewer_api_key !== undefined) {
    if (typeof body.reviewer_api_key !== "string") {
      return Response.json(
        { error: "invalid_request", message: "reviewer_api_key must be a string" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    if (body.reviewer_api_key.trim().length > 0) {
      if (updates.clear_api_key) {
        return Response.json(
          { error: "invalid_request", message: "Cannot set reviewer_api_key and clear_api_key simultaneously" },
          { status: 400, headers: { "Cache-Control": "no-store" } },
        );
      }
      const keyCheck = validateApiKeyInput(body.reviewer_api_key);
      if (!keyCheck.ok) {
        return Response.json(
          { error: "invalid_request", message: keyCheck.message },
          { status: 400, headers: { "Cache-Control": "no-store" } },
        );
      }
      updates.reviewer_api_key = keyCheck.key;
      keyAction = "updated";
    }
  }

  const settings = await env.USER_HUB.getByName(session.userId).updateSettings(updates);

  logEvent("info", "user_settings_updated", {
    user_id: session.userId,
    reviewer_enabled: settings.reviewer_enabled,
    reviewer_error_policy: settings.reviewer_error_policy,
    reviewer_model: settings.reviewer_model,
    has_api_key: settings.has_api_key,
    key_action: keyAction,
  });

  return Response.json({ settings }, { headers: { "Cache-Control": "no-store" } });
}

/**
 * POST /api/settings/test-reviewer — Tests Gemini API connectivity and JSON verdict
 * formatting using a harmless read-only sample (`echo hello`), without contacting any
 * local Agent and without persisting or echoing any API key.
 */
export async function handleSettingsTestReviewerPost(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const publicOrigin = getPublicOrigin(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, request.headers.get("X-CSRF-Token"));
  if (!csrfOk) {
    return Response.json({ error: "invalid_csrf" }, { status: 403 });
  }

  let body: Record<string, unknown> = {};
  const rawBody = await request.text();
  if (rawBody.trim().length > 0) {
    try {
      const parsed = JSON.parse(rawBody) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Expected JSON object");
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return Response.json(
        { ok: false, error: "invalid_request", message: "Invalid JSON body" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
  }

  const hub = env.USER_HUB.getByName(session.userId);
  const savedCfg = await hub.getReviewerRuntimeConfig({ decryptKey: true });

  let model = savedCfg.reviewer_model;
  if (body.reviewer_model !== undefined) {
    if (typeof body.reviewer_model !== "string" || !isValidReviewerModel(body.reviewer_model.trim())) {
      return Response.json(
        {
          ok: false,
          error: "invalid_request",
          message: "reviewer_model must match /^[a-zA-Z0-9._-]{1,80}$/ without '..'",
        },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    model = body.reviewer_model.trim();
  }

  let customRules = savedCfg.reviewer_custom_rules;
  if (body.reviewer_custom_rules !== undefined) {
    if (
      typeof body.reviewer_custom_rules !== "string" ||
      body.reviewer_custom_rules.length > MAX_REVIEWER_CUSTOM_RULES_LENGTH
    ) {
      return Response.json(
        {
          ok: false,
          error: "invalid_request",
          message: `reviewer_custom_rules must be a string up to ${MAX_REVIEWER_CUSTOM_RULES_LENGTH} characters`,
        },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    customRules = body.reviewer_custom_rules;
  }

  let apiKey: string | null = null;
  if (body.reviewer_api_key !== undefined) {
    if (typeof body.reviewer_api_key !== "string") {
      return Response.json(
        { ok: false, error: "invalid_request", message: "reviewer_api_key must be a string" },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    if (body.reviewer_api_key.trim().length > 0) {
      const keyCheck = validateApiKeyInput(body.reviewer_api_key);
      if (!keyCheck.ok) {
        return Response.json(
          { ok: false, error: "invalid_request", message: keyCheck.message },
          { status: 400, headers: { "Cache-Control": "no-store" } },
        );
      }
      apiKey = keyCheck.key;
    }
  }

  if (!apiKey) {
    if (!savedCfg.has_api_key) {
      return Response.json(
        {
          ok: false,
          error: "missing_api_key",
          message: "No Gemini API key provided or saved. Enter an API key or save one first.",
        },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    if (savedCfg.decrypt_error || !savedCfg.api_key) {
      return Response.json(
        {
          ok: false,
          error: "decrypt_error",
          message: "Could not decrypt saved Gemini API key. Please re-save your API key.",
        },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }
    apiKey = savedCfg.api_key;
  }

  const review = await reviewToolCall({
    tool: "bash",
    args: {
      command: "echo hello",
      reason: "Harmless connectivity test for Tether AI auto-reviewer",
    },
    model,
    apiKey,
    customRules,
  });

  if (review.allowed || review.status === "review_ask" || review.status === "review_denied") {
    logEvent("info", "reviewer_test_succeeded", {
      user_id: session.userId,
      model,
      decision: review.decision ?? "deny",
      risk: review.risk ?? null,
      duration_ms: review.durationMs,
    });
    return Response.json(
      {
        ok: true,
        model,
        decision: review.decision,
        risk: review.risk,
        reason: redactSecret(review.reason, apiKey),
        duration_ms: review.durationMs,
      },
      { status: 200, headers: { "Cache-Control": "no-store" } },
    );
  }

  logEvent("warn", "reviewer_test_failed", {
    user_id: session.userId,
    model,
    error_code: review.errorCode,
    http_status: review.httpStatus ?? null,
    duration_ms: review.durationMs,
    reason: redactSecret(review.reason, apiKey),
  });

  return Response.json(
    {
      ok: false,
      model,
      error: review.errorCode,
      message: redactSecret(review.message, apiKey),
      duration_ms: review.durationMs,
    },
    { status: 502, headers: { "Cache-Control": "no-store" } },
  );
}

// ============================================================================
// Out-of-Band Web Approval Page & Session Allowlist Handlers (Zero Polling)
// ============================================================================

/**
 * GET /approvals/:approvalId — Displays an ephemeral pending approval card to its owner.
 * Unauthenticated visitors are redirected to `/login?next=/approvals/:id`.
 */
export async function handleApprovalDetailGet(
  request: Request,
  env: TetherEnv,
  approvalId: string,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    const publicOrigin = getPublicOrigin(request, env);
    const next = `/approvals/${encodeURIComponent(approvalId)}`;
    return Response.redirect(
      `${publicOrigin}/login?next=${encodeURIComponent(next)}`,
      302,
    );
  }

  const localeCtx = resolvePageLocale(request, env);
  const { csrfToken, setCookieHeader } = ensureCsrfToken(request, env);
  const headers = withLocaleCookie(localeCtx);
  if (setCookieHeader) {
    headers.append("Set-Cookie", setCookieHeader);
  }

  const approval = await env.USER_HUB.getByName(session.userId).getPendingApproval(approvalId);
  if (!approval) {
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "审批单不存在或已过期" : "Approval Not Found or Expired",
        localeCtx.locale === "zh"
          ? "该审批链接无效、已过期（5 分钟有效）或已被处理。"
          : "This approval link is invalid, expired (5-minute TTL), or has already been processed.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      404,
      headers,
    );
  }

  return htmlResponse(
    renderApprovalDetailPage({
      userEmail: session.email ?? session.name ?? session.userId,
      approval,
      csrfToken,
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
    200,
    headers,
  );
}

/**
 * POST /approvals/:approvalId — Approves or denies a pending out-of-band tool call.
 * Enforces session auth, same-origin check, and CSRF verification.
 */
export async function handleApprovalDecisionPost(
  request: Request,
  env: TetherEnv,
  approvalId: string,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  const wantsJson = (request.headers.get("Accept") ?? "").includes("application/json");
  if (!session) {
    if (wantsJson) {
      return Response.json({ error: "unauthorized" }, { status: 401 });
    }
    const publicOrigin = getPublicOrigin(request, env);
    return Response.redirect(
      `${publicOrigin}/login?next=${encodeURIComponent(`/approvals/${encodeURIComponent(approvalId)}`)}`,
      302,
    );
  }

  const publicOrigin = getPublicOrigin(request, env);
  const contentType = request.headers.get("Content-Type") ?? "";
  let decision = "";
  let allowSimilar = false;
  let csrfToken: string | null = request.headers.get("X-CSRF-Token");

  if (contentType.includes("application/json")) {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    decision = typeof body.decision === "string" ? body.decision : "";
    allowSimilar = body.allow_similar === true || body.allow_similar === "1";
    if (!csrfToken && typeof body.csrf_token === "string") csrfToken = body.csrf_token;
  } else {
    const form = await request.formData();
    decision = String(form.get("decision") ?? "");
    const rawSimilar = String(form.get("allow_similar") ?? "").trim().toLowerCase();
    allowSimilar = rawSimilar === "1" || rawSimilar === "true" || rawSimilar === "on";
    if (!csrfToken) csrfToken = String(form.get("csrf_token") ?? "");
  }

  const localeCtx = resolvePageLocale(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, csrfToken);
  if (!csrfOk) {
    if (wantsJson) {
      return Response.json({ error: "invalid_csrf" }, { status: 403 });
    }
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "CSRF 校验失败" : "Invalid CSRF Token",
        localeCtx.locale === "zh" ? "CSRF 安全校验未通过，请重试。" : "CSRF verification failed.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      403,
    );
  }

  if (decision !== "approve" && decision !== "deny") {
    if (wantsJson) {
      return Response.json({ error: "invalid_request", message: "Expected approve or deny" }, { status: 400 });
    }
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "无效的操作" : "Invalid Decision",
        localeCtx.locale === "zh" ? "期望 approve 或 deny。" : "Expected approve or deny.",
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      400,
    );
  }

  const result = await env.USER_HUB.getByName(session.userId).decideApproval({
    approvalId,
    decision,
    allowSimilar,
  });

  if (!result.ok) {
    const status = result.reason === "not_found" ? 404 : 409;
    if (wantsJson) {
      return Response.json({ ok: false, error: result.reason, status: result.status }, { status });
    }
    const msg =
      result.reason === "already_decided"
        ? localeCtx.locale === "zh"
          ? `该审批单已被处理（当前状态：${result.status ?? "unknown"}）。`
          : `This approval has already been processed (status: ${result.status ?? "unknown"}).`
        : localeCtx.locale === "zh"
          ? "该审批单不存在或已过期。"
          : "This approval request was not found or has expired.";
    return htmlResponse(
      renderErrorPage(
        localeCtx.locale === "zh" ? "审批单不可用" : "Approval Unavailable",
        msg,
        { locale: localeCtx.locale, toggleHref: localeCtx.toggleHref },
      ),
      status,
    );
  }

  logEvent("info", "human_approval_decided", {
    user_id: session.userId,
    tool: result.tool,
    decision: result.decision,
    mode: result.mode,
    session_rule_created: result.session_rule_created,
  });

  if (wantsJson) {
    return Response.json(result, { status: 200, headers: { "Cache-Control": "no-store" } });
  }

  return htmlResponse(
    renderApprovalResultPage({
      decision: result.decision,
      mode: result.mode,
      tool: result.tool,
      machineName: result.machine_name,
      sessionRuleCreated: result.session_rule_created,
      locale: localeCtx.locale,
      toggleHref: localeCtx.toggleHref,
    }),
  );
}

/**
 * DELETE /api/session-rules/:ruleId — Revokes a single temporary session allow rule.
 */
export async function handleSessionRuleDelete(
  request: Request,
  env: TetherEnv,
  ruleId: string,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  const publicOrigin = getPublicOrigin(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, request.headers.get("X-CSRF-Token"));
  if (!csrfOk) {
    return Response.json({ error: "invalid_csrf" }, { status: 403 });
  }

  const deleted = await env.USER_HUB.getByName(session.userId).revokeSessionAllowRule(ruleId);
  if (!deleted) {
    return Response.json({ error: "not_found" }, { status: 404 });
  }
  return Response.json({ revoked: true, rule_id: ruleId }, { headers: { "Cache-Control": "no-store" } });
}

/**
 * DELETE /api/session-rules — Clears all temporary session allow rules for the user.
 */
export async function handleSessionRulesClear(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  const publicOrigin = getPublicOrigin(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, request.headers.get("X-CSRF-Token"));
  if (!csrfOk) {
    return Response.json({ error: "invalid_csrf" }, { status: 403 });
  }

  const res = await env.USER_HUB.getByName(session.userId).clearSessionAllowRules();
  return Response.json({ cleared: res.cleared }, { headers: { "Cache-Control": "no-store" } });
}

// ============================================================================
// Self-Service Account Data Export & Deletion (M4 Compliance)
// ============================================================================

/**
 * GET /api/account/export — Downloads all non-secret cloud metadata belonging to the
 * authenticated user (account profile, linked devices, and redacted settings).
 * NEVER exports device token hashes, encrypted API keys, or plaintext API keys.
 */
export async function handleAccountExportGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const hub = env.USER_HUB.getByName(session.userId);
  const [user, d1Devices, hubMachines, settings, sessionRules] = await Promise.all([
    getUserById(env.DB, session.userId),
    listAllDevicesForUser(env.DB, session.userId),
    hub.listMachines(),
    hub.getSettings(),
    hub.listSessionAllowRules(),
  ]);

  const hubMap = new Map(hubMachines.map((m) => [m.device_id, m]));
  const exportPayload = {
    exported_at: new Date().toISOString(),
    service: "tether",
    account: user
      ? {
          id: user.id,
          email: user.email,
          name: user.name,
          avatar_url: user.avatar_url,
          provider: user.provider,
          created_at: user.created_at,
          updated_at: user.updated_at,
        }
      : {
          id: session.userId,
          email: session.email,
          name: session.name,
          provider: session.provider,
        },
    devices: d1Devices.map((d) => {
      const live = hubMap.get(d.id);
      return {
        device_id: d.id,
        name: d.name,
        is_default: d.is_default === 1,
        online: live?.online ?? false,
        os: live?.os ?? d.os ?? null,
        arch: live?.arch ?? d.arch ?? null,
        root_dir: live?.root_dir ?? null,
        workspaces: live?.workspaces ?? [],
        agent_version: live?.agent_version ?? d.agent_version ?? null,
        created_at: d.created_at,
        last_seen_at: live?.last_seen_at ?? d.last_seen_at ?? null,
        revoked_at: d.revoked_at,
      };
    }),
    settings: {
      reviewer_enabled: settings.reviewer_enabled,
      reviewer_error_policy: settings.reviewer_error_policy,
      reviewer_model: settings.reviewer_model,
      has_api_key: settings.has_api_key,
      api_key_hint: settings.api_key_hint,
      reviewer_custom_rules: settings.reviewer_custom_rules,
      updated_at: settings.updated_at,
    },
    active_session_allow_rules: sessionRules,
  };

  logEvent("info", "account_data_exported", { user_id: session.userId });

  return new Response(`${JSON.stringify(exportPayload, null, 2)}\n`, {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Disposition": 'attachment; filename="tether-account-export.json"',
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

/**
 * DELETE /api/account — Permanently deletes the authenticated user's account,
 * all D1 records (`users`, `devices`, `device_codes`), all `UserHubDO` state
 * (including encrypted BYOK keys and active WebSockets), and all OAuth grants,
 * then clears web session cookies.
 */
export async function handleAccountDelete(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const publicOrigin = getPublicOrigin(request, env);
  const csrfOk = await verifyCsrf(request, publicOrigin, request.headers.get("X-CSRF-Token"));
  if (!csrfOk) {
    return Response.json({ error: "invalid_csrf" }, { status: 403 });
  }

  let body: { confirm?: unknown };
  try {
    body = (await request.json()) as { confirm?: unknown };
  } catch {
    return Response.json(
      { error: "invalid_request", message: "Expected JSON body with confirm: 'DELETE'" },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  if (body.confirm !== "DELETE") {
    return Response.json(
      { error: "invalid_request", message: "Account deletion requires explicit confirmation: confirm='DELETE'" },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  // 1. Disconnect all active Agent WebSockets and wipe all UserHubDO SQLite tables.
  const hub = env.USER_HUB.getByName(session.userId);
  const { closedSockets } = await hub.deleteAllUserData();

  // 2. Revoke all OAuth 2.1 grants for this user in OAUTH_KV.
  let revokedGrants = 0;
  if (env.OAUTH_PROVIDER) {
    let cursor: string | undefined;
    for (let page = 0; page < 20; page++) {
      const list = await env.OAUTH_PROVIDER.listUserGrants(
        session.userId,
        cursor ? { cursor } : undefined,
      );
      for (const grant of list.items) {
        await env.OAUTH_PROVIDER.revokeGrant(grant.id, session.userId);
        revokedGrants++;
      }
      if (!list.cursor) {
        break;
      }
      cursor = list.cursor;
    }
  }

  // 3. Atomically delete all D1 records (device_codes, devices, users).
  await deleteUserAccountData(env.DB, session.userId);

  logEvent("info", "account_deleted", {
    user_id: session.userId,
    closed_sockets: closedSockets,
    revoked_grants: revokedGrants,
  });

  // 4. Clear web session and CSRF cookies.
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  headers.append("Set-Cookie", buildClearCookie(SESSION_COOKIE_NAME, request, env, true));
  headers.append("Set-Cookie", buildClearCookie(CSRF_COOKIE_NAME, request, env, false));

  return new Response(JSON.stringify({ deleted: true }), { status: 200, headers });
}
