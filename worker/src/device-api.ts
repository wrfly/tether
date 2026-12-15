import {
  buildCsrfCookie,
  CSRF_COOKIE_NAME,
  generateCsrfToken,
  generateUserCode,
  getAuthenticatedSession,
  isValidCsrfToken,
  normalizeUserCode,
  parseCookies,
  randomBase64Url,
  sha256Hex,
  verifyCsrf,
} from "./crypto";
import {
  createDeviceCode,
  decideDeviceCode,
  DEVICE_CODE_TTL_SECONDS,
  DEVICE_POLL_INTERVAL_SECONDS,
  getDeviceCodeByUserCode,
  listActiveDevicesForUser,
  pollOrRedeemDeviceCode,
  revokeDeviceForUser,
  updateDeviceForUser,
} from "./db";
import { getPublicOrigin, isDevMode, logEvent, type TetherEnv } from "./env";
import type {
  DeviceCodeRequest,
  DeviceCodeResponse,
  DeviceTokenErrorResponse,
  DeviceTokenRequest,
  DeviceTokenResponse,
  MachineInfo,
} from "./protocol";
import {
  htmlResponse,
  renderDashboardPage,
  renderDeviceApprovalPage,
  renderDeviceEntryPage,
  renderDeviceResultPage,
  renderErrorPage,
  renderSignInPage,
} from "./ui";
import { DEFAULT_AUDIT_LIMIT, MAX_AUDIT_ROWS } from "./user-hub";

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

  const userEmail = session.email ?? session.name ?? session.userId;
  const { csrfToken, setCookieHeader } = ensureCsrfToken(request, env);
  const headers = new Headers();
  if (setCookieHeader) {
    headers.append("Set-Cookie", setCookieHeader);
  }

  if (!rawCode) {
    return htmlResponse(renderDeviceEntryPage({ userEmail }), 200, headers);
  }

  const normalized = normalizeUserCode(rawCode);
  if (!normalized) {
    return htmlResponse(
      renderDeviceEntryPage({ userEmail, error: "Invalid device code format. Expected XXXX-XXXX." }),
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
        error: "Device code not found, expired, or already used.",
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

  const csrfOk = await verifyCsrf(request, publicOrigin, csrfToken);
  if (!csrfOk) {
    return htmlResponse(renderErrorPage("Invalid CSRF Token", "CSRF verification failed."), 403);
  }

  if (decision !== "approve" && decision !== "deny") {
    return htmlResponse(renderErrorPage("Invalid Decision", "Expected approve or deny."), 400);
  }

  if (deviceName && deviceName.length > MAX_DEVICE_NAME_LENGTH) {
    return htmlResponse(
      renderErrorPage("Invalid Machine Name", "Machine name must be at most 64 characters."),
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
        "Code Unavailable",
        "This device code is invalid, expired, or has already been processed.",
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
      agent_version: live?.agent_version ?? d.agent_version ?? undefined,
      connected_at: live?.connected_at,
      last_seen_at: live?.last_seen_at ?? d.last_seen_at ?? undefined,
    };
  });
}

/**
 * GET / and GET /dashboard — Web Device Management Console (or Sign-In page).
 */
export async function handleDashboardGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return htmlResponse(
      renderSignInPage({
        next: "/dashboard",
        googleEnabled: isGoogleConfigured(env),
        githubEnabled: isGitHubConfigured(env),
        devMode: isDevMode(env),
      }),
    );
  }

  const { csrfToken, setCookieHeader } = ensureCsrfToken(request, env);
  const headers = new Headers();
  if (setCookieHeader) {
    headers.append("Set-Cookie", setCookieHeader);
  }

  const [devices, audits] = await Promise.all([
    getMergedUserDevices(session.userId, env),
    env.USER_HUB.getByName(session.userId).getAuditLogs(DEFAULT_AUDIT_LIMIT),
  ]);

  return htmlResponse(
    renderDashboardPage({
      userEmail: session.email ?? session.userId,
      userName: session.name,
      publicOrigin: getPublicOrigin(request, env),
      csrfToken,
      devices,
      audits,
    }),
    200,
    headers,
  );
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

/**
 * GET /api/audit?limit=10 — Fetches recent metadata-only audit logs from UserHubDO (default 10, max 50).
 */
export async function handleAuditGet(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  const session = await getAuthenticatedSession(request, env);
  if (!session) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }

  const url = new URL(request.url);
  const rawLimit = Number.parseInt(
    url.searchParams.get("limit") ?? String(DEFAULT_AUDIT_LIMIT),
    10,
  );
  const limit = Number.isFinite(rawLimit)
    ? Math.min(Math.max(1, rawLimit), MAX_AUDIT_ROWS)
    : DEFAULT_AUDIT_LIMIT;

  const entries = await env.USER_HUB.getByName(session.userId).getAuditLogs(limit);
  return Response.json({ entries }, { headers: { "Cache-Control": "no-store" } });
}

/**
 * DELETE /api/audit — Clears all stored metadata-only audit logs for the authenticated user.
 */
export async function handleAuditDelete(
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

  const { deleted } = await env.USER_HUB.getByName(session.userId).clearAuditLogs();

  logEvent("info", "audit_logs_cleared", {
    user_id: session.userId,
    deleted,
  });

  return Response.json(
    { cleared: true, deleted },
    { headers: { "Cache-Control": "no-store" } },
  );
}
