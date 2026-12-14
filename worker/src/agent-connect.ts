import { sha256Hex } from "./crypto";
import { lookupActiveDeviceByTokenHash } from "./db";
import { logEvent, type TetherEnv } from "./env";
import { ERROR_CODES } from "./protocol";

/**
 * GET /agent/connect — Outbound WSS entry point for local `tether up` agents.
 *
 * Validates `Upgrade: websocket` and `Authorization: Bearer <device_token>`
 * against D1 `devices` (`revoked_at IS NULL`), then forwards the WebSocket
 * upgrade to the user's isolated `UserHubDO`.
 */
export async function handleAgentConnect(
  request: Request,
  env: TetherEnv,
): Promise<Response> {
  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response("Upgrade Required", {
      status: 426,
      headers: { Upgrade: "websocket" },
    });
  }

  const authHeader = request.headers.get("Authorization") ?? "";
  const match = /^Bearer\s+([^\s]+)$/i.exec(authHeader.trim());
  if (!match) {
    return Response.json(
      { error: ERROR_CODES.UNAUTHORIZED, message: "Missing or malformed Bearer device token" },
      { status: 401 },
    );
  }

  const deviceToken = match[1];
  const tokenHash = await sha256Hex(deviceToken);
  const device = await lookupActiveDeviceByTokenHash(env.DB, tokenHash);

  if (!device) {
    logEvent("warn", "agent_connect_unauthorized", { reason: "unknown_or_revoked_token" });
    return Response.json(
      { error: ERROR_CODES.UNAUTHORIZED, message: "Invalid or revoked device token" },
      { status: 401 },
    );
  }

  // Forward upgrade request to the user's isolated UserHubDO with verified identity headers.
  const headers = new Headers(request.headers);
  // Strip raw Authorization token before crossing internal boundary.
  headers.delete("Authorization");
  headers.set("X-Tether-Device-Id", device.id);
  headers.set("X-Tether-User-Id", device.user_id);
  headers.set("X-Tether-Device-Name", device.name);
  headers.set("X-Tether-Device-Default", device.is_default ? "1" : "0");
  if (device.os) headers.set("X-Tether-Device-Os", device.os);
  if (device.arch) headers.set("X-Tether-Device-Arch", device.arch);
  if (device.agent_version) headers.set("X-Tether-Device-Agent-Version", device.agent_version);

  const doRequest = new Request("https://user-hub.internal/agent/connect", {
    method: "GET",
    headers,
  });

  const stub = env.USER_HUB.getByName(device.user_id);
  return stub.fetch(doRequest);
}
