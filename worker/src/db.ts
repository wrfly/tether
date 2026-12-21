import {
  generateDeviceToken,
  normalizeUserCode,
  sha256Hex,
} from "./crypto";
import type { IdentityProvider } from "./env";
import type { DeviceTokenErrorCode } from "./protocol";

export const DEVICE_CODE_TTL_SECONDS = 600;
export const DEVICE_POLL_INTERVAL_SECONDS = 5;
export const DEVICE_SLOW_DOWN_INTERVAL_SECONDS = 10;
const DEVICE_POLL_MIN_GAP_MS = 4500;

export interface UserRecord {
  id: string;
  email: string | null;
  name: string | null;
  avatar_url: string | null;
  provider: IdentityProvider;
  provider_subject: string;
  created_at: string;
  updated_at: string;
}

export interface DeviceCodeRecord {
  device_code_hash: string;
  user_code: string;
  device_name: string;
  os: string | null;
  arch: string | null;
  agent_version: string | null;
  status: "pending" | "approved" | "denied" | "consumed";
  user_id: string | null;
  approved_device_name: string | null;
  expires_at: string;
  last_polled_at: string | null;
  created_at: string;
}

export interface DeviceRecord {
  id: string;
  user_id: string;
  name: string;
  token_hash: string;
  is_default: number;
  os: string | null;
  arch: string | null;
  agent_version: string | null;
  created_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
}

export async function upsertUser(
  db: D1Database,
  input: {
    provider: IdentityProvider;
    providerSubject: string;
    email: string | null;
    name: string | null;
    avatarUrl: string | null;
  },
): Promise<UserRecord> {
  const now = new Date().toISOString();
  const existing = await db
    .prepare("SELECT * FROM users WHERE provider = ? AND provider_subject = ?")
    .bind(input.provider, input.providerSubject)
    .first<UserRecord>();

  if (existing) {
    await db
      .prepare(
        `UPDATE users
         SET email = COALESCE(?, email),
             name = COALESCE(?, name),
             avatar_url = COALESCE(?, avatar_url),
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(input.email, input.name, input.avatarUrl, now, existing.id)
      .run();

    const updated = await db
      .prepare("SELECT * FROM users WHERE id = ?")
      .bind(existing.id)
      .first<UserRecord>();
    return updated ?? existing;
  }

  const id = crypto.randomUUID();
  await db
    .prepare(
      `INSERT INTO users (id, email, name, avatar_url, provider, provider_subject, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      input.email,
      input.name,
      input.avatarUrl,
      input.provider,
      input.providerSubject,
      now,
      now,
    )
    .run();

  return {
    id,
    email: input.email,
    name: input.name,
    avatar_url: input.avatarUrl,
    provider: input.provider,
    provider_subject: input.providerSubject,
    created_at: now,
    updated_at: now,
  };
}

export async function getUserById(
  db: D1Database,
  userId: string,
): Promise<UserRecord | null> {
  return db
    .prepare("SELECT * FROM users WHERE id = ?")
    .bind(userId)
    .first<UserRecord>();
}

export async function pruneExpiredDeviceCodes(
  db: D1Database,
  nowIso = new Date().toISOString(),
): Promise<void> {
  await db
    .prepare("DELETE FROM device_codes WHERE expires_at <= ?")
    .bind(nowIso)
    .run();
}

export async function createDeviceCode(
  db: D1Database,
  input: {
    deviceCodeHash: string;
    userCode: string;
    deviceName: string;
    os?: string | null;
    arch?: string | null;
    agentVersion?: string | null;
    expiresAt: string;
  },
): Promise<void> {
  const now = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO device_codes (
        device_code_hash, user_code, device_name, os, arch, agent_version,
        status, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
    )
    .bind(
      input.deviceCodeHash,
      input.userCode,
      input.deviceName,
      input.os ?? null,
      input.arch ?? null,
      input.agentVersion ?? null,
      input.expiresAt,
      now,
    )
    .run();
}

export async function getDeviceCodeByUserCode(
  db: D1Database,
  rawUserCode: string,
): Promise<DeviceCodeRecord | null> {
  const normalized = normalizeUserCode(rawUserCode);
  if (!normalized) {
    return null;
  }
  return db
    .prepare("SELECT * FROM device_codes WHERE user_code = ?")
    .bind(normalized)
    .first<DeviceCodeRecord>();
}

export async function decideDeviceCode(
  db: D1Database,
  input: {
    userCode: string;
    userId: string;
    decision: "approved" | "denied";
    approvedDeviceName?: string;
  },
): Promise<DeviceCodeRecord | null> {
  const normalized = normalizeUserCode(input.userCode);
  if (!normalized) {
    return null;
  }
  const now = new Date().toISOString();
  const row = await db
    .prepare(
      `UPDATE device_codes
       SET status = ?,
           user_id = ?,
           approved_device_name = COALESCE(?, device_name)
       WHERE user_code = ?
         AND status = 'pending'
         AND expires_at > ?
       RETURNING *`,
    )
    .bind(
      input.decision,
      input.userId,
      input.approvedDeviceName?.trim() || null,
      normalized,
      now,
    )
    .first<DeviceCodeRecord>();
  return row ?? null;
}

export type DeviceTokenPollResult =
  | {
      ok: true;
      deviceId: string;
      deviceName: string;
      deviceToken: string;
      userId: string;
      userEmail: string | null;
      isDefault: boolean;
      os: string | null;
      arch: string | null;
      agentVersion: string | null;
    }
  | {
      ok: false;
      error: DeviceTokenErrorCode;
      interval?: number;
    };

/**
 * Atomically polls / redeems a Device Flow authorization code.
 *
 * Security invariants:
 * - Redeems `approved -> consumed` in a single atomic SQL UPDATE ... RETURNING
 *   to prevent replay and concurrent double-issuance.
 * - Generates the high-entropy `device_token` strictly at redemption time and
 *   stores ONLY its SHA-256 hash in `devices.token_hash`. Plaintext is never
 *   persisted to D1 or KV.
 */
export async function pollOrRedeemDeviceCode(
  db: D1Database,
  deviceCodeHash: string,
): Promise<DeviceTokenPollResult> {
  const nowDate = new Date();
  const now = nowDate.toISOString();

  // Attempt atomic redemption first: approved -> consumed (single-use, concurrency-safe).
  const redeemed = await db
    .prepare(
      `UPDATE device_codes
       SET status = 'consumed', last_polled_at = ?
       WHERE device_code_hash = ?
         AND status = 'approved'
         AND expires_at > ?
         AND user_id IS NOT NULL
       RETURNING *`,
    )
    .bind(now, deviceCodeHash, now)
    .first<DeviceCodeRecord>();

  if (redeemed && redeemed.user_id) {
    const deviceId = crypto.randomUUID();
    const deviceName = (redeemed.approved_device_name || redeemed.device_name).trim() || "machine";
    const deviceToken = generateDeviceToken();
    const tokenHash = await sha256Hex(deviceToken);

    // Automatically mark as default if user has no existing active default device.
    const existingDefault = await db
      .prepare(
        "SELECT id FROM devices WHERE user_id = ? AND revoked_at IS NULL AND is_default = 1 LIMIT 1",
      )
      .bind(redeemed.user_id)
      .first<{ id: string }>();
    const isDefault = !existingDefault;

    await db
      .prepare(
        `INSERT INTO devices (
          id, user_id, name, token_hash, is_default, os, arch, agent_version, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        deviceId,
        redeemed.user_id,
        deviceName,
        tokenHash,
        isDefault ? 1 : 0,
        redeemed.os,
        redeemed.arch,
        redeemed.agent_version,
        now,
      )
      .run();

    const user = await getUserById(db, redeemed.user_id);

    return {
      ok: true,
      deviceId,
      deviceName,
      deviceToken,
      userId: redeemed.user_id,
      userEmail: user?.email ?? null,
      isDefault,
      os: redeemed.os,
      arch: redeemed.arch,
      agentVersion: redeemed.agent_version,
    };
  }

  // Not redeemed; inspect current status for accurate RFC 8628 error code.
  const current = await db
    .prepare("SELECT * FROM device_codes WHERE device_code_hash = ?")
    .bind(deviceCodeHash)
    .first<DeviceCodeRecord>();

  if (!current) {
    return { ok: false, error: "expired_token" };
  }

  if (current.status === "denied") {
    return { ok: false, error: "access_denied" };
  }

  if (current.status === "consumed" || current.expires_at <= now) {
    if (current.expires_at <= now) {
      await db
        .prepare("DELETE FROM device_codes WHERE device_code_hash = ? AND expires_at <= ?")
        .bind(deviceCodeHash, now)
        .run();
    }
    return { ok: false, error: "expired_token" };
  }

  if (current.status === "pending") {
    let tooFast = false;
    if (current.last_polled_at) {
      const elapsedMs = nowDate.getTime() - Date.parse(current.last_polled_at);
      if (Number.isFinite(elapsedMs) && elapsedMs < DEVICE_POLL_MIN_GAP_MS) {
        tooFast = true;
      }
    }

    await db
      .prepare("UPDATE device_codes SET last_polled_at = ? WHERE device_code_hash = ?")
      .bind(now, deviceCodeHash)
      .run();

    if (tooFast) {
      return {
        ok: false,
        error: "slow_down",
        interval: DEVICE_SLOW_DOWN_INTERVAL_SECONDS,
      };
    }

    return {
      ok: false,
      error: "authorization_pending",
      interval: DEVICE_POLL_INTERVAL_SECONDS,
    };
  }

  return { ok: false, error: "expired_token" };
}

export async function lookupActiveDeviceByTokenHash(
  db: D1Database,
  tokenHash: string,
): Promise<DeviceRecord | null> {
  return db
    .prepare("SELECT * FROM devices WHERE token_hash = ? AND revoked_at IS NULL")
    .bind(tokenHash)
    .first<DeviceRecord>();
}

export async function listActiveDevicesForUser(
  db: D1Database,
  userId: string,
): Promise<DeviceRecord[]> {
  const res = await db
    .prepare(
      `SELECT * FROM devices
       WHERE user_id = ? AND revoked_at IS NULL
       ORDER BY is_default DESC, created_at ASC`,
    )
    .bind(userId)
    .all<DeviceRecord>();
  return res.results;
}

export async function getActiveDeviceForUser(
  db: D1Database,
  userId: string,
  deviceId: string,
): Promise<DeviceRecord | null> {
  return db
    .prepare("SELECT * FROM devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
    .bind(deviceId, userId)
    .first<DeviceRecord>();
}

export async function updateDeviceForUser(
  db: D1Database,
  userId: string,
  deviceId: string,
  updates: { name?: string; isDefault?: boolean },
): Promise<DeviceRecord | null> {
  const existing = await getActiveDeviceForUser(db, userId, deviceId);
  if (!existing) {
    return null;
  }

  const nextName = updates.name !== undefined ? updates.name.trim() : existing.name;
  const nextDefault =
    updates.isDefault !== undefined ? (updates.isDefault ? 1 : 0) : existing.is_default;

  const statements: D1PreparedStatement[] = [];
  if (updates.isDefault === true) {
    statements.push(
      db
        .prepare("UPDATE devices SET is_default = 0 WHERE user_id = ? AND revoked_at IS NULL")
        .bind(userId),
    );
  }
  statements.push(
    db
      .prepare(
        "UPDATE devices SET name = ?, is_default = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
      )
      .bind(nextName, nextDefault, deviceId, userId),
  );

  await db.batch(statements);
  return getActiveDeviceForUser(db, userId, deviceId);
}

export async function revokeDeviceForUser(
  db: D1Database,
  userId: string,
  deviceId: string,
): Promise<boolean> {
  const now = new Date().toISOString();
  const row = await db
    .prepare(
      `UPDATE devices
       SET revoked_at = ?, is_default = 0
       WHERE id = ? AND user_id = ? AND revoked_at IS NULL
       RETURNING id`,
    )
    .bind(now, deviceId, userId)
    .first<{ id: string }>();
  return Boolean(row);
}

export async function touchDeviceMetadata(
  db: D1Database,
  deviceId: string,
  meta: { os?: string; arch?: string; agentVersion?: string },
): Promise<void> {
  const now = new Date().toISOString();
  await db
    .prepare(
      `UPDATE devices
       SET last_seen_at = ?,
           os = COALESCE(?, os),
           arch = COALESCE(?, arch),
           agent_version = COALESCE(?, agent_version)
       WHERE id = ? AND revoked_at IS NULL`,
    )
    .bind(
      now,
      meta.os ?? null,
      meta.arch ?? null,
      meta.agentVersion ?? null,
      deviceId,
    )
    .run();
}

export async function listAllDevicesForUser(
  db: D1Database,
  userId: string,
): Promise<DeviceRecord[]> {
  const res = await db
    .prepare(
      `SELECT * FROM devices
       WHERE user_id = ?
       ORDER BY created_at ASC`,
    )
    .bind(userId)
    .all<DeviceRecord>();
  return res.results;
}

/**
 * Atomically deletes all D1 records belonging to `userId` (`device_codes`,
 * `devices`, and `users`) in a single batch for self-service account deletion.
 */
export async function deleteUserAccountData(
  db: D1Database,
  userId: string,
): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM device_codes WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM devices WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM users WHERE id = ?").bind(userId),
  ]);
}
