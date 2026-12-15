import { isDevMode, isSecureOrigin, type IdentityProvider, type TetherEnv } from "./env";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Unambiguous uppercase alphanumeric charset for CLI Device Flow user_code (no 0/O/1/I).
const USER_CODE_CHARSET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export const SESSION_COOKIE_NAME = "tether_session";
export const CSRF_COOKIE_NAME = "tether_csrf";
export const OAUTH_TXN_COOKIE_NAME = "tether_oauth_txn";
export const UPSTREAM_STATE_COOKIE_NAME = "tether_upstream_state";

const CSRF_TOKEN_PATTERN = /^[0-9a-f]{64}$/;

export function generateCsrfToken(): string {
  return randomHex(32);
}

export function isValidCsrfToken(token: string | null | undefined): token is string {
  return typeof token === "string" && CSRF_TOKEN_PATTERN.test(token);
}

export const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
const DEV_FALLBACK_SESSION_SECRET =
  "tether-local-dev-only-session-secret-0123456789abcdef";

export interface SessionPayload {
  userId: string;
  email: string | null;
  name: string | null;
  provider: IdentityProvider;
  sid: string;
  exp: number; // Unix timestamp in seconds
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function randomHex(byteLength: number): string {
  return bytesToHex(randomBytes(byteLength));
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) {
    return null;
  }
  const padded = str + "=".repeat((4 - (str.length % 4)) % 4);
  const base64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export function randomBase64Url(byteLength: number): string {
  return base64UrlEncode(randomBytes(byteLength));
}

export async function sha256Bytes(input: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string): Promise<string> {
  return bytesToHex(await sha256Bytes(input));
}

export async function pkceS256Challenge(verifier: string): Promise<string> {
  return base64UrlEncode(await sha256Bytes(verifier));
}

/**
 * Generates an 8-character human-readable user_code formatted as XXXX-XXXX.
 */
export function generateUserCode(): string {
  const bytes = randomBytes(8);
  let chars = "";
  for (let i = 0; i < 8; i++) {
    chars += USER_CODE_CHARSET[bytes[i] % USER_CODE_CHARSET.length];
  }
  return `${chars.slice(0, 4)}-${chars.slice(4)}`;
}

/**
 * Normalizes user-entered device codes ("abcdefgh" or "abcd-efgh" -> "ABCD-EFGH").
 */
export function normalizeUserCode(raw: string): string | null {
  const cleaned = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (cleaned.length !== 8) {
    return null;
  }
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4)}`;
}

/**
 * Generates a high-entropy device token: `tth_<64 lowercase hex chars>` (256 bits).
 */
export function generateDeviceToken(): string {
  return `tth_${randomHex(32)}`;
}

/**
 * Constant-time string comparison via Web Crypto SHA-256 + timingSafeEqual.
 * Avoids leaking both value and length differences.
 */
export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  return crypto.subtle.timingSafeEqual(hashA, hashB);
}

export function resolveSessionSecret(env: TetherEnv): string {
  const secret = env.SESSION_SECRET?.trim();
  if (secret && secret.length >= 32) {
    return secret;
  }
  if (isDevMode(env)) {
    return DEV_FALLBACK_SESSION_SECRET;
  }
  throw new Error("SESSION_SECRET must be configured (>= 32 characters)");
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export async function signSessionToken(
  payload: SessionPayload,
  secret: string,
): Promise<string> {
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(payloadB64)),
  );
  return `${payloadB64}.${base64UrlEncode(sig)}`;
}

export async function verifySessionToken(
  token: string,
  secret: string,
): Promise<SessionPayload | null> {
  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0 || dotIdx === token.length - 1 || token.indexOf(".", dotIdx + 1) !== -1) {
    return null;
  }
  const payloadB64 = token.slice(0, dotIdx);
  const sigB64 = token.slice(dotIdx + 1);

  const sigBytes = base64UrlDecode(sigB64);
  if (!sigBytes) {
    return null;
  }

  const key = await importHmacKey(secret);
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(payloadB64)),
  );
  if (
    sigBytes.byteLength !== expectedSig.byteLength ||
    !crypto.subtle.timingSafeEqual(sigBytes, expectedSig)
  ) {
    return null;
  }

  const payloadBytes = base64UrlDecode(payloadB64);
  if (!payloadBytes) {
    return null;
  }

  try {
    const parsed = JSON.parse(decoder.decode(payloadBytes)) as Partial<SessionPayload>;
    if (
      typeof parsed.userId !== "string" ||
      !parsed.userId ||
      typeof parsed.sid !== "string" ||
      !parsed.sid ||
      typeof parsed.exp !== "number" ||
      (parsed.provider !== "google" && parsed.provider !== "github")
    ) {
      return null;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (parsed.exp <= nowSec) {
      return null;
    }
    return {
      userId: parsed.userId,
      email: typeof parsed.email === "string" ? parsed.email : null,
      name: typeof parsed.name === "string" ? parsed.name : null,
      provider: parsed.provider,
      sid: parsed.sid,
      exp: parsed.exp,
    };
  } catch {
    return null;
  }
}

export function parseCookies(request: Request): Record<string, string> {
  const header = request.headers.get("Cookie");
  if (!header) {
    return {};
  }
  const out: Record<string, string> = {};
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const name = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (name) {
      try {
        out[name] = decodeURIComponent(val);
      } catch {
        out[name] = val;
      }
    }
  }
  return out;
}

export interface CookieOptions {
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "Lax" | "Strict" | "None";
  path?: string;
  maxAge?: number;
}

export function serializeCookie(
  name: string,
  value: string,
  options: CookieOptions = {},
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path ?? "/"}`);
  if (options.maxAge !== undefined) {
    parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  }
  if (options.httpOnly) {
    parts.push("HttpOnly");
  }
  if (options.secure) {
    parts.push("Secure");
  }
  parts.push(`SameSite=${options.sameSite ?? "Lax"}`);
  return parts.join("; ");
}

export function buildSessionCookie(
  token: string,
  request: Request,
  env: TetherEnv,
): string {
  return serializeCookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: isSecureOrigin(request, env),
    sameSite: "Lax",
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
}

export function buildCsrfCookie(
  csrfToken: string,
  request: Request,
  env: TetherEnv,
): string {
  return serializeCookie(CSRF_COOKIE_NAME, csrfToken, {
    httpOnly: false, // Readable by same-origin dashboard JS for X-CSRF-Token header
    secure: isSecureOrigin(request, env),
    sameSite: "Lax",
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
}

export function buildClearCookie(
  name: string,
  request: Request,
  env: TetherEnv,
  httpOnly = true,
): string {
  return serializeCookie(name, "", {
    httpOnly,
    secure: isSecureOrigin(request, env),
    sameSite: "Lax",
    path: "/",
    maxAge: 0,
  });
}

export async function getAuthenticatedSession(
  request: Request,
  env: TetherEnv,
): Promise<SessionPayload | null> {
  const cookies = parseCookies(request);
  const raw = cookies[SESSION_COOKIE_NAME];
  if (!raw) {
    return null;
  }
  let secret: string;
  try {
    secret = resolveSessionSecret(env);
  } catch {
    return null;
  }
  return verifySessionToken(raw, secret);
}

/**
 * Checks that a browser state-changing request originates from expectedOrigin.
 *
 * Accepts `Origin: null` only when the browser-controlled Fetch Metadata header
 * `Sec-Fetch-Site` explicitly asserts `same-origin` (for example, privacy
 * extensions or cached pages that previously sent `Referrer-Policy: no-referrer`),
 * while still rejecting sandboxed iframes and cross-site requests.
 */
export function isSameOriginRequest(request: Request, expectedOrigin: string): boolean {
  const originHeader = request.headers.get("Origin");
  const secFetchSite = request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase() ?? "";

  if (originHeader) {
    if (originHeader === expectedOrigin) {
      return secFetchSite !== "cross-site";
    }
    if (originHeader === "null") {
      return secFetchSite === "same-origin";
    }
    return false;
  }

  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  return true;
}

/**
 * Verifies same-origin Origin / Fetch Metadata headers and double-submit CSRF token.
 */
export async function verifyCsrf(
  request: Request,
  expectedOrigin: string,
  submittedToken: string | null,
): Promise<boolean> {
  if (!isSameOriginRequest(request, expectedOrigin)) {
    return false;
  }
  const cookies = parseCookies(request);
  const cookieToken = cookies[CSRF_COOKIE_NAME];
  if (!isValidCsrfToken(cookieToken) || !isValidCsrfToken(submittedToken)) {
    return false;
  }
  return timingSafeEqualStrings(cookieToken, submittedToken);
}

/**
 * Validates that a redirect target is a safe local relative path (no open redirects).
 */
export function sanitizeNextPath(next: string | null | undefined, fallback = "/"): string {
  if (!next) {
    return fallback;
  }
  const trimmed = next.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("\\")) {
    return fallback;
  }
  // Reject control characters or scheme injection
  if (/[\r\n\t]/.test(trimmed)) {
    return fallback;
  }
  return trimmed;
}

// ============================================================================
// HKDF-SHA256 + AES-256-GCM Secret Encryption (User-scoped API Key Storage)
// ============================================================================

const SECRET_CIPHERTEXT_VERSION = "v1";
const AES_GCM_IV_BYTES = 12; // 96-bit IV (NIST SP 800-38D recommended)
const AES_GCM_TAG_MIN_BYTES = 16; // 128-bit authentication tag
const HKDF_REVIEWER_KEY_SALT = encoder.encode("tether:hkdf:reviewer-api-key:salt:v1");
const HKDF_REVIEWER_KEY_INFO = encoder.encode("tether:aes-256-gcm:reviewer-api-key:v1");

async function deriveAes256GcmKey(secret: string): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_REVIEWER_KEY_SALT,
      info: HKDF_REVIEWER_KEY_INFO,
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Encrypts a UTF-8 secret with AES-256-GCM using a dedicated 256-bit key derived
 * from `secret` via HKDF-SHA256 and a fresh random 96-bit IV per invocation.
 *
 * Output format: `v1.<base64url(iv)>.<base64url(ciphertext||tag)>`
 */
export async function encryptSecret(
  plaintext: string,
  secret: string,
  aad?: string,
): Promise<string> {
  const key = await deriveAes256GcmKey(secret);
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const algorithm = aad
    ? { name: "AES-GCM" as const, iv, additionalData: encoder.encode(aad) }
    : { name: "AES-GCM" as const, iv };
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(algorithm, key, encoder.encode(plaintext)),
  );
  return `${SECRET_CIPHERTEXT_VERSION}.${base64UrlEncode(iv)}.${base64UrlEncode(ciphertext)}`;
}

/**
 * Decrypts a ciphertext produced by `encryptSecret`. Returns `null` on any
 * format error, wrong key, wrong AAD, or authentication tag mismatch.
 */
export async function decryptSecret(
  encoded: string,
  secret: string,
  aad?: string,
): Promise<string | null> {
  const parts = encoded.split(".");
  if (parts.length !== 3 || parts[0] !== SECRET_CIPHERTEXT_VERSION) {
    return null;
  }
  const iv = base64UrlDecode(parts[1]);
  const ciphertext = base64UrlDecode(parts[2]);
  if (!iv || iv.byteLength !== AES_GCM_IV_BYTES) {
    return null;
  }
  if (!ciphertext || ciphertext.byteLength < AES_GCM_TAG_MIN_BYTES) {
    return null;
  }

  try {
    const key = await deriveAes256GcmKey(secret);
    const algorithm = aad
      ? { name: "AES-GCM" as const, iv, additionalData: encoder.encode(aad) }
      : { name: "AES-GCM" as const, iv };
    const plainBytes = await crypto.subtle.decrypt(algorithm, key, ciphertext);
    return decoder.decode(plainBytes);
  } catch {
    return null;
  }
}

/**
 * Returns a non-sensitive display hint for a saved API key (e.g. `...abcd`),
 * never revealing the full key even for short values.
 */
export function maskApiKey(apiKey: string): string {
  const trimmed = apiKey.trim();
  if (trimmed.length >= 8) {
    return `...${trimmed.slice(-4)}`;
  }
  if (trimmed.length >= 4) {
    return `...${trimmed.slice(-2)}`;
  }
  return "...";
}

/**
 * Defensively strips any occurrence of `secret` from error/diagnostic strings.
 */
export function redactSecret(text: string, secret: string | null | undefined): string {
  if (!secret) {
    return text;
  }
  return text.split(secret).join("[REDACTED]");
}
