import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";

export type IdentityProvider = "google" | "github";

export interface OAuthUserProps {
  userId: string;
  email: string | null;
  name: string | null;
  avatarUrl: string | null;
  provider: IdentityProvider;
}

export interface TetherEnv extends Env {
  OAUTH_PROVIDER?: OAuthHelpers;
  GATEWAY_PUBLIC_URL?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  SESSION_SECRET?: string;
  DEV_MODE?: string;
  APPROVAL_SYNC_WAIT_MS?: string;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

export function isDevMode(env: TetherEnv): boolean {
  return env.DEV_MODE === "true";
}

/**
 * Resolves the canonical public origin for metadata, redirect URIs, and cookies.
 *
 * Uses GATEWAY_PUBLIC_URL when explicitly configured to a non-loopback HTTPS origin,
 * or to a loopback origin when the incoming request itself is loopback. Never allows
 * a non-loopback host to be downgraded to an insecure http:// or loopback origin.
 */
export function getPublicOrigin(request: Request, env: TetherEnv): string {
  const reqUrl = new URL(request.url);
  const configured = env.GATEWAY_PUBLIC_URL?.trim();

  if (configured) {
    try {
      const cfgUrl = new URL(configured);
      const cfgIsHttps = cfgUrl.protocol === "https:";
      const cfgIsLoopback = isLoopbackHostname(cfgUrl.hostname);
      const reqIsHttps = reqUrl.protocol === "https:";
      const reqIsLoopback = isLoopbackHostname(reqUrl.hostname);

      if (cfgIsHttps && !cfgIsLoopback) {
        return cfgUrl.origin;
      }
      if (cfgIsLoopback && reqIsLoopback) {
        return reqIsHttps ? reqUrl.origin : cfgUrl.origin;
      }
    } catch {
      // Ignore malformed configured URL and fall back to request origin.
    }
  }

  if (reqUrl.protocol === "http:" && !isLoopbackHostname(reqUrl.hostname)) {
    const upgraded = new URL(reqUrl.toString());
    upgraded.protocol = "https:";
    return upgraded.origin;
  }

  return reqUrl.origin;
}

export function isSecureOrigin(request: Request, env: TetherEnv): boolean {
  try {
    const origin = new URL(getPublicOrigin(request, env));
    return origin.protocol === "https:";
  } catch {
    return new URL(request.url).protocol === "https:";
  }
}

export type LogLevel = "info" | "warn" | "error";

/**
 * Structured JSON logger.
 *
 * Privacy invariant: Callers MUST NEVER pass tool arguments, file contents,
 * paths, shell commands, stdout/stderr, access/device tokens, or cookies.
 */
export function logEvent(
  level: LogLevel,
  event: string,
  fields: Record<string, string | number | boolean | null | undefined> = {},
): void {
  const payload = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    event,
    ...fields,
  });
  if (level === "error") {
    console.error(payload);
  } else if (level === "warn") {
    console.warn(payload);
  } else {
    console.log(payload);
  }
}
