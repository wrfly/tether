import { parseCookies, serializeCookie } from "./crypto";
import { isSecureOrigin, type TetherEnv } from "./env";

export type Locale = "en" | "zh";

export const LANG_COOKIE_NAME = "tether_lang";
export const LANG_COOKIE_MAX_AGE_SECONDS = 365 * 24 * 60 * 60; // 1 year

export interface LocaleContext {
  locale: Locale;
  setCookieHeader: string | null;
  toggleHref: string;
}

export function normalizeLocale(raw: string | null | undefined): Locale | null {
  if (!raw) return null;
  const lower = raw.trim().toLowerCase();
  if (lower === "zh" || lower.startsWith("zh-")) {
    return "zh";
  }
  if (lower === "en" || lower.startsWith("en-")) {
    return "en";
  }
  return null;
}

/**
 * Parses HTTP Accept-Language and returns "zh" only when Chinese has strictly
 * higher priority (or appears earlier at equal priority) than English.
 * Defaults to "en" when the header is absent, malformed, or prefers English
 * (ensuring Google OAuth crawlers and default HTTP probes receive English).
 */
export function detectAcceptLanguage(header: string | null): Locale {
  if (!header) return "en";

  const entries: Array<{ locale: Locale; q: number; index: number }> = [];
  const parts = header.split(",");

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i].trim();
    if (!part) continue;

    const segments = part.split(";").map((s) => s.trim());
    const tag = segments[0];
    const locale = normalizeLocale(tag);
    if (!locale) continue;

    let q = 1;
    for (let j = 1; j < segments.length; j++) {
      const m = /^q=([0-9.]+)$/i.exec(segments[j]);
      if (m) {
        const parsed = Number.parseFloat(m[1]);
        if (Number.isFinite(parsed) && parsed >= 0 && parsed <= 1) {
          q = parsed;
        }
      }
    }
    if (q > 0) {
      entries.push({ locale, q, index: i });
    }
  }

  if (entries.length === 0) return "en";

  entries.sort((a, b) => (b.q !== a.q ? b.q - a.q : a.index - b.index));
  return entries[0].locale;
}

export function buildToggleHref(
  request: Request,
  targetLocale: Locale,
  overridePath?: string,
): string {
  if (overridePath) {
    const sep = overridePath.includes("?") ? "&" : "?";
    return `${overridePath}${sep}lang=${targetLocale}`;
  }
  if (request.method !== "GET") {
    return `/?lang=${targetLocale}`;
  }
  const url = new URL(request.url);
  const params = new URLSearchParams(url.searchParams);
  params.set("lang", targetLocale);
  return `${url.pathname}?${params.toString()}`;
}

export function resolvePageLocale(
  request: Request,
  env: TetherEnv,
  options?: { overrideTogglePath?: string },
): LocaleContext {
  const url = new URL(request.url);
  const queryLocale = normalizeLocale(url.searchParams.get("lang"));
  const cookies = parseCookies(request);
  const cookieLocale = normalizeLocale(cookies[LANG_COOKIE_NAME]);

  let locale: Locale;
  let setCookieHeader: string | null = null;

  if (queryLocale) {
    locale = queryLocale;
    setCookieHeader = serializeCookie(LANG_COOKIE_NAME, locale, {
      httpOnly: false,
      secure: isSecureOrigin(request, env),
      sameSite: "Lax",
      path: "/",
      maxAge: LANG_COOKIE_MAX_AGE_SECONDS,
    });
  } else if (cookieLocale) {
    locale = cookieLocale;
  } else {
    locale = detectAcceptLanguage(request.headers.get("Accept-Language"));
  }

  const otherLocale: Locale = locale === "en" ? "zh" : "en";
  const toggleHref = buildToggleHref(request, otherLocale, options?.overrideTogglePath);

  return {
    locale,
    setCookieHeader,
    toggleHref,
  };
}

export function withLocaleCookie(
  localeCtx: LocaleContext,
  existingHeaders?: HeadersInit,
): Headers {
  const headers = new Headers(existingHeaders);
  if (localeCtx.setCookieHeader) {
    headers.append("Set-Cookie", localeCtx.setCookieHeader);
  }
  return headers;
}
