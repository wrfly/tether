import { beforeAll, describe, expect, it } from "vitest";
import { exports } from "cloudflare:workers";
import { detectAcceptLanguage, LANG_COOKIE_NAME } from "../src/i18n";
import { GITHUB_REPO_URL, GOOGLE_SITE_VERIFICATION_TOKEN } from "../src/ui";
import {
  CookieJar,
  provisionDevice,
  setupTestDb,
  signInWithMockGoogle,
  TEST_ORIGIN,
} from "./helpers";

beforeAll(async () => {
  await setupTestDb();
});

function extractTagSection(html: string, tagName: "header" | "footer"): string {
  const re = new RegExp(`<${tagName}\\b[^>]*>[\\s\\S]*?<\\/${tagName}>`, "i");
  const match = re.exec(html);
  expect(match, `expected <${tagName}> in HTML`).not.toBeNull();
  return match![0];
}

function assertStrictCspAndNoInlineScript(res: Response, html: string): void {
  const csp = res.headers.get("Content-Security-Policy") ?? "";
  expect(csp).toContain("script-src 'self'");
  expect(csp).not.toContain("script-src 'unsafe-inline'");
  expect(html).not.toMatch(/\bonclick=/i);
  expect(html).not.toMatch(/<script(?:\s[^>]*)?>\s*[^<\s]/i);
  expect(html).toContain('<script src="/assets/site.js" defer></script>');
}

function assertHeaderAndFooterLayout(html: string): void {
  const header = extractTagSection(html, "header");
  const footer = extractTagSection(html, "footer");

  // Top-right header has GitHub link, bilingual toggle, and brand logo
  expect(header).toContain(`href="${GITHUB_REPO_URL}"`);
  expect(header).toContain('target="_blank"');
  expect(header).toContain('rel="noopener noreferrer"');
  expect(header).toContain('data-action="toggle-lang"');
  expect(header).toContain("中文");
  expect(header).toContain("EN");
  expect(header).toContain('src="/assets/logo.jpg"');

  // Top header NEVER contains Privacy Policy or Terms of Service links
  expect(header).not.toContain('href="/privacy"');
  expect(header).not.toContain('href="/terms"');

  // Footer ALWAYS contains Privacy Policy and Terms of Service links
  expect(footer).toContain('href="/privacy"');
  expect(footer).toContain('href="/terms"');

  // Favicon links use the new optimized brand assets
  expect(html).toContain('<link rel="icon" type="image/png" sizes="128x128" href="/assets/logo.png" />');
  expect(html).toContain('<link rel="shortcut icon" href="/favicon.ico" />');
}

describe("Home UI, Brand Icons, Navigation Layout & Bilingual i18n", () => {
  it("serves real optimized logo/favicon binary images and external site.js with strict headers", async () => {
    const jpgRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/logo.jpg`);
    expect(jpgRes.status).toBe(200);
    expect(jpgRes.headers.get("Content-Type")).toBe("image/jpeg");
    expect(jpgRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(jpgRes.headers.get("Cache-Control")).toContain("max-age=86400");
    const jpgBytes = new Uint8Array(await jpgRes.arrayBuffer());
    expect(jpgBytes.byteLength).toBeGreaterThan(1000);
    expect(jpgBytes.byteLength).toBeLessThan(30_000);
    expect(Array.from(jpgBytes.slice(0, 3))).toEqual([0xff, 0xd8, 0xff]);

    const pngRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/logo.png`);
    expect(pngRes.status).toBe(200);
    expect(pngRes.headers.get("Content-Type")).toBe("image/png");
    expect(pngRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(pngRes.headers.get("Cache-Control")).toContain("max-age=86400");
    const pngBytes = new Uint8Array(await pngRes.arrayBuffer());
    expect(pngBytes.byteLength).toBeGreaterThan(1000);
    expect(Array.from(pngBytes.slice(0, 4))).toEqual([0x89, 0x50, 0x4e, 0x47]);

    const icoRes = await exports.default.fetch(`${TEST_ORIGIN}/favicon.ico`);
    expect(icoRes.status).toBe(200);
    expect(icoRes.headers.get("Content-Type")).toBe("image/x-icon");
    expect(icoRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(icoRes.headers.get("Cache-Control")).toContain("max-age=86400");
    const icoBytes = new Uint8Array(await icoRes.arrayBuffer());
    expect(icoBytes.byteLength).toBeGreaterThan(500);
    expect(Array.from(icoBytes.slice(0, 4))).toEqual([0x00, 0x00, 0x01, 0x00]);

    const siteJsRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/site.js`);
    expect(siteJsRes.status).toBe(200);
    expect(siteJsRes.headers.get("Content-Type")).toContain("application/javascript");
    expect(siteJsRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const siteJs = await siteJsRes.text();
    expect(siteJs).toContain('a[data-action="toggle-lang"]');
    expect(siteJs).toContain(`${LANG_COOKIE_NAME}=`);
  });

  it("places GitHub + bilingual switcher in top-right nav and keeps privacy/terms strictly in footer across public pages", async () => {
    for (const path of ["/", "/privacy", "/terms", "/login"]) {
      const res = await exports.default.fetch(`${TEST_ORIGIN}${path}`);
      expect(res.status).toBe(200);
      const html = await res.text();
      assertStrictCspAndNoInlineScript(res, html);
      assertHeaderAndFooterLayout(html);

      if (path === "/") {
        expect(html).toContain(
          `<meta name="google-site-verification" content="${GOOGLE_SITE_VERIFICATION_TOKEN}" />`,
        );
        // Outside footer, landing page must NOT contain /privacy or /terms links
        const withoutFooter = html.replace(/<footer\b[^>]*>[\s\S]*?<\/footer>/i, "");
        expect(withoutFooter).not.toContain('href="/privacy"');
        expect(withoutFooter).not.toContain('href="/terms"');
      }
    }
  });

  it("switches smoothly between English and Chinese via ?lang, cookie, and Accept-Language while preserving verification meta and query params", async () => {
    // Accept-Language helper unit checks
    expect(detectAcceptLanguage(null)).toBe("en");
    expect(detectAcceptLanguage("en-US,en;q=0.9")).toBe("en");
    expect(detectAcceptLanguage("zh-CN,zh;q=0.9,en;q=0.8")).toBe("zh");
    expect(detectAcceptLanguage("en-US;q=0.9,zh-CN;q=0.8")).toBe("en");
    expect(detectAcceptLanguage("fr-FR,fr;q=0.9")).toBe("en");

    // 1. Query param ?lang=zh switches / to Chinese and sets tether_lang=zh cookie
    const zhHomeRes = await exports.default.fetch(`${TEST_ORIGIN}/?lang=zh`);
    expect(zhHomeRes.status).toBe(200);
    const zhHomeHtml = await zhHomeRes.text();
    assertStrictCspAndNoInlineScript(zhHomeRes, zhHomeHtml);
    assertHeaderAndFooterLayout(zhHomeHtml);
    expect(zhHomeHtml).toContain('<html lang="zh-CN">');
    expect(zhHomeHtml).toContain(
      `<meta name="google-site-verification" content="${GOOGLE_SITE_VERIFICATION_TOKEN}" />`,
    );
    expect(zhHomeHtml).toContain("安全连接你的本地开发机与 Gemini");
    expect(zhHomeHtml).toContain("隐私政策");
    expect(zhHomeHtml).toContain("用户协议");
    expect(zhHomeHtml).toContain('data-target-lang="en"');
    const setCookies = zhHomeRes.headers.getSetCookie?.() ?? [];
    expect(setCookies.some((c) => c.startsWith(`${LANG_COOKIE_NAME}=zh;`))).toBe(true);

    // 2. Cookie tether_lang=zh persists Chinese on /privacy, /terms, and /login without ?lang
    const zhPrivacyRes = await exports.default.fetch(`${TEST_ORIGIN}/privacy`, {
      headers: { Cookie: `${LANG_COOKIE_NAME}=zh` },
    });
    expect(zhPrivacyRes.status).toBe(200);
    const zhPrivacyHtml = await zhPrivacyRes.text();
    assertStrictCspAndNoInlineScript(zhPrivacyRes, zhPrivacyHtml);
    assertHeaderAndFooterLayout(zhPrivacyHtml);
    expect(zhPrivacyHtml).toContain("<h1>隐私政策</h1>");
    expect(zhPrivacyHtml).toContain("Google API Services User Data Policy");

    const zhTermsRes = await exports.default.fetch(`${TEST_ORIGIN}/terms`, {
      headers: { Cookie: `${LANG_COOKIE_NAME}=zh` },
    });
    expect(zhTermsRes.status).toBe(200);
    const zhTermsHtml = await zhTermsRes.text();
    assertStrictCspAndNoInlineScript(zhTermsRes, zhTermsHtml);
    assertHeaderAndFooterLayout(zhTermsHtml);
    expect(zhTermsHtml).toContain("<h1>用户协议</h1>");

    const zhLoginRes = await exports.default.fetch(`${TEST_ORIGIN}/login?next=%2Fdevice`, {
      headers: { Cookie: `${LANG_COOKIE_NAME}=zh` },
    });
    expect(zhLoginRes.status).toBe(200);
    const zhLoginHtml = await zhLoginRes.text();
    assertStrictCspAndNoInlineScript(zhLoginRes, zhLoginHtml);
    assertHeaderAndFooterLayout(zhLoginHtml);
    expect(zhLoginHtml).toContain("<h1>登录 Tether</h1>");
    // Toggle link preserves ?next=%2Fdevice when switching to en
    expect(zhLoginHtml).toContain('href="/login?next=%2Fdevice&amp;lang=en"');

    // 3. Accept-Language: zh-CN automatically renders Chinese, and ?lang=en overrides it
    const autoZhRes = await exports.default.fetch(`${TEST_ORIGIN}/`, {
      headers: { "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8" },
    });
    expect(autoZhRes.status).toBe(200);
    expect(await autoZhRes.text()).toContain("安全连接你的本地开发机与 Gemini");

    const overrideEnRes = await exports.default.fetch(`${TEST_ORIGIN}/?lang=en`, {
      headers: { "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8" },
    });
    expect(overrideEnRes.status).toBe(200);
    const overrideEnHtml = await overrideEnRes.text();
    expect(overrideEnHtml).toContain('<html lang="en">');
    expect(overrideEnHtml).toContain("Securely Connect Your Local Machines to Gemini");
    const overrideCookies = overrideEnRes.headers.getSetCookie?.() ?? [];
    expect(overrideCookies.some((c) => c.startsWith(`${LANG_COOKIE_NAME}=en;`))).toBe(true);
  });

  it("renders bilingual Console (/dashboard) and Device page (/device) with brand logo, GitHub link, and footer legal links", async () => {
    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "ui-i18n-user",
      email: "bilingual@example.com",
      name: "Bilingual User",
    });
    await provisionDevice(jar, "dev-macbook");

    // Dashboard in Chinese via ?lang=zh
    const zhDashRes = await jar.fetch("/dashboard?lang=zh");
    expect(zhDashRes.status).toBe(200);
    const zhDashHtml = await zhDashRes.text();
    assertStrictCspAndNoInlineScript(zhDashRes, zhDashHtml);
    assertHeaderAndFooterLayout(zhDashHtml);
    expect(zhDashHtml).toContain('<html lang="zh-CN">');
    expect(zhDashHtml).toContain("Tether 控制台");
    expect(zhDashHtml).toContain("审批模式与 AI 自动审查");
    expect(zhDashHtml).toContain("已绑定设备（1）");
    expect(zhDashHtml).toContain("dev-macbook");
    expect(zhDashHtml).toContain('<script src="/assets/dashboard.js" defer></script>');

    // Cookie persisted by jar -> /device renders in Chinese automatically
    const zhDeviceRes = await jar.fetch("/device");
    expect(zhDeviceRes.status).toBe(200);
    const zhDeviceHtml = await zhDeviceRes.text();
    assertStrictCspAndNoInlineScript(zhDeviceRes, zhDeviceHtml);
    assertHeaderAndFooterLayout(zhDeviceHtml);
    expect(zhDeviceHtml).toContain("<h1>绑定本地设备</h1>");

    // Switch back to English via ?lang=en
    const enDashRes = await jar.fetch("/dashboard?lang=en");
    expect(enDashRes.status).toBe(200);
    const enDashHtml = await enDashRes.text();
    assertStrictCspAndNoInlineScript(enDashRes, enDashHtml);
    assertHeaderAndFooterLayout(enDashHtml);
    expect(enDashHtml).toContain('<html lang="en">');
    expect(enDashHtml).toContain("Tether Console");
    expect(enDashHtml).toContain("Approval &amp; AI Auto-Reviewer");
  });
});
