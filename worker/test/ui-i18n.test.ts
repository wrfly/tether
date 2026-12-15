import { beforeAll, describe, expect, it } from "vitest";
import { exports } from "cloudflare:workers";
import { detectAcceptLanguage, LANG_COOKIE_NAME } from "../src/i18n";
import {
  GITHUB_LATEST_RELEASE_URL,
  GITHUB_RELEASES_URL,
  GITHUB_REPO_URL,
  GOOGLE_SITE_VERIFICATION_TOKEN,
  LATEST_RELEASE_TAG,
  RELEASE_ASSETS,
  RELEASE_CHECKSUMS_URL,
} from "../src/ui";
import {
  connectMockAgent,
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

  // Top-right header has Releases link, GitHub link, bilingual toggle, and brand logo
  expect(header).toContain('href="/releases"');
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

  // Favicon & Apple Touch Icon links use valid icons across every HTML page
  expect(html).toContain('<link rel="icon" href="/favicon.ico" sizes="any" type="image/x-icon" />');
  expect(html).toContain('<link rel="shortcut icon" href="/favicon.ico" type="image/x-icon" />');
  expect(html).toContain('<link rel="icon" type="image/png" sizes="128x128" href="/assets/logo.png" />');
  expect(html).toContain('<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />');
}

describe("Home UI, Brand Icons, Navigation Layout & Bilingual i18n", () => {
  it("serves real optimized logo/favicon/apple-touch-icon binary images for GET and HEAD with strict headers", async () => {
    const jpgRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/logo.jpg`);
    expect(jpgRes.status).toBe(200);
    expect(jpgRes.headers.get("Content-Type")).toBe("image/jpeg");
    expect(jpgRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(jpgRes.headers.get("Cache-Control")).toContain("max-age=86400");
    const jpgBytes = new Uint8Array(await jpgRes.arrayBuffer());
    expect(jpgBytes.byteLength).toBeGreaterThan(1000);
    expect(jpgBytes.byteLength).toBeLessThan(30_000);
    expect(Array.from(jpgBytes.slice(0, 3))).toEqual([0xff, 0xd8, 0xff]);
    expect(jpgRes.headers.get("Content-Length")).toBe(String(jpgBytes.byteLength));

    const jpgHead = await exports.default.fetch(`${TEST_ORIGIN}/assets/logo.jpg`, { method: "HEAD" });
    expect(jpgHead.status).toBe(200);
    expect(jpgHead.headers.get("Content-Type")).toBe("image/jpeg");
    expect(jpgHead.headers.get("Content-Length")).toBe(String(jpgBytes.byteLength));
    expect((await jpgHead.arrayBuffer()).byteLength).toBe(0);

    const expectedPngDimensions: Record<string, [number, number]> = {
      "/assets/logo.png": [128, 128],
      "/apple-touch-icon.png": [180, 180],
      "/apple-touch-icon-precomposed.png": [180, 180],
    };

    for (const [pngPath, [expectedW, expectedH]] of Object.entries(expectedPngDimensions)) {
      const pngRes = await exports.default.fetch(`${TEST_ORIGIN}${pngPath}`);
      expect(pngRes.status).toBe(200);
      expect(pngRes.headers.get("Content-Type")).toBe("image/png");
      expect(pngRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(pngRes.headers.get("Cache-Control")).toContain("max-age=86400");
      const pngBytes = new Uint8Array(await pngRes.arrayBuffer());
      expect(pngBytes.byteLength).toBeGreaterThan(1000);
      expect(Array.from(pngBytes.slice(0, 4))).toEqual([0x89, 0x50, 0x4e, 0x47]);
      const view = new DataView(pngBytes.buffer, pngBytes.byteOffset, pngBytes.byteLength);
      expect(view.getUint32(16, false)).toBe(expectedW);
      expect(view.getUint32(20, false)).toBe(expectedH);
      expect(pngRes.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));

      const pngHead = await exports.default.fetch(`${TEST_ORIGIN}${pngPath}`, { method: "HEAD" });
      expect(pngHead.status).toBe(200);
      expect(pngHead.headers.get("Content-Type")).toBe("image/png");
      expect(pngHead.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
      expect((await pngHead.arrayBuffer()).byteLength).toBe(0);
    }

    const icoRes = await exports.default.fetch(`${TEST_ORIGIN}/favicon.ico`);
    expect(icoRes.status).toBe(200);
    expect(icoRes.headers.get("Content-Type")).toBe("image/x-icon");
    expect(icoRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(icoRes.headers.get("Cache-Control")).toContain("max-age=86400");
    const icoBytes = new Uint8Array(await icoRes.arrayBuffer());
    expect(icoBytes.byteLength).toBeGreaterThan(500);
    expect(Array.from(icoBytes.slice(0, 4))).toEqual([0x00, 0x00, 0x01, 0x00]);
    const icoView = new DataView(icoBytes.buffer, icoBytes.byteOffset, icoBytes.byteLength);
    expect(icoView.getUint16(4, true)).toBe(2); // 32x32 + 16x16 multi-frame ICO
    expect(icoRes.headers.get("Content-Length")).toBe(String(icoBytes.byteLength));

    const icoHead = await exports.default.fetch(`${TEST_ORIGIN}/favicon.ico`, { method: "HEAD" });
    expect(icoHead.status).toBe(200);
    expect(icoHead.headers.get("Content-Type")).toBe("image/x-icon");
    expect(icoHead.headers.get("Cache-Control")).toContain("max-age=86400");
    expect(icoHead.headers.get("Content-Length")).toBe(String(icoBytes.byteLength));
    expect((await icoHead.arrayBuffer()).byteLength).toBe(0);

    const icoPost = await exports.default.fetch(`${TEST_ORIGIN}/favicon.ico`, { method: "POST" });
    expect(icoPost.status).toBe(405);
    expect(icoPost.headers.get("Allow")).toBe("GET, HEAD");

    const siteJsRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/site.js`);
    expect(siteJsRes.status).toBe(200);
    expect(siteJsRes.headers.get("Content-Type")).toContain("application/javascript");
    expect(siteJsRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const siteJs = await siteJsRes.text();
    expect(siteJs).toContain('a[data-action="toggle-lang"]');
    expect(siteJs).toContain(`${LANG_COOKIE_NAME}=`);

    const siteJsHead = await exports.default.fetch(`${TEST_ORIGIN}/assets/site.js`, { method: "HEAD" });
    expect(siteJsHead.status).toBe(200);
    expect((await siteJsHead.arrayBuffer()).byteLength).toBe(0);
  });

  it("places GitHub + bilingual switcher in top-right nav and keeps privacy/terms strictly in footer across public pages", async () => {
    for (const path of ["/", "/releases", "/privacy", "/terms", "/login"]) {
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
    expect(zhPrivacyHtml).toContain("不持久化工具调用历史日志");
    expect(zhPrivacyHtml).toContain("root_dir");
    expect(zhPrivacyHtml).not.toContain("仅含元数据的审计日志");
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

  it("renders multi-page bilingual Console (/dashboard, /dashboard/guide, /dashboard/settings) with one-click copy and Device page (/device)", async () => {
    // Unauthenticated visits to subpages render Sign-In preserving `next`
    for (const subPath of ["/dashboard", "/dashboard/guide", "/dashboard/settings"]) {
      const unauthRes = await exports.default.fetch(`${TEST_ORIGIN}${subPath}`);
      expect(unauthRes.status).toBe(200);
      const unauthHtml = await unauthRes.text();
      assertStrictCspAndNoInlineScript(unauthRes, unauthHtml);
      assertHeaderAndFooterLayout(unauthHtml);
      expect(unauthHtml).toContain(`next=${encodeURIComponent(subPath)}`);
    }

    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "ui-i18n-user",
      email: "bilingual@example.com",
      name: "Bilingual User",
    });
    const devOnline = await provisionDevice(jar, "dev-macbook");
    const devOffline = await provisionDevice(jar, "dev-backup");
    const longRootDir = "/Users/bilingual/workspace/really-long-project-directory/tether";
    const agent = await connectMockAgent(devOnline.device_token, {
      name: "dev-macbook",
      os: "darwin",
      arch: "arm64",
      root_dir: longRootDir,
      agent_version: "0.2.0",
    });

    try {
      // 1. /dashboard (Devices) in Chinese via ?lang=zh
      const zhDashRes = await jar.fetch("/dashboard?lang=zh");
      expect(zhDashRes.status).toBe(200);
      const zhDashHtml = await zhDashRes.text();
      assertStrictCspAndNoInlineScript(zhDashRes, zhDashHtml);
      assertHeaderAndFooterLayout(zhDashHtml);
      expect(zhDashHtml).toContain('<html lang="zh-CN">');
      expect(zhDashHtml).toContain("Tether 控制台");
      expect(zhDashHtml).toContain('href="/dashboard" aria-current="page"');
      expect(zhDashHtml).toContain('href="/dashboard/guide"');
      expect(zhDashHtml).toContain('href="/dashboard/settings"');
      // Quick Connect stacks MCP URL and login command into two full-width rows with one-click copy
      expect(zhDashHtml).toContain(".copy-stack { display: flex; flex-direction: column; gap: 16px; }");
      expect(zhDashHtml).toContain("overflow-x: auto;");
      expect(zhDashHtml).toContain("white-space: nowrap;");
      expect(zhDashHtml).toContain('<div class="copy-stack">');
      expect(zhDashHtml).not.toContain('<div class="grid-2">');
      const zhMcpIdx = zhDashHtml.indexOf('data-copy-item="mcp-url"');
      const zhLoginIdx = zhDashHtml.indexOf('data-copy-item="device-login"');
      expect(zhMcpIdx).toBeGreaterThan(-1);
      expect(zhLoginIdx).toBeGreaterThan(zhMcpIdx);
      expect(zhDashHtml).toContain(`data-copy-box data-copy-text="${TEST_ORIGIN}/mcp"`);
      expect(zhDashHtml).toContain(`data-copy-box data-copy-text="tether login --gateway ${TEST_ORIGIN}"`);
      expect(zhDashHtml).toContain('data-action="copy-text"');
      expect(zhDashHtml).toContain("已绑定设备（2）");
      expect(zhDashHtml).toContain("dev-macbook");
      expect(zhDashHtml).toContain("dev-backup");

      // Device table does NOT display visible device IDs or a "copy device ID" button
      expect(zhDashHtml).not.toContain("copy-chip");
      expect(zhDashHtml).not.toContain("复制设备 ID");
      expect(zhDashHtml).not.toContain("Copy device ID");
      expect(zhDashHtml).not.toContain(`data-copy-text="${devOnline.device_id}"`);
      expect(zhDashHtml).not.toContain(`data-copy-text="${devOffline.device_id}"`);
      expect(zhDashHtml).not.toContain(`>${devOnline.device_id}<`);
      expect(zhDashHtml).not.toContain(`>${devOffline.device_id}<`);
      // Action buttons keep internal data-device-id attributes for set-default / rename / revoke
      expect(zhDashHtml).toContain(`data-action="set-default" data-device-id="${devOffline.device_id}"`);
      expect(zhDashHtml).toContain(`data-action="rename" data-device-id="${devOnline.device_id}"`);
      expect(zhDashHtml).toContain(`data-action="revoke" data-device-id="${devOnline.device_id}"`);

      // Root Dir renders as clean read-only plain text with title tooltip (not boxed <code> or <input>)
      expect(zhDashHtml).toContain(
        `<span class="device-path" title="${longRootDir}">${longRootDir}</span>`,
      );
      expect(zhDashHtml).not.toContain(`<code>${longRootDir}</code>`);
      expect(zhDashHtml).toContain('<td><span class="muted">—</span></td>');

      expect(zhDashHtml).not.toContain("审批模式与 AI 自动审查");
      expect(zhDashHtml).not.toContain("近期审计日志");
      expect(zhDashHtml).toContain('<script src="/assets/dashboard.js" defer></script>');

      // 2. /dashboard/guide (Setup Guide) inherits zh cookie and provides copy boxes for install.sh, MCP, login, up, service
      const zhGuideRes = await jar.fetch("/dashboard/guide");
      expect(zhGuideRes.status).toBe(200);
      const zhGuideHtml = await zhGuideRes.text();
      assertStrictCspAndNoInlineScript(zhGuideRes, zhGuideHtml);
      assertHeaderAndFooterLayout(zhGuideHtml);
      expect(zhGuideHtml).toContain('<html lang="zh-CN">');
      expect(zhGuideHtml).toContain('href="/dashboard/guide" aria-current="page"');
      expect(zhGuideHtml).toContain("Tether 使用教程");
      expect(zhGuideHtml).toContain(`data-copy-text="curl -fsSL ${TEST_ORIGIN}/install.sh | sh"`);
      expect(zhGuideHtml).toContain('href="/releases"');
      expect(zhGuideHtml).toContain(`data-copy-text="${TEST_ORIGIN}/mcp"`);
      expect(zhGuideHtml).toContain(`data-copy-text="tether login --gateway ${TEST_ORIGIN}"`);
      expect(zhGuideHtml).toContain('data-copy-text="tether up --dir ./your-project"');
      expect(zhGuideHtml).toContain('data-copy-text="tether service install --dir ./your-project"');
      // Step 1 is one-click install before Step 2 login
      const zhInstallIdx = zhGuideHtml.indexOf('data-copy-item="guide-install-sh"');
      const zhGuideLoginIdx = zhGuideHtml.indexOf('data-copy-item="guide-device-login"');
      expect(zhInstallIdx).toBeGreaterThan(-1);
      expect(zhGuideLoginIdx).toBeGreaterThan(zhInstallIdx);

      // 3. /dashboard/settings (Personal Settings) inherits zh cookie and shows Approval & AI Reviewer form
      const zhSettingsRes = await jar.fetch("/dashboard/settings");
      expect(zhSettingsRes.status).toBe(200);
      const zhSettingsHtml = await zhSettingsRes.text();
      assertStrictCspAndNoInlineScript(zhSettingsRes, zhSettingsHtml);
      assertHeaderAndFooterLayout(zhSettingsHtml);
      expect(zhSettingsHtml).toContain('<html lang="zh-CN">');
      expect(zhSettingsHtml).toContain('href="/dashboard/settings" aria-current="page"');
      expect(zhSettingsHtml).toContain("服务端安全护栏与 AI 三态审查");
      expect(zhSettingsHtml).toContain("账户数据与隐私权利");
      expect(zhSettingsHtml).not.toContain("近期审计日志");

      // 4. /device renders in Chinese automatically
      const zhDeviceRes = await jar.fetch("/device");
      expect(zhDeviceRes.status).toBe(200);
      const zhDeviceHtml = await zhDeviceRes.text();
      assertStrictCspAndNoInlineScript(zhDeviceRes, zhDeviceHtml);
      assertHeaderAndFooterLayout(zhDeviceHtml);
      expect(zhDeviceHtml).toContain("<h1>绑定本地设备</h1>");

      // 5. Switch back to English via ?lang=en across all 3 dashboard pages
      const enDashRes = await jar.fetch("/dashboard?lang=en");
      expect(enDashRes.status).toBe(200);
      const enDashHtml = await enDashRes.text();
      assertStrictCspAndNoInlineScript(enDashRes, enDashHtml);
      assertHeaderAndFooterLayout(enDashHtml);
      expect(enDashHtml).toContain('<html lang="en">');
      expect(enDashHtml).toContain("Tether Console");
      expect(enDashHtml).toContain("Quick Connect (Click to Copy)");
      expect(enDashHtml).toContain('<div class="copy-stack">');
      expect(enDashHtml).not.toContain('<div class="grid-2">');
      const enMcpIdx = enDashHtml.indexOf('data-copy-item="mcp-url"');
      const enLoginIdx = enDashHtml.indexOf('data-copy-item="device-login"');
      expect(enMcpIdx).toBeGreaterThan(-1);
      expect(enLoginIdx).toBeGreaterThan(enMcpIdx);
      expect(enDashHtml).toContain("Linked Machines (2)");
      expect(enDashHtml).not.toContain("Copy device ID");
      expect(enDashHtml).not.toContain("copy-chip");
      expect(enDashHtml).toContain(
        `<span class="device-path" title="${longRootDir}">${longRootDir}</span>`,
      );
      expect(enDashHtml).not.toContain(`<code>${longRootDir}</code>`);

      const enGuideRes = await jar.fetch("/dashboard/guide");
      expect(enGuideRes.status).toBe(200);
      const enGuideHtml = await enGuideRes.text();
      assertStrictCspAndNoInlineScript(enGuideRes, enGuideHtml);
      assertHeaderAndFooterLayout(enGuideHtml);
      expect(enGuideHtml).toContain("Tether Setup Guide");
      expect(enGuideHtml).toContain("Add MCP Endpoint in Gemini");

      const enSettingsRes = await jar.fetch("/dashboard/settings");
      expect(enSettingsRes.status).toBe(200);
      const enSettingsHtml = await enSettingsRes.text();
      assertStrictCspAndNoInlineScript(enSettingsRes, enSettingsHtml);
      assertHeaderAndFooterLayout(enSettingsHtml);
      expect(enSettingsHtml).toContain("Server-Side Guardrail &amp; 3-State AI Reviewer");
      expect(enSettingsHtml).toContain("Account Data &amp; Privacy Rights");

      // 6. Verify dashboard.js supports clipboard API + execCommand fallback + Copied / 已复制 feedback
      const dashJsRes = await exports.default.fetch(`${TEST_ORIGIN}/assets/dashboard.js`);
      expect(dashJsRes.status).toBe(200);
      const dashJs = await dashJsRes.text();
      expect(dashJs).toContain("navigator.clipboard.writeText");
      expect(dashJs).toContain("execCommand('copy')");
      expect(dashJs).toContain("data-copy-box");
      expect(dashJs).toContain("copy-text");
      expect(dashJs).toContain("已复制");
      expect(dashJs).toContain("Copied");
    } finally {
      agent.ws.close();
    }
  });

  it("serves public /install.sh (GET & HEAD) and bilingual /releases download page with strict CSP and honest platform support", async () => {
    // 1. GET /install.sh returns POSIX shell installer with SHA-256 verification
    const scriptRes = await exports.default.fetch(`${TEST_ORIGIN}/install.sh`);
    expect(scriptRes.status).toBe(200);
    expect(scriptRes.headers.get("Content-Type")).toContain("text/plain");
    expect(scriptRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const scriptText = await scriptRes.text();
    expect(scriptText.startsWith("#!/bin/sh\n")).toBe(true);
    expect(scriptText).toContain("SHA256SUMS");
    expect(scriptText).toContain("TETHER_INSTALL_DIR");
    expect(scriptText).toContain("wrfly/tether");
    expect(scriptText).toContain("WSL2");

    // HEAD /install.sh returns empty body with matching Content-Length
    const scriptHead = await exports.default.fetch(`${TEST_ORIGIN}/install.sh`, { method: "HEAD" });
    expect(scriptHead.status).toBe(200);
    expect(scriptHead.headers.get("Content-Length")).toBe(scriptRes.headers.get("Content-Length"));
    expect((await scriptHead.arrayBuffer()).byteLength).toBe(0);

    // POST /install.sh returns 405
    const scriptPost = await exports.default.fetch(`${TEST_ORIGIN}/install.sh`, { method: "POST" });
    expect(scriptPost.status).toBe(405);
    expect(scriptPost.headers.get("Allow")).toBe("GET, HEAD");

    // 2. GET /releases (English default, unauthenticated)
    const enRelRes = await exports.default.fetch(`${TEST_ORIGIN}/releases`);
    expect(enRelRes.status).toBe(200);
    const enRelHtml = await enRelRes.text();
    assertStrictCspAndNoInlineScript(enRelRes, enRelHtml);
    assertHeaderAndFooterLayout(enRelHtml);
    expect(enRelHtml).toContain('<html lang="en">');
    expect(enRelHtml).toContain('<script src="/assets/dashboard.js" defer></script>');
    expect(enRelHtml).toContain(LATEST_RELEASE_TAG);
    expect(enRelHtml).toContain(`data-copy-text="curl -fsSL ${TEST_ORIGIN}/install.sh | sh"`);
    expect(enRelHtml).toContain(
      `data-copy-text="TETHER_VERSION=${LATEST_RELEASE_TAG} curl -fsSL ${TEST_ORIGIN}/install.sh | sh"`,
    );
    expect(enRelHtml).toContain('href="/install.sh"');
    expect(enRelHtml).toContain(`href="${RELEASE_CHECKSUMS_URL}"`);
    expect(enRelHtml).toContain(`href="${GITHUB_RELEASES_URL}"`);
    expect(enRelHtml).toContain(`href="${GITHUB_LATEST_RELEASE_URL}"`);
    expect(enRelHtml).toContain("WSL2");
    expect(enRelHtml).not.toContain("install.ps1");
    expect(enRelHtml).not.toContain("windows_amd64");
    for (const asset of RELEASE_ASSETS) {
      expect(enRelHtml).toContain(`href="${asset.downloadUrl}"`);
      expect(enRelHtml).toContain(asset.filename);
    }

    // 3. GET /releases/?lang=zh renders Simplified Chinese & preserves strict CSP
    const zhRelRes = await exports.default.fetch(`${TEST_ORIGIN}/releases/?lang=zh`);
    expect(zhRelRes.status).toBe(200);
    const zhRelHtml = await zhRelRes.text();
    assertStrictCspAndNoInlineScript(zhRelRes, zhRelHtml);
    assertHeaderAndFooterLayout(zhRelHtml);
    expect(zhRelHtml).toContain('<html lang="zh-CN">');
    expect(zhRelHtml).toContain("下载与安装 Tether CLI");
    expect(zhRelHtml).toContain(`最新版本：${LATEST_RELEASE_TAG}`);
    expect(zhRelHtml).toContain("一键安装（macOS 与 Linux）");
    expect(zhRelHtml).toContain("WSL2");
    expect(zhRelHtml).toContain(`href="${RELEASE_CHECKSUMS_URL}"`);
  });
});
