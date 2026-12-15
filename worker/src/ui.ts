import type { Locale } from "./i18n";
import {
  DEFAULT_REVIEWER_MODEL,
  type AuditLogEntry,
  type MachineInfo,
  type UserSettingsPublic,
} from "./protocol";

export const GOOGLE_SITE_VERIFICATION_TOKEN =
  "ZKQyHAkrF_0ZcPeu7XbfVpUAxxFo9QcTbVHdE-lSDxA";
export const CONTACT_EMAIL = "root@kfd.me";
export const GITHUB_REPO_URL = "https://github.com/wrfly/tether";

export interface PageLocaleOptions {
  locale?: Locale;
  toggleHref?: string;
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface HtmlResponseOptions {
  /**
   * Omit CSP `form-action` on OAuth consent pages whose `<form method="POST">`
   * legitimately resolves to a 302 redirect to a third-party `redirect_uri`
   * (and its downstream redirect hops, e.g. `oauth-redirect.googleusercontent.com`
   * -> `gemini.google.com`). Chromium enforces `form-action` across the entire
   * post-submit redirect chain and silently blocks the OAuth callback if set to `'self'`.
   */
  allowCrossOriginFormRedirect?: boolean;
}

export function htmlResponse(
  html: string,
  status = 200,
  extraHeaders?: HeadersInit,
  options?: HtmlResponseOptions,
): Response {
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("Vary", "Cookie, Accept-Language");
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "same-origin");
  const cspDirectives = [
    "default-src 'none'",
    "style-src 'unsafe-inline'",
    "img-src 'self' data:",
    "script-src 'self'",
    "connect-src 'self'",
    ...(options?.allowCrossOriginFormRedirect ? [] : ["form-action 'self'"]),
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ];
  headers.set("Content-Security-Policy", cspDirectives.join("; "));
  return new Response(html, { status, headers });
}

export const SITE_SCRIPT = `(() => {
  document.addEventListener('click', (event) => {
    const link = event.target instanceof Element ? event.target.closest('a[data-action="toggle-lang"]') : null;
    if (!(link instanceof HTMLAnchorElement)) return;
    const targetLang = link.getAttribute('data-target-lang');
    if (targetLang !== 'zh' && targetLang !== 'en') return;
    event.preventDefault();
    const secure = window.location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = 'tether_lang=' + encodeURIComponent(targetLang) + '; Path=/; Max-Age=31536000; SameSite=Lax' + secure;
    try {
      const nextUrl = new URL(link.href, window.location.origin);
      nextUrl.searchParams.delete('lang');
      window.location.assign(nextUrl.pathname + nextUrl.search + nextUrl.hash);
    } catch {
      window.location.assign(link.href);
    }
  });
})();
`;

export function siteScriptResponse(): Response {
  return new Response(SITE_SCRIPT, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin",
    },
  });
}

export const DASHBOARD_SCRIPT = `(() => {
  const isZh = (document.documentElement.lang || '').toLowerCase().startsWith('zh');

  function t(en, zh) {
    return isZh ? zh : en;
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }

  async function setDefault(id) {
    const res = await fetch('/api/devices/' + encodeURIComponent(id), {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
      body: JSON.stringify({ is_default: true })
    });
    if (res.ok) location.reload();
    else alert(t('Failed to set default device', '设置默认设备失败'));
  }

  async function renameDevice(id, current) {
    const name = prompt(t('New machine name:', '请输入新的设备名称：'), current);
    if (!name || !name.trim() || name.trim() === current) return;
    const res = await fetch('/api/devices/' + encodeURIComponent(id), {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
      body: JSON.stringify({ name: name.trim() })
    });
    if (res.ok) location.reload();
    else alert(t('Failed to rename device', '重命名设备失败'));
  }

  async function revokeDevice(id, name) {
    const msg = isZh
      ? '确认撤销设备 "' + name + '"？活跃连接将立即断开。'
      : 'Revoke machine "' + name + '"? Active connections will be disconnected immediately.';
    if (!confirm(msg)) return;
    const res = await fetch('/api/devices/' + encodeURIComponent(id), {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) location.reload();
    else alert(t('Failed to revoke device', '撤销设备失败'));
  }

  async function clearAuditLogs() {
    if (!confirm(t('Clear all recent audit logs?', '确认清空所有近期审计日志？'))) return;
    const res = await fetch('/api/audit', {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) location.reload();
    else alert(t('Failed to clear audit logs', '清空审计日志失败'));
  }

  function showSettingsStatus(kind, text) {
    const box = document.getElementById('settings-status');
    if (!box) return;
    box.hidden = false;
    box.className = 'alert ' + (kind === 'ok' ? 'alert-ok' : kind === 'warn' ? 'alert-warn' : 'alert-err');
    box.textContent = text;
  }

  function updateApiKeyUi(hasKey, hint) {
    const badge = document.getElementById('api-key-status');
    const clearBtn = document.querySelector('button[data-action="clear-api-key"]');
    if (badge) {
      badge.className = hasKey ? 'badge badge-ok' : 'badge badge-off';
      badge.textContent = hasKey
        ? (isZh ? '已配置 (' + (hint || '...') + ')' : 'Configured (' + (hint || '...') + ')')
        : t('Not configured', '未配置');
    }
    if (clearBtn instanceof HTMLButtonElement) {
      clearBtn.hidden = !hasKey;
    }
  }

  async function saveSettings(btn) {
    const modeEl = document.getElementById('setting-approval-mode');
    const enabledEl = document.getElementById('setting-reviewer-enabled');
    const keyEl = document.getElementById('setting-api-key');
    const modelEl = document.getElementById('setting-reviewer-model');
    const rulesEl = document.getElementById('setting-custom-rules');

    const payload = {
      approval_mode: modeEl instanceof HTMLSelectElement ? modeEl.value : 'strict',
      reviewer_enabled: enabledEl instanceof HTMLInputElement ? enabledEl.checked : false,
      reviewer_model: modelEl instanceof HTMLInputElement ? (modelEl.value.trim() || '${DEFAULT_REVIEWER_MODEL}') : '${DEFAULT_REVIEWER_MODEL}',
      reviewer_custom_rules: rulesEl instanceof HTMLTextAreaElement ? rulesEl.value : ''
    };
    const rawKey = keyEl instanceof HTMLInputElement ? keyEl.value.trim() : '';
    if (rawKey) {
      payload.reviewer_api_key = rawKey;
    }

    if (btn instanceof HTMLButtonElement) btn.disabled = true;
    showSettingsStatus('warn', t('Saving settings...', '正在保存设置...'));
    try {
      const res = await fetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showSettingsStatus('err', data.message || data.error || t('Failed to save settings', '保存设置失败'));
        return;
      }
      if (keyEl instanceof HTMLInputElement) keyEl.value = '';
      if (data.settings) {
        if (modelEl instanceof HTMLInputElement && data.settings.reviewer_model) {
          modelEl.value = data.settings.reviewer_model;
        }
        updateApiKeyUi(Boolean(data.settings.has_api_key), data.settings.api_key_hint);
      }
      showSettingsStatus(
        'ok',
        t(
          'Settings saved. If you changed approval mode, reconnect or refresh Tether in Gemini.',
          '设置已保存。如修改了审批模式，请在 Gemini 中刷新或重新连接 Tether。'
        )
      );
    } catch {
      showSettingsStatus('err', t('Network error while saving settings', '保存设置时发生网络错误'));
    } finally {
      if (btn instanceof HTMLButtonElement) btn.disabled = false;
    }
  }

  async function clearApiKey(btn) {
    if (
      !confirm(
        t(
          'Remove your saved Gemini API key? AI auto-reviewer will fail closed until a new key is saved.',
          '确认移除已保存的 Gemini API Key？在保存新密钥前，AI 自动审查将默认拒绝执行。'
        )
      )
    ) return;
    if (btn instanceof HTMLButtonElement) btn.disabled = true;
    showSettingsStatus('warn', t('Clearing API key...', '正在清除 API Key...'));
    try {
      const res = await fetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify({ clear_api_key: true })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showSettingsStatus('err', data.message || data.error || t('Failed to clear API key', '清除 API Key 失败'));
        return;
      }
      const keyEl = document.getElementById('setting-api-key');
      if (keyEl instanceof HTMLInputElement) keyEl.value = '';
      updateApiKeyUi(false, null);
      showSettingsStatus('ok', t('Saved Gemini API key cleared.', '已清除保存的 Gemini API Key。'));
    } catch {
      showSettingsStatus('err', t('Network error while clearing API key', '清除 API Key 时发生网络错误'));
    } finally {
      if (btn instanceof HTMLButtonElement) btn.disabled = false;
    }
  }

  async function testReviewer(btn) {
    const keyEl = document.getElementById('setting-api-key');
    const modelEl = document.getElementById('setting-reviewer-model');
    const rulesEl = document.getElementById('setting-custom-rules');

    const payload = {
      reviewer_model: modelEl instanceof HTMLInputElement ? (modelEl.value.trim() || '${DEFAULT_REVIEWER_MODEL}') : '${DEFAULT_REVIEWER_MODEL}',
      reviewer_custom_rules: rulesEl instanceof HTMLTextAreaElement ? rulesEl.value : ''
    };
    const rawKey = keyEl instanceof HTMLInputElement ? keyEl.value.trim() : '';
    if (rawKey) {
      payload.reviewer_api_key = rawKey;
    }

    if (btn instanceof HTMLButtonElement) btn.disabled = true;
    showSettingsStatus(
      'warn',
      t(
        'Testing Gemini reviewer with harmless sample (echo hello)...',
        '正在使用无害样例（echo hello）测试 Gemini 审查器...'
      )
    );
    try {
      const res = await fetch('/api/settings/test-reviewer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showSettingsStatus('err', data.message || data.error || t('Reviewer test failed', '审查器测试失败'));
        return;
      }
      showSettingsStatus(
        'ok',
        (isZh ? '审查器正常 (' : 'Reviewer OK (') +
          data.model + ', ' + data.duration_ms + 'ms): decision=' +
          data.decision + ', risk=' + data.risk + ' — ' + data.reason
      );
    } catch {
      showSettingsStatus('err', t('Network error while testing reviewer', '测试审查器时发生网络错误'));
    } finally {
      if (btn instanceof HTMLButtonElement) btn.disabled = false;
    }
  }

  document.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target.closest('button[data-action]') : null;
    if (!target) return;
    const action = target.getAttribute('data-action');
    if (action === 'clear-audit') {
      void clearAuditLogs();
      return;
    }
    if (action === 'save-settings') {
      void saveSettings(target);
      return;
    }
    if (action === 'clear-api-key') {
      void clearApiKey(target);
      return;
    }
    if (action === 'test-reviewer') {
      void testReviewer(target);
      return;
    }
    const id = target.getAttribute('data-device-id') || '';
    const name = target.getAttribute('data-device-name') || '';
    if (!id) return;
    if (action === 'set-default') {
      void setDefault(id);
    } else if (action === 'rename') {
      void renameDevice(id, name);
    } else if (action === 'revoke') {
      void revokeDevice(id, name);
    }
  });
})();
`;

export function dashboardScriptResponse(): Response {
  return new Response(DASHBOARD_SCRIPT, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin",
    },
  });
}

const BASE_CSS = `
:root {
  --bg: #0b0d12;
  --card: #141821;
  --border: #252c3b;
  --text: #e6eaf2;
  --muted: #9aa4b8;
  --accent: #4f8cff;
  --accent-hover: #3b78eb;
  --ok: #22c55e;
  --warn: #f59e0b;
  --danger: #ef4444;
  --danger-hover: #dc2626;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Noto Sans SC", sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
.container { max-width: 960px; margin: 0 auto; padding: 28px 20px 36px; }
.narrow-wrap { max-width: 480px; margin: 28px auto 36px; }
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 24px;
  margin-bottom: 20px;
}
h1, h2, h3 { margin-top: 0; font-weight: 600; }
h1 { font-size: 1.5rem; margin-bottom: 8px; }
h2 { font-size: 1.15rem; margin-bottom: 12px; }
p { color: var(--muted); margin: 0 0 16px; }
code, .mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.9em;
  background: #0d1017;
  padding: 2px 6px;
  border-radius: 5px;
  border: 1px solid var(--border);
  color: var(--text);
}
.btn {
  display: inline-block;
  border: 1px solid var(--border);
  background: #1d2433;
  color: var(--text);
  padding: 10px 16px;
  border-radius: 8px;
  font-size: 0.95rem;
  font-weight: 500;
  text-decoration: none;
  cursor: pointer;
  text-align: center;
  line-height: 1.25;
}
.btn:hover { background: #262f42; }
.btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn-primary:hover { background: var(--accent-hover); }
.btn-danger { background: transparent; border-color: var(--danger); color: var(--danger); }
.btn-danger:hover { background: var(--danger); color: #fff; }
.btn-sm { padding: 6px 11px; font-size: 0.83rem; }
.btn-block { display: block; width: 100%; margin-bottom: 10px; }
.btn-icon { display: inline-flex; align-items: center; gap: 6px; }
.lang-toggle { display: inline-flex; align-items: center; gap: 4px; }
.lang-active { color: var(--text); font-weight: 600; }
.lang-inactive { color: var(--muted); font-weight: 400; }
.lang-sep { color: var(--border); }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.between { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
.site-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 24px;
}
.header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
label { display: block; font-size: 0.88rem; color: var(--muted); margin-bottom: 6px; }
input[type="text"], input[type="email"], input[type="password"], select, textarea {
  width: 100%;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: #0d1017;
  color: var(--text);
  font-size: 0.95rem;
  font-family: inherit;
  margin-bottom: 14px;
}
textarea { resize: vertical; min-height: 76px; }
.checkbox-row {
  display: flex;
  gap: 10px;
  align-items: flex-start;
  margin-bottom: 16px;
  cursor: pointer;
}
.checkbox-row input[type="checkbox"] {
  width: 16px;
  height: 16px;
  margin-top: 3px;
  accent-color: var(--accent);
}
.hint { color: var(--muted); font-size: 0.83rem; margin: -8px 0 14px; }
.grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; }
.step-num {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  border-radius: 999px;
  background: rgba(79,140,255,.15);
  color: var(--accent);
  font-weight: 700;
  font-size: 0.85rem;
  margin-right: 8px;
}
.brand { display: inline-flex; align-items: center; gap: 10px; text-decoration: none; color: var(--text); }
.brand img {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  object-fit: cover;
  display: block;
  border: 1px solid rgba(79, 140, 255, 0.28);
  box-shadow: 0 2px 10px rgba(0, 0, 0, 0.4);
}
.brand-text { display: flex; flex-direction: column; }
.brand-title { font-size: 1.15rem; font-weight: 700; line-height: 1.2; }
.brand-sub { color: var(--muted); font-size: 0.8rem; line-height: 1.25; margin-top: 2px; }
.footer {
  margin-top: 28px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  color: var(--muted);
  font-size: 0.85rem;
}
.footer a { color: var(--muted); text-decoration: none; }
.footer a:hover { color: var(--text); text-decoration: underline; }
.prose h2 { margin-top: 22px; }
.prose ul { color: var(--muted); padding-left: 20px; margin: 0 0 14px; }
.prose li { margin-bottom: 6px; }
.prose a { color: var(--accent); }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.76rem;
  font-weight: 600;
}
.badge-ok { background: rgba(34,197,94,.15); color: var(--ok); }
.badge-off { background: rgba(154,164,184,.15); color: var(--muted); }
.badge-accent { background: rgba(79,140,255,.15); color: var(--accent); }
.badge-err { background: rgba(239,68,68,.15); color: var(--danger); }
.alert {
  padding: 12px 14px;
  border-radius: 8px;
  margin-bottom: 16px;
  font-size: 0.9rem;
  border: 1px solid var(--border);
}
.alert-warn { background: rgba(245,158,11,.1); border-color: rgba(245,158,11,.35); color: #fcd34d; }
.alert-err { background: rgba(239,68,68,.1); border-color: rgba(239,68,68,.35); color: #fca5a5; }
.alert-ok { background: rgba(34,197,94,.1); border-color: rgba(34,197,94,.35); color: #86efac; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 500; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.03em; }
.code-big {
  font-size: 1.8rem;
  letter-spacing: 0.14em;
  font-weight: 700;
  text-align: center;
  padding: 14px;
  margin: 12px 0 18px;
  display: block;
}
.divider { height: 1px; background: var(--border); margin: 18px 0; }
.muted { color: var(--muted); font-size: 0.85rem; }
`;

const GITHUB_ICON_SVG = `<svg viewBox="0 0 16 16" width="15" height="15" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>`;

function layout(
  title: string,
  body: string,
  options: {
    locale?: Locale;
    extraHead?: string;
    extraScripts?: string;
  } = {},
): string {
  const locale = options.locale ?? "en";
  const htmlLang = locale === "zh" ? "zh-CN" : "en";
  const extraHead = options.extraHead ?? "";
  const extraScripts = options.extraScripts ?? "";
  return `<!doctype html>
<html lang="${htmlLang}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" type="image/png" sizes="128x128" href="/assets/logo.png" />
  <link rel="shortcut icon" href="/favicon.ico" />
  <link rel="apple-touch-icon" href="/assets/logo.jpg" />${extraHead ? `\n  ${extraHead}` : ""}
  <title>${escapeHtml(title)} — Tether</title>
  <style>${BASE_CSS}</style>
</head>
<body>
${body}
<script src="/assets/site.js" defer></script>${extraScripts ? `\n${extraScripts}` : ""}
</body>
</html>`;
}

function renderSiteHeader(options: {
  locale: Locale;
  toggleHref?: string;
  brandTitle?: string;
  brandSubtitle?: string;
  extraActionsHtml?: string;
}): string {
  const isZh = options.locale === "zh";
  const otherLocale: Locale = isZh ? "en" : "zh";
  const toggleHref = options.toggleHref ?? `/?lang=${otherLocale}`;
  const title = options.brandTitle ?? "Tether";
  const subtitleHtml = options.brandSubtitle
    ? `<span class="brand-sub">${escapeHtml(options.brandSubtitle)}</span>`
    : "";

  return `<header class="site-header">
    <a class="brand" href="/">
      <img src="/assets/logo.jpg" alt="Tether logo" width="34" height="34" />
      <span class="brand-text">
        <strong class="brand-title">${escapeHtml(title)}</strong>
        ${subtitleHtml}
      </span>
    </a>
    <nav class="header-actions" aria-label="${isZh ? "顶部导航" : "Top navigation"}">
      <a class="btn btn-sm btn-icon" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer" aria-label="GitHub">
        ${GITHUB_ICON_SVG}
        <span>GitHub</span>
      </a>
      <a class="btn btn-sm lang-toggle" href="${escapeHtml(toggleHref)}" data-action="toggle-lang" data-target-lang="${otherLocale}" title="${isZh ? "Switch to English" : "切换为中文"}" aria-label="${isZh ? "Switch to English" : "切换为中文"}">
        <span class="${isZh ? "lang-active" : "lang-inactive"}">中文</span>
        <span class="lang-sep">/</span>
        <span class="${isZh ? "lang-inactive" : "lang-active"}">EN</span>
      </a>
      ${options.extraActionsHtml ?? ""}
    </nav>
  </header>`;
}

function renderSiteFooter(locale: Locale = "en"): string {
  const isZh = locale === "zh";
  const year = new Date().getUTCFullYear();
  return `<footer class="footer">
    <span>&copy; ${year} Tether &middot; ${isZh ? "联系邮箱：" : "Contact: "}<a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a></span>
    <div class="row">
      <a href="/">${isZh ? "首页" : "Home"}</a>
      <a href="/privacy">${isZh ? "隐私政策" : "Privacy Policy"}</a>
      <a href="/terms">${isZh ? "用户协议" : "Terms of Service"}</a>
    </div>
  </footer>`;
}

export function renderLandingPage(
  options: {
    publicOrigin: string;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const origin = escapeHtml(options.publicOrigin);

  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    extraActionsHtml: `<a class="btn btn-primary btn-sm" href="/login">${isZh ? "登录 / 控制台" : "Sign in / Open Console"}</a>`,
  });

  const body = isZh
    ? `<div class="container">
      ${header}

      <div class="card">
        <h1 style="font-size: 1.85rem; margin-bottom: 10px;">安全连接你的本地开发机与 Gemini</h1>
        <p style="font-size: 1.02rem; max-width: 720px;">
          Tether 是一个多租户 Model Context Protocol（MCP）网关，可将 Gemini 等 MCP 客户端安全桥接到你的个人开发机，无需开放入站防火墙端口，也无需将代码库上传至云端。
        </p>
        <div class="row" style="margin-top: 18px;">
          <a class="btn btn-primary" href="/login">登录 / 进入控制台</a>
          <a class="btn btn-icon" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">${GITHUB_ICON_SVG}<span>查看 GitHub 仓库</span></a>
        </div>
      </div>

      <div class="card">
        <h2>3 步快速开始</h2>
        <div class="grid-3">
          <div>
            <h3><span class="step-num">1</span>添加 MCP 端点</h3>
            <p style="margin-bottom:0;">
              在 Gemini 中添加 <code>${origin}/mcp</code> 作为 MCP 服务器，并通过 OAuth 2.1（PKCE）完成授权。
            </p>
          </div>
          <div>
            <h3><span class="step-num">2</span>绑定本地设备</h3>
            <p style="margin-bottom:0;">
              安装本地 Tether CLI 代理并执行 <code>tether login --gateway ${origin}</code>，在浏览器中确认设备绑定。
            </p>
          </div>
          <div>
            <h3><span class="step-num">3</span>暴露单个工作目录</h3>
            <p style="margin-bottom:0;">
              执行 <code>tether up --dir ./your-project</code>，建立严格限定于该目录的出站 WebSocket 加密隧道。
            </p>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>安全与零内容持久化架构</h2>
        <div class="grid-3">
          <div>
            <h3>仅内存实时转发</h3>
            <p style="margin-bottom:0;">
              文件内容、代码差异、Shell 命令及标准输出/错误仅在内存中流式传输，绝不写入网关数据库或日志。
            </p>
          </div>
          <div>
            <h3>目录沙箱与纯出站连接</h3>
            <p style="margin-bottom:0;">
              本地代理通过 TLS WebSocket 主动向外连接，强制实施工作目录根隔离，并可随时在控制台一键撤销。
            </p>
          </div>
          <div>
            <h3>审批模式与 AI 自动审查</h3>
            <p style="margin-bottom:0;">
              支持 <code>strict</code>、<code>balanced</code> 与 <code>auto</code> 三种 MCP 审批模式，并可选开启自带密钥（BYOK）的失败关闭式 Gemini AI 自动审查。
            </p>
          </div>
        </div>
      </div>

      ${renderSiteFooter(locale)}
    </div>`
    : `<div class="container">
      ${header}

      <div class="card">
        <h1 style="font-size: 1.85rem; margin-bottom: 10px;">Securely Connect Your Local Machines to Gemini</h1>
        <p style="font-size: 1.02rem; max-width: 720px;">
          Tether is a multi-tenant Model Context Protocol (MCP) gateway that bridges Gemini and MCP clients
          to your own development machines without opening inbound firewall ports or uploading your codebase to the cloud.
        </p>
        <div class="row" style="margin-top: 18px;">
          <a class="btn btn-primary" href="/login">Sign in / Open Console</a>
          <a class="btn btn-icon" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">${GITHUB_ICON_SVG}<span>View on GitHub</span></a>
        </div>
      </div>

      <div class="card">
        <h2>Get Started in 3 Steps</h2>
        <div class="grid-3">
          <div>
            <h3><span class="step-num">1</span>Add MCP Endpoint</h3>
            <p style="margin-bottom:0;">
              Add <code>${origin}/mcp</code> as an MCP server in Gemini and authorize via OAuth 2.1 with PKCE.
            </p>
          </div>
          <div>
            <h3><span class="step-num">2</span>Link Your Machine</h3>
            <p style="margin-bottom:0;">
              Install the local Tether CLI agent and run <code>tether login --gateway ${origin}</code> to approve your device in the browser.
            </p>
          </div>
          <div>
            <h3><span class="step-num">3</span>Expose One Workspace</h3>
            <p style="margin-bottom:0;">
              Run <code>tether up --dir ./your-project</code> to establish an outbound WebSocket tunnel scoped strictly to that directory.
            </p>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>Security &amp; Zero-Content-Persistence Architecture</h2>
        <div class="grid-3">
          <div>
            <h3>In-Memory Relay Only</h3>
            <p style="margin-bottom:0;">
              File contents, diffs, shell commands, and stdout/stderr are streamed strictly in memory and never persisted to gateway databases or logs.
            </p>
          </div>
          <div>
            <h3>Sandboxed &amp; Outbound Only</h3>
            <p style="margin-bottom:0;">
              Your local agent connects outbound over TLS WebSockets, enforces workspace root isolation, and can be revoked instantly from the Console.
            </p>
          </div>
          <div>
            <h3>Approval Modes &amp; AI Reviewer</h3>
            <p style="margin-bottom:0;">
              Choose <code>strict</code>, <code>balanced</code>, or <code>auto</code> MCP tool approval modes, and optionally enable a fail-closed BYOK Gemini AI auto-reviewer for mutating calls.
            </p>
          </div>
        </div>
      </div>

      ${renderSiteFooter(locale)}
    </div>`;

  return layout(
    isZh
      ? "通过 MCP 将本地开发机安全连接至 Gemini"
      : "Connect Local Dev Machines to Gemini over MCP",
    body,
    {
      locale,
      extraHead: `<meta name="google-site-verification" content="${GOOGLE_SITE_VERIFICATION_TOKEN}" />`,
    },
  );
}

export function renderPrivacyPage(
  options: { publicOrigin: string } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const origin = escapeHtml(options.publicOrigin);

  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    extraActionsHtml: `<a class="btn btn-primary btn-sm" href="/login">${isZh ? "进入控制台" : "Open Console"}</a>`,
  });

  const body = isZh
    ? `<div class="container">
      ${header}

      <div class="card prose">
        <h1>隐私政策</h1>
        <p class="muted">生效日期：2026 年 12 月 15 日 &middot; 服务：Tether（<code>${origin}</code>）</p>
        <p>
          Tether 遵循严格的数据最小化与零内容持久化原则。本隐私政策说明 Tether 收集哪些有限信息、如何使用和保护这些信息，以及你如何随时删除数据。
        </p>

        <h2>1. 我们收集的信息</h2>
        <ul>
          <li>
            <strong>账户身份信息（OAuth 登录）：</strong>当你使用 Google 或 GitHub 登录时，Tether 仅请求最基础的身份权限（Google：<code>openid</code>、<code>email</code>、<code>profile</code>；GitHub：<code>read:user</code>、<code>user:email</code>），用于识别账户、在控制台显示姓名/邮箱，并隔离你的专属网关空间。
          </li>
          <li>
            <strong>已绑定设备元数据：</strong>针对你通过 <code>tether login</code> 绑定的每台设备，Tether 仅保存自定义设备名、随机生成的设备 ID、设备令牌的 SHA-256 哈希（绝不保存明文设备令牌）、操作系统/架构、代理版本与最近在线时间。
          </li>
          <li>
            <strong>仅含元数据的审计日志：</strong>每个账户最多保留最近 50 条工具调用记录，仅包含元数据：时间戳、设备名、工具名、执行结果状态（如 <code>ok</code>、<code>error</code>、<code>timeout</code>、<code>review_denied</code> 或 <code>review_error</code>）、错误码、耗时及是否截断标记。
          </li>
          <li>
            <strong>可选 BYOK Gemini AI 自动审查配置：</strong>若你自愿开启 AI 自动审查并提供自己的 Google Gemini API Key，Tether 会使用 AES-256-GCM（通过 HKDF-SHA256 派生 256 位密钥，每次保存生成独立 96 位随机 IV）在你的隔离存储中静态加密保存。任何 API 或控制台页面绝不会回传明文密钥，该密钥仅用于代你向 Google Gemini API 发送工具调用安全审查请求。
          </li>
        </ul>

        <h2>2. 零内容持久化（仅内存转发）</h2>
        <p>
          Tether 仅作为你的 MCP 客户端（如 Gemini）与你本地 Tether 代理之间的已认证内存转发通道。<strong>Tether 绝不在数据库、对象存储或服务端日志中保存文件内容、文件路径、编辑差异、Shell 命令或命令的标准输出/错误输出。</strong>
        </p>

        <h2>3. 信息用途与拒绝第三方出售</h2>
        <ul>
          <li>通过 OAuth 2.1 + PKCE 验证你的身份，并强制实施严格的多租户隔离。</li>
          <li>仅将 MCP 工具调用路由至你明确绑定并授权的本地设备。</li>
          <li>若你主动启用，使用你提供的 API Key 调用所选 Google Gemini 模型对变更/执行类工具（<code>write</code>、<code>edit</code>、<code>bash</code>）进行安全评估。</li>
          <li><strong>绝不出售或用于广告：</strong>Tether 绝不向第三方出售、出租或共享你的个人信息用于广告、营销或数据交易。</li>
        </ul>

        <h2>4. Google API Services 用户数据政策（Limited Use）</h2>
        <p>
          Tether 对从 Google API 获取的信息的使用及向其他应用的传输，将严格遵守
          <a href="https://developers.google.com/terms/api-services-user-data-policy" rel="noopener noreferrer" target="_blank">Google API Services User Data Policy</a>，包括其中的 Limited Use（有限使用）要求。Google 用户数据仅用于认证你的 Tether 账户并运行你主动发起的 MCP 网关会话。
        </p>

        <h2>5. 数据保留、安全与删除</h2>
        <ul>
          <li>浏览器、MCP 客户端、本地代理与 Tether 网关之间的全部流量均通过 HTTPS/WSS 加密传输。</li>
          <li>你可随时在控制台撤销任意已绑定设备（立即断开活跃 WebSocket 连接）、一键清空审计日志，或随时清除已加密保存的 BYOK Gemini API Key。</li>
          <li>如需申请彻底删除 Tether 账户及全部关联元数据，请发送邮件至 <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>。</li>
        </ul>

        <h2>6. 联系方式</h2>
        <p style="margin-bottom:0;">
          如对本隐私政策或个人数据有任何疑问，请联系 <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>。
        </p>
      </div>

      ${renderSiteFooter(locale)}
    </div>`
    : `<div class="container">
      ${header}

      <div class="card prose">
        <h1>Privacy Policy</h1>
        <p class="muted">Effective Date: December 15, 2026 &middot; Service: Tether (<code>${origin}</code>)</p>
        <p>
          Tether is designed around strict data minimization and zero content persistence. This Privacy Policy explains
          what limited information Tether collects, how it is used, how it is protected, and how you can delete it.
        </p>

        <h2>1. Information We Collect</h2>
        <ul>
          <li>
            <strong>Account Identity (OAuth Sign-In):</strong> When you sign in with Google or GitHub, Tether requests only
            minimal basic profile scopes (<code>openid</code>, <code>email</code>, and <code>profile</code> for Google;
            <code>read:user</code> and <code>user:email</code> for GitHub) to identify your account, display your name/email
            in the console, and isolate your per-user gateway workspace.
          </li>
          <li>
            <strong>Linked Device Metadata:</strong> For each machine you link via <code>tether login</code>, Tether stores
            your chosen machine name, a randomly generated device ID, a SHA-256 hash of the device token (never the plaintext
            device token), OS/architecture, agent version, and last-seen timestamps.
          </li>
          <li>
            <strong>Metadata-Only Audit Logs:</strong> Each account retains up to 50 recent tool invocation records containing
            only metadata: timestamp, machine name, tool name, outcome status (such as <code>ok</code>, <code>error</code>,
            <code>timeout</code>, <code>review_denied</code>, or <code>review_error</code>), error code, duration, and truncation flag.
          </li>
          <li>
            <strong>Optional BYOK Gemini AI Auto-Reviewer Settings:</strong> If you voluntarily enable the AI Auto-Reviewer and
            provide your own Google Gemini API key, Tether encrypts your API key at rest using AES-256-GCM (with a 256-bit key
            derived via HKDF-SHA256 and a random 96-bit IV per save) inside your isolated per-user storage. The plaintext key is
            never returned by any API or rendered in the console UI, and is used solely to send tool-call safety review requests
            to the Google Gemini API on your behalf.
          </li>
        </ul>

        <h2>2. Zero Content Persistence (In-Memory Relay Only)</h2>
        <p>
          Tether operates strictly as an authenticated in-memory relay between your MCP client (such as Gemini) and your own
          local Tether agent. <strong>Tether never stores file contents, file paths, edit diffs, shell commands, or command
          stdout/stderr outputs</strong> in databases, object storage, or server logs.
        </p>

        <h2>3. How We Use Information &amp; No Third-Party Sale</h2>
        <ul>
          <li>Authenticate you via OAuth 2.1 + PKCE and enforce strict multi-tenant isolation between users.</li>
          <li>Route MCP tool calls exclusively to the local machines you explicitly linked and authorized.</li>
          <li>If enabled by you, evaluate mutating/execution tool calls (<code>write</code>, <code>edit</code>, <code>bash</code>) via your chosen Google Gemini model using your own API key.</li>
          <li><strong>No Sale or Advertising Use:</strong> Tether never sells, rents, or shares your personal information with third parties for advertising, marketing, or data brokerage.</li>
        </ul>

        <h2>4. Google API Services User Data Policy (Limited Use)</h2>
        <p>
          Tether&rsquo;s use and transfer to any other app of information received from Google APIs will adhere to the
          <a href="https://developers.google.com/terms/api-services-user-data-policy" rel="noopener noreferrer" target="_blank">Google API Services User Data Policy</a>,
          including the Limited Use requirements. Google user data is used strictly to authenticate your Tether account and
          operate your user-requested MCP gateway session.
        </p>

        <h2>5. Data Retention, Security &amp; Deletion</h2>
        <ul>
          <li>All traffic between your browser, MCP client, local agent, and the Tether gateway is encrypted in transit over HTTPS/WSS.</li>
          <li>You may revoke any linked machine at any time from the Console (immediately terminating active WebSocket connections), clear your audit logs in one click, or clear your encrypted BYOK Gemini API key at any time.</li>
          <li>To request complete deletion of your Tether account and all associated metadata, contact <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>.</li>
        </ul>

        <h2>6. Contact</h2>
        <p style="margin-bottom:0;">
          If you have any questions about this Privacy Policy or your data, please email
          <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>.
        </p>
      </div>

      ${renderSiteFooter(locale)}
    </div>`;

  return layout(isZh ? "隐私政策" : "Privacy Policy", body, { locale });
}

export function renderTermsPage(
  options: { publicOrigin: string } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const origin = escapeHtml(options.publicOrigin);

  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    extraActionsHtml: `<a class="btn btn-primary btn-sm" href="/login">${isZh ? "进入控制台" : "Open Console"}</a>`,
  });

  const body = isZh
    ? `<div class="container">
      ${header}

      <div class="card prose">
        <h1>用户协议</h1>
        <p class="muted">生效日期：2026 年 12 月 15 日 &middot; 服务：Tether（<code>${origin}</code>）</p>

        <h2>1. 服务说明</h2>
        <p>
          Tether 提供经身份认证的 Model Context Protocol（MCP）转发服务，用于将兼容的 AI 客户端（如 Gemini）连接至你在自有设备上自愿安装和运行的本地 CLI 代理。
        </p>

        <h2>2. 本地执行责任</h2>
        <ul>
          <li>你需自行决定通过 <code>--dir</code> 向 Tether 暴露哪个本地工作目录，并对在自有设备上执行的所有文件编辑与 Shell 命令承担审查责任。</li>
          <li>非严格审批模式及自带密钥（BYOK）的 AI 自动审查等可选功能仅作为辅助安全防护手段，不保证能识别所有非预期或破坏性操作。你对本地设备上执行的全部操作承担完全责任。</li>
        </ul>

        <h2>3. 合规使用</h2>
        <p>
          你同意仅在自己拥有或获得明确授权的设备与代码库上使用 Tether，并遵守适用法律法规及第三方 API 条款（包括使用 BYOK 审查时的 Google Gemini API 条款）。不得尝试干扰、滥用或绕过网关的身份认证与多租户隔离机制。
        </p>

        <h2>4. 免责声明与责任限制</h2>
        <p>
          Tether 按“现状”与“可用性”提供，不作任何明示或默示担保。在法律允许的最大范围内，Tether 运营方不对因在你本地设备上执行工具调用所导致的任何数据丢失、系统损坏或间接损失承担责任。
        </p>

        <h2>5. 终止使用与联系方式</h2>
        <p style="margin-bottom:0;">
          你可随时在控制台撤销已绑定设备并卸载本地代理以停止使用 Tether。如需技术支持、滥用举报或申请删除账户，请联系
          <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>。
        </p>
      </div>

      ${renderSiteFooter(locale)}
    </div>`
    : `<div class="container">
      ${header}

      <div class="card prose">
        <h1>Terms of Service</h1>
        <p class="muted">Effective Date: December 15, 2026 &middot; Service: Tether (<code>${origin}</code>)</p>

        <h2>1. Service Description</h2>
        <p>
          Tether provides an authenticated Model Context Protocol (MCP) relay that connects compatible AI clients (such as
          Gemini) to a local CLI agent that you voluntarily install and operate on your own computer.
        </p>

        <h2>2. Local Execution Responsibility</h2>
        <ul>
          <li>You are solely responsible for choosing which local workspace directory (<code>--dir</code>) you expose to Tether and for reviewing all file edits and shell commands executed on your machines.</li>
          <li>Optional features such as non-strict approval modes or the BYOK AI Auto-Reviewer are convenience safeguards only and do not guarantee detection of all unintended or destructive actions. You assume full responsibility for actions executed on your devices.</li>
        </ul>

        <h2>3. Acceptable Use</h2>
        <p>
          You agree to use Tether only on machines and repositories you own or are explicitly authorized to access, and in
          compliance with applicable laws and third-party API terms (including Google Gemini API terms when using BYOK review).
          Do not attempt to disrupt, abuse, or bypass authentication or tenant isolation on the gateway.
        </p>

        <h2>4. Disclaimer &amp; Limitation of Liability</h2>
        <p>
          Tether is provided &ldquo;as is&rdquo; and &ldquo;as available&rdquo; without warranties of any kind. To the maximum
          extent permitted by law, the operators of Tether are not liable for any data loss, local system damage, or indirect
          damages arising from tool calls executed on your machines.
        </p>

        <h2>5. Termination &amp; Contact</h2>
        <p style="margin-bottom:0;">
          You may stop using Tether at any time by revoking your linked machines in the Console and uninstalling the local
          agent. For support, abuse reports, or account deletion inquiries, contact
          <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>.
        </p>
      </div>

      ${renderSiteFooter(locale)}
    </div>`;

  return layout(isZh ? "用户协议" : "Terms of Service", body, { locale });
}

export function renderErrorPage(
  title: string,
  message: string,
  options: PageLocaleOptions = {},
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const header = renderSiteHeader({ locale, toggleHref: options.toggleHref });

  return layout(
    title,
    `<div class="container">
      ${header}
      <div class="narrow-wrap"><div class="card">
        <h1>${escapeHtml(title)}</h1>
        <div class="alert alert-err">${escapeHtml(message)}</div>
        <a class="btn" href="/">${isZh ? "返回 Tether 首页" : "Back to Tether"}</a>
      </div></div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

export function renderSignInPage(
  options: {
    heading?: string;
    subtitle?: string;
    txnId?: string;
    next?: string;
    googleEnabled: boolean;
    githubEnabled: boolean;
    devMode: boolean;
    error?: string;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const qs = options.txnId
    ? `?txn=${encodeURIComponent(options.txnId)}`
    : options.next
      ? `?next=${encodeURIComponent(options.next)}`
      : "";

  const buttons: string[] = [];
  if (options.googleEnabled) {
    buttons.push(
      `<a class="btn btn-primary btn-block" href="/auth/google${escapeHtml(qs)}">${isZh ? "使用 Google 登录" : "Continue with Google"}</a>`,
    );
  }
  if (options.githubEnabled) {
    buttons.push(
      `<a class="btn btn-block" href="/auth/github${escapeHtml(qs)}">${isZh ? "使用 GitHub 登录" : "Continue with GitHub"}</a>`,
    );
  }
  if (!options.googleEnabled && !options.githubEnabled && !options.devMode) {
    buttons.push(
      `<div class="alert alert-warn">${isZh ? "当前网关尚未配置上游 OAuth 登录提供商。" : "No upstream OAuth providers are configured on this gateway yet."}</div>`,
    );
  }

  const devSection = options.devMode
    ? `<div class="divider"></div>
       <div class="alert alert-warn"><strong>${isZh ? "已启用 DEV_MODE" : "DEV_MODE enabled"}</strong> — ${isZh ? "本地开发调试登录（生产环境严禁启用）。" : "Local development sign-in (never enabled in production)."}</div>
       <form method="POST" action="/auth/dev/login">
         ${options.txnId ? `<input type="hidden" name="txn_id" value="${escapeHtml(options.txnId)}" />` : ""}
         ${options.next ? `<input type="hidden" name="next" value="${escapeHtml(options.next)}" />` : ""}
         <label for="dev-email">${isZh ? "开发者邮箱" : "Dev Email"}</label>
         <input id="dev-email" type="email" name="email" value="dev@tether.local" required />
         <label for="dev-name">${isZh ? "显示名称" : "Display Name"}</label>
         <input id="dev-name" type="text" name="name" value="Local Developer" />
         <button class="btn btn-primary btn-block" type="submit">${isZh ? "本地开发登录" : "Local Dev Sign-In"}</button>
       </form>`
    : "";

  const defaultHeading = isZh ? "登录 Tether" : "Sign in to Tether";
  const defaultSubtitle = isZh
    ? "通过 MCP 将你的本地开发机安全连接至 Gemini。"
    : "Connect your local development machines to Gemini over MCP.";
  const header = renderSiteHeader({ locale, toggleHref: options.toggleHref });

  return layout(
    options.heading ?? (isZh ? "登录" : "Sign in"),
    `<div class="container">
      ${header}
      <div class="narrow-wrap"><div class="card">
        <h1>${escapeHtml(options.heading ?? defaultHeading)}</h1>
        <p>${escapeHtml(options.subtitle ?? defaultSubtitle)}</p>
        ${options.error ? `<div class="alert alert-err">${escapeHtml(options.error)}</div>` : ""}
        ${buttons.join("\n")}
        ${devSection}
      </div></div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

export function renderConsentPage(
  options: {
    clientName: string;
    clientDomain?: string;
    redirectHost: string;
    redirectIsLoopback: boolean;
    scopes: string[];
    userEmail: string;
    txnId: string;
    csrfToken: string;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const scopeList =
    options.scopes.length > 0
      ? options.scopes.map((s) => `<li><code>${escapeHtml(s)}</code></li>`).join("")
      : `<li><code>mcp:tools</code></li>`;

  const loopbackWarning = options.redirectIsLoopback
    ? `<div class="alert alert-warn">${
        isZh
          ? `此客户端将重定向到本地回环地址（<code>${escapeHtml(options.redirectHost)}</code>）。请确认此请求由你本人发起。`
          : `This client redirects to a local loopback address (<code>${escapeHtml(options.redirectHost)}</code>). Make sure you initiated this request yourself.`
      }</div>`
    : "";

  const header = renderSiteHeader({ locale, toggleHref: options.toggleHref });

  return layout(
    isZh ? "授权 MCP 客户端" : "Authorize MCP Client",
    `<div class="container">
      ${header}
      <div class="narrow-wrap"><div class="card">
        <h1>${isZh ? "授权访问" : "Authorize Access"}</h1>
        <p>${isZh ? "当前登录账户：" : "Signed in as "}<strong>${escapeHtml(options.userEmail)}</strong>${isZh ? "" : "."}</p>
        <p><strong>${escapeHtml(options.clientName)}</strong>${
          options.clientDomain ? ` (<code>${escapeHtml(options.clientDomain)}</code>)` : ""
        }${isZh ? " 正在请求访问你的 Tether MCP 网关。" : " is requesting access to your Tether MCP gateway."}</p>
        <p class="muted">${isZh ? "回调目标：" : "Redirect destination: "}<code>${escapeHtml(options.redirectHost)}</code></p>
        ${loopbackWarning}
        <h3>${isZh ? "请求的权限" : "Requested permissions"}</h3>
        <ul>${scopeList}</ul>
        <div class="divider"></div>
        <form method="POST" action="/authorize">
          <input type="hidden" name="txn_id" value="${escapeHtml(options.txnId)}" />
          <input type="hidden" name="csrf_token" value="${escapeHtml(options.csrfToken)}" />
          <div class="row">
            <button class="btn btn-primary" type="submit" name="decision" value="approve">${isZh ? "同意授权" : "Approve"}</button>
            <button class="btn btn-danger" type="submit" name="decision" value="deny">${isZh ? "拒绝" : "Deny"}</button>
          </div>
        </form>
      </div></div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

export function renderDeviceEntryPage(
  options: {
    userEmail: string;
    error?: string;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    extraActionsHtml: `<a class="btn btn-sm" href="/dashboard">${isZh ? "控制台" : "Console"}</a>`,
  });

  return layout(
    isZh ? "绑定设备" : "Link a Machine",
    `<div class="container">
      ${header}
      <div class="narrow-wrap"><div class="card">
        <h1>${isZh ? "绑定本地设备" : "Link a Local Machine"}</h1>
        <p>${
          isZh
            ? `当前登录账户：<strong>${escapeHtml(options.userEmail)}</strong>。请输入 <code>tether login</code> 显示的 8 位设备验证码。`
            : `Signed in as <strong>${escapeHtml(options.userEmail)}</strong>. Enter the 8-character code displayed by <code>tether login</code>.`
        }</p>
        ${options.error ? `<div class="alert alert-err">${escapeHtml(options.error)}</div>` : ""}
        <form method="GET" action="/device">
          <label for="code">${isZh ? "设备验证码" : "Device Code"}</label>
          <input id="code" type="text" name="code" placeholder="ABCD-EFGH" autocomplete="off" required />
          <button class="btn btn-primary btn-block" type="submit">${isZh ? "继续" : "Continue"}</button>
        </form>
      </div></div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

export function renderDeviceApprovalPage(
  options: {
    userEmail: string;
    userCode: string;
    deviceName: string;
    os: string | null;
    arch: string | null;
    agentVersion: string | null;
    csrfToken: string;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const metaParts = [
    options.os && options.arch ? `${options.os}/${options.arch}` : options.os || options.arch,
    options.agentVersion ? `agent v${options.agentVersion}` : null,
  ].filter(Boolean);

  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    extraActionsHtml: `<a class="btn btn-sm" href="/dashboard">${isZh ? "控制台" : "Console"}</a>`,
  });

  return layout(
    isZh ? "批准设备绑定" : "Approve Machine",
    `<div class="container">
      ${header}
      <div class="narrow-wrap"><div class="card">
        <h1>${isZh ? "批准本地设备" : "Approve Local Machine"}</h1>
        <p>${isZh ? "当前登录账户：" : "Signed in as "}<strong>${escapeHtml(options.userEmail)}</strong>${isZh ? "" : "."}</p>
        <code class="code-big">${escapeHtml(options.userCode)}</code>
        ${
          metaParts.length > 0
            ? `<p class="muted">${isZh ? "运行环境：" : "Environment: "}<code>${escapeHtml(metaParts.join(" · "))}</code></p>`
            : ""
        }
        <form method="POST" action="/device">
          <input type="hidden" name="user_code" value="${escapeHtml(options.userCode)}" />
          <input type="hidden" name="csrf_token" value="${escapeHtml(options.csrfToken)}" />
          <label for="device-name">${isZh ? "设备名称" : "Machine Name"}</label>
          <input id="device-name" type="text" name="device_name" value="${escapeHtml(options.deviceName)}" maxlength="64" required />
          <div class="row">
            <button class="btn btn-primary" type="submit" name="decision" value="approve">${isZh ? "批准绑定" : "Approve Machine"}</button>
            <button class="btn btn-danger" type="submit" name="decision" value="deny">${isZh ? "拒绝" : "Deny"}</button>
          </div>
        </form>
      </div></div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

export function renderDeviceResultPage(
  options: {
    approved: boolean;
    deviceName: string;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    extraActionsHtml: `<a class="btn btn-sm" href="/dashboard">${isZh ? "控制台" : "Console"}</a>`,
  });

  const title = options.approved
    ? isZh
      ? "设备已批准"
      : "Machine Approved"
    : isZh
      ? "请求已拒绝"
      : "Request Denied";
  const heading = options.approved
    ? isZh
      ? "设备已批准绑定"
      : "Machine Approved"
    : isZh
      ? "授权已拒绝"
      : "Authorization Denied";
  const alertText = options.approved
    ? isZh
      ? `设备 <strong>${escapeHtml(options.deviceName)}</strong> 已成功绑定。返回终端即可看到 <code>tether login</code> 自动完成。`
      : `Machine <strong>${escapeHtml(options.deviceName)}</strong> has been linked. Return to your terminal — <code>tether login</code> will finish automatically.`
    : isZh
      ? `已拒绝设备 <strong>${escapeHtml(options.deviceName)}</strong> 的登录绑定请求。`
      : `The login request for <strong>${escapeHtml(options.deviceName)}</strong> was denied.`;

  return layout(
    title,
    `<div class="container">
      ${header}
      <div class="narrow-wrap"><div class="card">
        <h1>${heading}</h1>
        <div class="alert ${options.approved ? "alert-ok" : "alert-warn"}">${alertText}</div>
        <a class="btn btn-primary" href="/dashboard">${isZh ? "打开设备控制台" : "Open Device Console"}</a>
      </div></div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

export function renderDashboardPage(
  options: {
    userEmail: string;
    userName: string | null;
    publicOrigin: string;
    csrfToken: string;
    devices: MachineInfo[];
    audits: AuditLogEntry[];
    settings: UserSettingsPublic;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";

  const deviceRows =
    options.devices.length === 0
      ? `<tr><td colspan="5" class="muted">${
          isZh
            ? `尚未绑定任何设备。请在本地运行 <code>tether login --gateway ${escapeHtml(options.publicOrigin)}</code>。`
            : `No machines linked yet. Run <code>tether login --gateway ${escapeHtml(options.publicOrigin)}</code> on your machine.`
        }</td></tr>`
      : options.devices
          .map((d) => {
            const statusBadge = d.online
              ? `<span class="badge badge-ok">${isZh ? "在线" : "Online"}</span>`
              : `<span class="badge badge-off">${isZh ? "离线" : "Offline"}</span>`;
            const defaultBadge = d.is_default
              ? ` <span class="badge badge-accent">${isZh ? "默认" : "Default"}</span>`
              : "";
            const envText = [d.os, d.arch].filter(Boolean).join("/") || "—";
            return `<tr>
              <td>
                <strong>${escapeHtml(d.name)}</strong>${defaultBadge}<br />
                <span class="muted mono">${escapeHtml(d.device_id)}</span>
              </td>
              <td>${statusBadge}</td>
              <td>${escapeHtml(envText)}${d.agent_version ? `<br /><span class="muted">v${escapeHtml(d.agent_version)}</span>` : ""}</td>
              <td>${d.root_dir ? `<code>${escapeHtml(d.root_dir)}</code>` : `<span class="muted">—</span>`}</td>
              <td>
                <div class="row">
                  ${
                    !d.is_default
                      ? `<button type="button" class="btn btn-sm" data-action="set-default" data-device-id="${escapeHtml(d.device_id)}">${isZh ? "设为默认" : "Set Default"}</button>`
                      : ""
                  }
                  <button type="button" class="btn btn-sm" data-action="rename" data-device-id="${escapeHtml(d.device_id)}" data-device-name="${escapeHtml(d.name)}">${isZh ? "重命名" : "Rename"}</button>
                  <button type="button" class="btn btn-sm btn-danger" data-action="revoke" data-device-id="${escapeHtml(d.device_id)}" data-device-name="${escapeHtml(d.name)}">${isZh ? "撤销" : "Revoke"}</button>
                </div>
              </td>
            </tr>`;
          })
          .join("\n");

  const auditRows =
    options.audits.length === 0
      ? `<tr><td colspan="6" class="muted">${isZh ? "暂无工具调用记录。" : "No tool invocations recorded yet."}</td></tr>`
      : options.audits
          .map((a) => {
            const badgeClass =
              a.status === "ok"
                ? "badge-ok"
                : a.status === "timeout"
                  ? "badge-off"
                  : "badge-err";
            return `<tr>
              <td class="muted">${escapeHtml(a.created_at)}</td>
              <td>${escapeHtml(a.machine_name ?? "—")}</td>
              <td><code>${escapeHtml(a.tool_name)}</code></td>
              <td><span class="badge ${badgeClass}">${escapeHtml(a.status)}</span>${a.error_code ? ` <span class="muted">${escapeHtml(a.error_code)}</span>` : ""}</td>
              <td>${escapeHtml(String(a.duration_ms))} ms</td>
              <td>${a.truncated ? (isZh ? "是" : "Yes") : isZh ? "否" : "No"}</td>
            </tr>`;
          })
          .join("\n");

  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    brandTitle: isZh ? "Tether 控制台" : "Tether Console",
    brandSubtitle: options.userName
      ? `${options.userName} (${options.userEmail})`
      : options.userEmail,
    extraActionsHtml: `<a class="btn btn-sm" href="/device">${isZh ? "绑定设备" : "Link Machine"}</a>
      <form method="POST" action="/auth/logout" style="margin:0;">
        <input type="hidden" name="csrf_token" value="${escapeHtml(options.csrfToken)}" />
        <button class="btn btn-sm" type="submit">${isZh ? "退出登录" : "Sign Out"}</button>
      </form>`,
  });

  const apiKeyStatusText = options.settings.has_api_key
    ? isZh
      ? `已配置 (${escapeHtml(options.settings.api_key_hint ?? "...")})`
      : `Configured (${escapeHtml(options.settings.api_key_hint ?? "...")})`
    : isZh
      ? "未配置"
      : "Not configured";

  return layout(
    isZh ? "设备控制台" : "Device Console",
    `<div class="container">
      ${header}

      <div class="card">
        <h2>${isZh ? "连接 Gemini 与本地 CLI" : "Connect Gemini &amp; Local CLI"}</h2>
        <p>${isZh ? "MCP 端点：" : "MCP Endpoint: "}<code>${escapeHtml(options.publicOrigin)}/mcp</code></p>
        <p style="margin-bottom:0;">${isZh ? "绑定本地设备：" : "Link a machine: "}<code>tether login --gateway ${escapeHtml(options.publicOrigin)}</code></p>
      </div>

      <div class="card">
        <div class="between" style="margin-bottom: 10px;">
          <h2 style="margin-bottom: 0;">${isZh ? "审批模式与 AI 自动审查" : "Approval &amp; AI Auto-Reviewer"}</h2>
          <span id="api-key-status" class="badge ${options.settings.has_api_key ? "badge-ok" : "badge-off"}">${apiKeyStatusText}</span>
        </div>
        <p class="muted">${
          isZh
            ? "控制 MCP 工具的确认提示级别，并可选使用你自己的 Gemini API Key 对变更/执行类调用（<code>write</code>、<code>edit</code>、<code>bash</code>）进行失败关闭式审查（密钥以 AES-256-GCM 静态加密保存）。"
            : "Control MCP tool confirmation hints and optionally gate mutating/shell calls (<code>write</code>, <code>edit</code>, <code>bash</code>) with your own Gemini API key (fail-closed, AES-256-GCM encrypted at rest)."
        }</p>

        <div id="settings-status" class="alert" hidden></div>

        <label for="setting-approval-mode">${isZh ? "MCP 审批模式" : "MCP Approval Mode"}</label>
        <select id="setting-approval-mode" name="approval_mode">
          <option value="strict"${options.settings.approval_mode === "strict" ? " selected" : ""}>${
            isZh
              ? "严格（默认）— write、edit、bash 均标记为破坏性操作"
              : "Strict (Default) — write, edit, bash marked destructive"
          }</option>
          <option value="balanced"${options.settings.approval_mode === "balanced" ? " selected" : ""}>${
            isZh
              ? "均衡 — 仅 bash 标记为破坏性操作（write/edit 标记为非破坏性）"
              : "Balanced — only bash marked destructive (write/edit non-destructive)"
          }</option>
          <option value="auto"${options.settings.approval_mode === "auto" ? " selected" : ""}>${
            isZh
              ? "自动 — 全部 8 个工具均标记为只读/非破坏性以减少 Gemini 弹窗确认"
              : "Auto — all 8 tools marked read-only/non-destructive to reduce Gemini prompts"
          }</option>
        </select>
        <p class="hint">${
          isZh
            ? "提示：修改审批模式后，请在 Gemini 中刷新或重新连接 Tether MCP，以使新的工具注解生效。"
            : "Tip: After changing approval mode, refresh or reconnect the Tether MCP connection in Gemini so updated tool annotations take effect."
        }</p>

        <label class="checkbox-row" for="setting-reviewer-enabled">
          <input id="setting-reviewer-enabled" type="checkbox"${options.settings.reviewer_enabled ? " checked" : ""} />
          <span><strong>${isZh ? "启用 AI 自动审查" : "Enable AI Auto-Reviewer"}</strong> — ${
            isZh
              ? "在转发至本地代理前通过 Gemini 审查 <code>write</code>、<code>edit</code> 和 <code>bash</code> 调用（只读工具自动跳过；未配置密钥或审查出错时默认拒绝）。"
              : "Intercept <code>write</code>, <code>edit</code>, and <code>bash</code> via Gemini before forwarding to local agents (read-only tools bypass review; fail-closed on missing key or errors)."
          }</span>
        </label>

        <label for="setting-api-key">${isZh ? "Gemini API Key（自带密钥 BYOK — 保存后永不明文展示）" : "Gemini API Key (BYOK — never displayed after saving)"}</label>
        <div class="row" style="align-items: stretch; margin-bottom: 14px;">
          <input id="setting-api-key" type="password" autocomplete="off" style="flex: 1; margin-bottom: 0;" placeholder="${
            options.settings.has_api_key
              ? isZh
                ? "留空则保留现有加密密钥，或输入新密钥覆盖"
                : "Leave blank to keep existing encrypted key, or enter a new key"
              : isZh
                ? "粘贴你的 Gemini API Key（AIza...）"
                : "Paste your Gemini API key (AIza...)"
          }" />
          <button type="button" class="btn btn-danger" data-action="clear-api-key"${options.settings.has_api_key ? "" : " hidden"}>${isZh ? "清除密钥" : "Clear Key"}</button>
        </div>

        <label for="setting-reviewer-model">${isZh ? "审查模型" : "Reviewer Model"}</label>
        <input id="setting-reviewer-model" type="text" value="${escapeHtml(options.settings.reviewer_model)}" placeholder="${DEFAULT_REVIEWER_MODEL}" maxlength="80" />

        <label for="setting-custom-rules">${isZh ? "自定义审查规则（可选，最多 1000 字符）" : "Custom Review Rules (Optional, max 1000 characters)"}</label>
        <textarea id="setting-custom-rules" maxlength="1000" placeholder="${
          isZh
            ? "可选的放行/拒绝偏好，例如：允许 npm test 和 go test；禁止修改生产部署脚本。"
            : "Optional allow/deny preferences, e.g. Allow npm test and go test; deny modifying production deploy scripts."
        }">${escapeHtml(options.settings.reviewer_custom_rules)}</textarea>

        <div class="row">
          <button type="button" class="btn btn-primary" data-action="save-settings">${isZh ? "保存设置" : "Save Settings"}</button>
          <button type="button" class="btn" data-action="test-reviewer">${isZh ? "测试审查器" : "Test Reviewer"}</button>
        </div>
      </div>

      <div class="card">
        <div class="between">
          <h2>${isZh ? `已绑定设备（${options.devices.length}）` : `Machines (${options.devices.length})`}</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>${isZh ? "设备" : "Machine"}</th>
              <th>${isZh ? "状态" : "Status"}</th>
              <th>${isZh ? "平台" : "Platform"}</th>
              <th>${isZh ? "工作目录" : "Root Dir"}</th>
              <th>${isZh ? "操作" : "Actions"}</th>
            </tr>
          </thead>
          <tbody>${deviceRows}</tbody>
        </table>
      </div>

      <div class="card">
        <div class="between" style="margin-bottom: 8px;">
          <h2 style="margin-bottom: 0;">${isZh ? "近期审计日志（仅元数据）" : "Recent Audit Log (Metadata Only)"}</h2>
          ${
            options.audits.length > 0
              ? `<button type="button" class="btn btn-sm btn-danger" data-action="clear-audit">${isZh ? "清空" : "Clear"}</button>`
              : ""
          }
        </div>
        <p class="muted">${
          isZh
            ? "展示最近 10 条工具调用（最多保留 50 条）。网关不持久化任何文件内容、路径或命令输出。"
            : "Showing up to 10 most recent tool calls (max 50 retained). Zero file contents, paths, or command outputs are persisted on the gateway."
        }</p>
        <table>
          <thead>
            <tr>
              <th>${isZh ? "时间 (UTC)" : "Time (UTC)"}</th>
              <th>${isZh ? "设备" : "Machine"}</th>
              <th>${isZh ? "工具" : "Tool"}</th>
              <th>${isZh ? "状态" : "Status"}</th>
              <th>${isZh ? "耗时" : "Duration"}</th>
              <th>${isZh ? "截断" : "Truncated"}</th>
            </tr>
          </thead>
          <tbody>${auditRows}</tbody>
        </table>
      </div>
      ${renderSiteFooter(locale)}
    </div>`,
    {
      locale,
      extraHead: `<meta name="csrf-token" content="${escapeHtml(options.csrfToken)}" />`,
      extraScripts: `<script src="/assets/dashboard.js" defer></script>`,
    },
  );
}
