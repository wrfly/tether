import type { Locale } from "./i18n";
import {
  DEFAULT_REVIEWER_MODEL,
  type MachineInfo,
  type PendingApprovalPublic,
  type ReviewedToolName,
  type SessionAllowRulePublic,
  type UserSettingsPublic,
} from "./protocol";

export type DashboardTab = "devices" | "approvals" | "guide" | "settings";

export const GOOGLE_SITE_VERIFICATION_TOKEN =
  "ZKQyHAkrF_0ZcPeu7XbfVpUAxxFo9QcTbVHdE-lSDxA";
export const CONTACT_EMAIL = "root@kfd.me";
export const GITHUB_REPO_URL = "https://github.com/wrfly/tether";
export const LATEST_RELEASE_VERSION = "0.1.0";
export const LATEST_RELEASE_TAG = `v${LATEST_RELEASE_VERSION}`;
export const GITHUB_RELEASES_URL = `${GITHUB_REPO_URL}/releases`;
export const GITHUB_LATEST_RELEASE_URL = `${GITHUB_RELEASES_URL}/tag/${LATEST_RELEASE_TAG}`;
export const GITHUB_RELEASE_DOWNLOAD_BASE = `${GITHUB_RELEASES_URL}/download/${LATEST_RELEASE_TAG}`;
export const RELEASE_CHECKSUMS_URL = `${GITHUB_RELEASE_DOWNLOAD_BASE}/SHA256SUMS`;

export interface ReleasePlatformAsset {
  id: string;
  os: "darwin" | "linux";
  arch: "arm64" | "amd64";
  titleEn: string;
  titleZh: string;
  subtitleEn: string;
  subtitleZh: string;
  filename: string;
  downloadUrl: string;
}

export const RELEASE_ASSETS: readonly ReleasePlatformAsset[] = [
  {
    id: "darwin-arm64",
    os: "darwin",
    arch: "arm64",
    titleEn: "macOS (Apple Silicon)",
    titleZh: "macOS（Apple Silicon）",
    subtitleEn: "M1 / M2 / M3 / M4 Macs · darwin/arm64",
    subtitleZh: "M1 / M2 / M3 / M4 芯片 · darwin/arm64",
    filename: `tether_${LATEST_RELEASE_VERSION}_darwin_arm64.tar.gz`,
    downloadUrl: `${GITHUB_RELEASE_DOWNLOAD_BASE}/tether_${LATEST_RELEASE_VERSION}_darwin_arm64.tar.gz`,
  },
  {
    id: "darwin-amd64",
    os: "darwin",
    arch: "amd64",
    titleEn: "macOS (Intel)",
    titleZh: "macOS（Intel）",
    subtitleEn: "Intel x86_64 Macs · darwin/amd64",
    subtitleZh: "Intel x86_64 Mac · darwin/amd64",
    filename: `tether_${LATEST_RELEASE_VERSION}_darwin_amd64.tar.gz`,
    downloadUrl: `${GITHUB_RELEASE_DOWNLOAD_BASE}/tether_${LATEST_RELEASE_VERSION}_darwin_amd64.tar.gz`,
  },
  {
    id: "linux-amd64",
    os: "linux",
    arch: "amd64",
    titleEn: "Linux (x86_64)",
    titleZh: "Linux（x86_64）",
    subtitleEn: "Desktops, servers & WSL2 · linux/amd64",
    subtitleZh: "桌面、服务器与 WSL2 · linux/amd64",
    filename: `tether_${LATEST_RELEASE_VERSION}_linux_amd64.tar.gz`,
    downloadUrl: `${GITHUB_RELEASE_DOWNLOAD_BASE}/tether_${LATEST_RELEASE_VERSION}_linux_amd64.tar.gz`,
  },
  {
    id: "linux-arm64",
    os: "linux",
    arch: "arm64",
    titleEn: "Linux (ARM64)",
    titleZh: "Linux（ARM64）",
    subtitleEn: "ARM servers, Raspberry Pi & WSL2 · linux/arm64",
    subtitleZh: "ARM 服务器、树莓派与 WSL2 · linux/arm64",
    filename: `tether_${LATEST_RELEASE_VERSION}_linux_arm64.tar.gz`,
    downloadUrl: `${GITHUB_RELEASE_DOWNLOAD_BASE}/tether_${LATEST_RELEASE_VERSION}_linux_arm64.tar.gz`,
  },
];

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

const utf8Encoder = new TextEncoder();

export function siteScriptResponse(method = "GET"): Response {
  const bytes = utf8Encoder.encode(SITE_SCRIPT);
  return new Response(method === "HEAD" ? null : bytes, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Content-Length": String(bytes.byteLength),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin",
      "Cross-Origin-Resource-Policy": "same-origin",
    },
  });
}

export const DASHBOARD_SCRIPT = `(() => {
  const isZh = (document.documentElement.lang || '').toLowerCase().startsWith('zh');
  const copyTimers = new WeakMap();

  function t(en, zh) {
    return isZh ? zh : en;
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }

  function fallbackCopyText(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  async function copyToClipboard(text) {
    if (window.isSecureContext && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall through to execCommand fallback
      }
    }
    return fallbackCopyText(text);
  }

  function flashCopyFeedback(box, triggerBtn, ok) {
    const host = box || triggerBtn;
    if (!host) return;
    const prevTimer = copyTimers.get(host);
    if (prevTimer) clearTimeout(prevTimer);

    const btn = triggerBtn || (box ? box.querySelector('button[data-action="copy-text"]') : null);
    const labelEl = btn ? btn.querySelector('.copy-btn-label') : null;
    const origLabel = btn ? (btn.getAttribute('data-copy-label') || (labelEl ? labelEl.textContent : btn.textContent) || t('Copy', '复制')) : '';
    if (btn && !btn.getAttribute('data-copy-label')) {
      btn.setAttribute('data-copy-label', origLabel);
    }

    host.classList.toggle('is-copied', ok);
    host.classList.toggle('is-copy-err', !ok);
    if (btn) {
      btn.classList.toggle('is-copied', ok);
      if (labelEl) {
        labelEl.textContent = ok ? t('Copied', '已复制') : t('Copy failed', '复制失败');
      } else {
        btn.textContent = ok ? t('Copied', '已复制') : t('Copy failed', '复制失败');
      }
    }

    const timer = setTimeout(() => {
      host.classList.remove('is-copied', 'is-copy-err');
      if (btn) {
        btn.classList.remove('is-copied');
        const restored = btn.getAttribute('data-copy-label') || t('Copy', '复制');
        if (labelEl) labelEl.textContent = restored;
        else btn.textContent = restored;
      }
      copyTimers.delete(host);
    }, 1800);
    copyTimers.set(host, timer);
  }

  async function handleCopyTrigger(text, box, triggerBtn) {
    if (!text) return;
    const ok = await copyToClipboard(text);
    flashCopyFeedback(box, triggerBtn, ok);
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
    const enabledEl = document.getElementById('setting-reviewer-enabled');
    const errorPolicyEl = document.getElementById('setting-reviewer-error-policy');
    const keyEl = document.getElementById('setting-api-key');
    const modelEl = document.getElementById('setting-reviewer-model');
    const rulesEl = document.getElementById('setting-custom-rules');

    const payload = {
      reviewer_enabled: enabledEl instanceof HTMLInputElement ? enabledEl.checked : false,
      reviewer_error_policy: errorPolicyEl instanceof HTMLSelectElement ? errorPolicyEl.value : 'ask',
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
          'Security guardrail & AI reviewer settings saved.',
          '安全护栏与 AI 审查器设置已保存。'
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

  async function revokeSessionRule(ruleId) {
    const res = await fetch('/api/session-rules/' + encodeURIComponent(ruleId), {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) location.reload();
    else alert(t('Failed to revoke session rule', '撤销会话放行规则失败'));
  }

  async function clearSessionRules() {
    if (!confirm(t('Clear all temporary session allow rules?', '确认清除所有临时会话放行规则？'))) return;
    const res = await fetch('/api/session-rules', {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) location.reload();
    else alert(t('Failed to clear session rules', '清除会话放行规则失败'));
  }

  async function deleteAccount(btn) {
    if (
      !confirm(
        t(
          'Permanently delete your Tether account, all linked devices, encrypted API keys, and OAuth grants? This cannot be undone.',
          '确认永久删除你的 Tether 账户、全部已绑定设备、加密保存的 API Key 及 OAuth 授权？此操作不可撤销。'
        )
      )
    ) return;

    const typed = prompt(
      t(
        'Type DELETE in uppercase to confirm permanent account deletion:',
        '请输入大写 DELETE 以确认永久删除账户：'
      ),
      ''
    );
    if (typed !== 'DELETE') {
      alert(t('Account deletion cancelled.', '已取消删除账户。'));
      return;
    }

    if (btn instanceof HTMLButtonElement) btn.disabled = true;
    try {
      const res = await fetch('/api/account', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify({ confirm: 'DELETE' })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        alert(data.message || data.error || t('Failed to delete account', '删除账户失败'));
        return;
      }
      window.location.assign('/');
    } catch {
      alert(t('Network error while deleting account', '删除账户时发生网络错误'));
    } finally {
      if (btn instanceof HTMLButtonElement) btn.disabled = false;
    }
  }

  document.addEventListener('click', (event) => {
    const el = event.target instanceof Element ? event.target : null;
    if (!el) return;

    const btn = el.closest('button[data-action]');
    if (btn) {
      const action = btn.getAttribute('data-action');
      if (action === 'copy-text') {
        const box = btn.closest('[data-copy-box]');
        const text = btn.getAttribute('data-copy-text') || (box ? box.getAttribute('data-copy-text') : '') || '';
        void handleCopyTrigger(text, box, btn);
        return;
      }
      if (action === 'save-settings') {
        void saveSettings(btn);
        return;
      }
      if (action === 'clear-api-key') {
        void clearApiKey(btn);
        return;
      }
      if (action === 'test-reviewer') {
        void testReviewer(btn);
        return;
      }
      if (action === 'revoke-session-rule') {
        const ruleId = btn.getAttribute('data-rule-id') || '';
        if (ruleId) void revokeSessionRule(ruleId);
        return;
      }
      if (action === 'clear-session-rules') {
        void clearSessionRules();
        return;
      }
      if (action === 'delete-account') {
        void deleteAccount(btn);
        return;
      }
      const id = btn.getAttribute('data-device-id') || '';
      const name = btn.getAttribute('data-device-name') || '';
      if (!id) return;
      if (action === 'set-default') {
        void setDefault(id);
      } else if (action === 'rename') {
        void renameDevice(id, name);
      } else if (action === 'revoke') {
        void revokeDevice(id, name);
      }
      return;
    }

    const copyBox = el.closest('[data-copy-box]');
    if (copyBox && !el.closest('a')) {
      const sel = window.getSelection ? String(window.getSelection()) : '';
      if (sel.trim().length > 0) return;
      const text = copyBox.getAttribute('data-copy-text') || '';
      void handleCopyTrigger(text, copyBox, copyBox.querySelector('button[data-action="copy-text"]'));
    }
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    const el = event.target instanceof Element ? event.target : null;
    if (!el || !el.matches('[data-copy-box]')) return;
    event.preventDefault();
    const text = el.getAttribute('data-copy-text') || '';
    void handleCopyTrigger(text, el, el.querySelector('button[data-action="copy-text"]'));
  });
})();
`;

export function dashboardScriptResponse(method = "GET"): Response {
  const bytes = utf8Encoder.encode(DASHBOARD_SCRIPT);
  return new Response(method === "HEAD" ? null : bytes, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Content-Length": String(bytes.byteLength),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin",
      "Cross-Origin-Resource-Policy": "same-origin",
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
.btn-oauth {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  width: 100%;
  min-height: 44px;
  padding: 10px 16px;
  border-radius: 8px;
  font-size: 0.94rem;
  font-weight: 500;
  text-decoration: none;
  margin-bottom: 12px;
  cursor: pointer;
  line-height: 1.25;
  transition: background 0.15s ease, border-color 0.15s ease;
}
.btn-google {
  background: #131314;
  border: 1px solid #8E918F;
  color: #E3E3E3;
  font-family: Roboto, -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Noto Sans SC", sans-serif;
}
.btn-google:hover { background: #1f2022; border-color: #a8aba9; }
.btn-github {
  background: #1d2433;
  border: 1px solid #3b455a;
  color: #e6eaf2;
}
.btn-github:hover { background: #262f42; border-color: #515e78; }
.gsi-icon { width: 18px; height: 18px; flex-shrink: 0; display: block; }
.pre-box {
  margin: 0 0 14px;
  padding: 12px 14px;
  background: #0b0e15;
  border: 1px solid var(--border);
  border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.84rem;
  line-height: 1.5;
  color: var(--text);
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 280px;
  overflow-y: auto;
}
.badge-warn { background: rgba(245,158,11,.15); color: var(--warn); }
.footer-disclaimer {
  width: 100%;
  color: var(--muted);
  font-size: 0.78rem;
  opacity: 0.85;
  margin-top: 4px;
}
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
  white-space: nowrap;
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
th, td { text-align: left; vertical-align: middle; padding: 10px 8px; border-bottom: 1px solid var(--border); }
tbody tr:last-child td { border-bottom: 0; }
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
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
.dash-nav {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px;
  margin-bottom: 22px;
  background: #10141d;
  border: 1px solid var(--border);
  border-radius: 12px;
  flex-wrap: wrap;
}
.dash-tab {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 8px 14px;
  border-radius: 8px;
  color: var(--muted);
  text-decoration: none;
  font-size: 0.92rem;
  font-weight: 500;
  border: 1px solid transparent;
  transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}
.dash-tab:hover {
  color: var(--text);
  background: rgba(255, 255, 255, 0.04);
}
.dash-tab.active {
  color: #fff;
  background: rgba(79, 140, 255, 0.16);
  border-color: rgba(79, 140, 255, 0.42);
  font-weight: 600;
}
.tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  height: 20px;
  padding: 0 6px;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 600;
  background: rgba(255, 255, 255, 0.08);
  color: inherit;
}
.stat-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 18px;
}
.stat-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 7px 12px;
  border-radius: 999px;
  background: var(--card);
  border: 1px solid var(--border);
  font-size: 0.84rem;
  color: var(--muted);
  text-decoration: none;
}
.stat-pill strong { color: var(--text); font-weight: 600; }
a.stat-pill:hover { border-color: rgba(79, 140, 255, 0.5); color: var(--text); }
.dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 999px;
  background: var(--muted);
}
.dot-ok { background: var(--ok); box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.18); }
.copy-stack { display: flex; flex-direction: column; gap: 16px; }
.copy-item { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.copy-item-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.copy-label { font-size: 0.86rem; font-weight: 600; color: var(--text); }
.copy-link { font-size: 0.82rem; color: var(--accent); text-decoration: none; }
.copy-link:hover { text-decoration: underline; }
.copy-field {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  padding: 8px 10px 8px 12px;
  background: #0b0e15;
  border: 1px solid var(--border);
  border-radius: 10px;
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.copy-field:hover, .copy-field:focus-visible {
  border-color: rgba(79, 140, 255, 0.65);
  background: #0e1320;
  outline: none;
}
.copy-field.is-copied {
  border-color: rgba(34, 197, 94, 0.7);
  background: rgba(34, 197, 94, 0.08);
}
.copy-field.is-copy-err {
  border-color: rgba(239, 68, 68, 0.7);
}
.copy-code {
  flex: 1;
  min-width: 0;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: thin;
  white-space: nowrap;
  background: transparent;
  border: 0;
  padding: 0;
  font-size: 0.86rem;
  color: var(--text);
}
.copy-btn {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
}
.copy-btn.is-copied {
  background: rgba(34, 197, 94, 0.18);
  border-color: rgba(34, 197, 94, 0.55);
  color: #86efac;
}
.device-name {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.device-path {
  display: block;
  max-width: 260px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.83rem;
  color: var(--muted);
  line-height: 1.45;
}
.device-paths {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.device-ws-name {
  color: var(--text);
  font-weight: 500;
}
.device-path-more {
  font-size: 0.78rem;
  color: var(--muted);
  opacity: 0.85;
}
.table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
.guide-step {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.guide-step h3 {
  display: flex;
  align-items: center;
  font-size: 1.04rem;
  margin-bottom: 2px;
}
.guide-list {
  color: var(--muted);
  padding-left: 20px;
  margin: 0;
  font-size: 0.92rem;
}
.guide-list li { margin-bottom: 6px; }
.tool-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 8px;
}
.empty-state {
  text-align: center;
  padding: 24px 12px 12px;
}
.empty-state p { max-width: 520px; margin: 0 auto 14px; }
.section-sub {
  color: var(--muted);
  font-size: 0.9rem;
  margin: -4px 0 16px;
}
.release-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}
.release-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
  background: #0d1017;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
}
.release-card:hover {
  border-color: rgba(79, 140, 255, 0.55);
}
.release-card-title {
  font-size: 1rem;
  font-weight: 600;
  color: var(--text);
  margin: 0 0 4px;
}
.release-card-sub {
  font-size: 0.84rem;
  color: var(--muted);
  margin: 0 0 8px;
}
.release-filename {
  display: inline-block;
  font-size: 0.8rem;
  word-break: break-all;
}
@media (max-width: 640px) {
  .container { padding: 18px 14px 28px; }
  .card { padding: 18px 16px; }
  .dash-nav { gap: 6px; }
  .dash-tab { flex: 1 1 auto; justify-content: center; padding: 8px 10px; font-size: 0.86rem; }
  .copy-stack { gap: 14px; }
  .copy-field { padding: 8px; }
  .device-path { max-width: 180px; }
  .release-grid { grid-template-columns: 1fr; }
}
`;

const GITHUB_ICON_SVG = `<svg viewBox="0 0 16 16" width="15" height="15" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>`;
const COPY_ICON_SVG = `<svg viewBox="0 0 16 16" width="13" height="13" fill="currentColor" aria-hidden="true"><path d="M0 6.75C0 5.784.784 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25Z"/><path d="M5 1.75C5 .784 5.784 0 6.75 0h7.5C15.216 0 16 .784 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25Z"/></svg>`;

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
  <link rel="icon" href="/favicon.ico" sizes="any" type="image/x-icon" />
  <link rel="shortcut icon" href="/favicon.ico" type="image/x-icon" />
  <link rel="icon" type="image/png" sizes="128x128" href="/assets/logo.png" />
  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />${extraHead ? `\n  ${extraHead}` : ""}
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
  activeNav?: "releases";
}): string {
  const isZh = options.locale === "zh";
  const otherLocale: Locale = isZh ? "en" : "zh";
  const toggleHref = options.toggleHref ?? `/?lang=${otherLocale}`;
  const title = options.brandTitle ?? "Tether";
  const subtitleHtml = options.brandSubtitle
    ? `<span class="brand-sub">${escapeHtml(options.brandSubtitle)}</span>`
    : "";
  const isReleasesActive = options.activeNav === "releases";

  return `<header class="site-header">
    <a class="brand" href="/">
      <img src="/assets/logo.jpg" alt="Tether logo" width="34" height="34" />
      <span class="brand-text">
        <strong class="brand-title">${escapeHtml(title)}</strong>
        ${subtitleHtml}
      </span>
    </a>
    <nav class="header-actions" aria-label="${isZh ? "顶部导航" : "Top navigation"}">
      <a class="btn btn-sm${isReleasesActive ? " btn-primary" : ""}" href="/releases"${isReleasesActive ? ' aria-current="page"' : ""}>${isZh ? "下载安装" : "Releases"}</a>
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
  const disclaimer = isZh
    ? "Tether 为独立开源项目，与 Google LLC 无隶属、赞助或背书关系。Google 与 Gemini 为 Google LLC 的商标。"
    : "Tether is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Google LLC. Google and Gemini are trademarks of Google LLC.";
  return `<footer class="footer">
    <span>&copy; ${year} Tether &middot; ${isZh ? "联系邮箱：" : "Contact: "}<a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a></span>
    <div class="row">
      <a href="/">${isZh ? "首页" : "Home"}</a>
      <a href="/releases">${isZh ? "下载安装" : "Releases"}</a>
      <a href="/privacy">${isZh ? "隐私政策" : "Privacy Policy"}</a>
      <a href="/terms">${isZh ? "用户协议" : "Terms of Service"}</a>
    </div>
    <div class="footer-disclaimer">${disclaimer}</div>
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
          <a class="btn" href="/releases">下载安装 CLI（${LATEST_RELEASE_TAG}）</a>
          <a class="btn btn-icon" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">${GITHUB_ICON_SVG}<span>查看 GitHub 仓库</span></a>
        </div>
      </div>

      <div class="card">
        <h2>3 步快速开始</h2>
        <div class="grid-3">
          <div>
            <h3><span class="step-num">1</span>一键安装 CLI</h3>
            <p style="margin-bottom:0;">
              在 macOS 或 Linux 运行 <code>curl -fsSL ${origin}/install.sh | sh</code>，或前往 <a href="/releases" style="color:var(--accent);">下载安装页</a> 获取预编译二进制（Windows 建议使用 WSL2）。
            </p>
          </div>
          <div>
            <h3><span class="step-num">2</span>绑定设备并启动</h3>
            <p style="margin-bottom:0;">
              执行 <code>tether login</code> 完成浏览器授权，再运行 <code>tether up --dir ./your-project</code>（可重复传入多个 <code>--dir</code>）建立目录隔离的出站 WSS 隧道。
            </p>
          </div>
          <div>
            <h3><span class="step-num">3</span>添加 MCP 端点</h3>
            <p style="margin-bottom:0;">
              在 Gemini 中添加 <code>${origin}/mcp</code> 作为自定义应用，通过 OAuth 2.1（PKCE）授权后即可跨网页端与手机 App 使用。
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
            <h3>三态 AI 审查与带外人工审批</h3>
            <p style="margin-bottom:0;">
              所有写操作与命令工具均诚实标注破坏性注解，并可选启用自带密钥（BYOK）的 Gemini API 三态安全护栏（<code>allow</code> / <code>ask</code> / <code>deny</code>）及网页端人工审批兜底。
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
          <a class="btn" href="/releases">Download CLI (${LATEST_RELEASE_TAG})</a>
          <a class="btn btn-icon" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">${GITHUB_ICON_SVG}<span>View on GitHub</span></a>
        </div>
      </div>

      <div class="card">
        <h2>Get Started in 3 Steps</h2>
        <div class="grid-3">
          <div>
            <h3><span class="step-num">1</span>Install the CLI</h3>
            <p style="margin-bottom:0;">
              Run <code>curl -fsSL ${origin}/install.sh | sh</code> on macOS or Linux, or grab binaries from the <a href="/releases" style="color:var(--accent);">Releases page</a> (WSL2 recommended on Windows).
            </p>
          </div>
          <div>
            <h3><span class="step-num">2</span>Link &amp; Start Agent</h3>
            <p style="margin-bottom:0;">
              Run <code>tether login</code> to authorize your device in the browser, then <code>tether up --dir ./your-project</code> (repeatable <code>--dir</code>) to open an outbound WSS tunnel.
            </p>
          </div>
          <div>
            <h3><span class="step-num">3</span>Add MCP Endpoint</h3>
            <p style="margin-bottom:0;">
              Add <code>${origin}/mcp</code> as a custom app in Gemini and complete OAuth 2.1 (PKCE) to use your linked machines across Web and Mobile.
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
            <h3>3-State AI Reviewer &amp; Web Approvals</h3>
            <p style="margin-bottom:0;">
              All mutating and shell tools always declare honest destructive annotations, reinforced by an optional BYOK Gemini API 3-state security guardrail (<code>allow</code> / <code>ask</code> / <code>deny</code>) with out-of-band Web approval.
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

export function renderReleasesPage(
  options: { publicOrigin: string } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const installCmd = `curl -fsSL ${options.publicOrigin}/install.sh | sh`;
  const pinnedInstallCmd = `TETHER_VERSION=${LATEST_RELEASE_TAG} curl -fsSL ${options.publicOrigin}/install.sh | sh`;
  const loginCmd = `tether login --gateway ${options.publicOrigin}`;
  const upCmd = "tether up --dir ./your-project";

  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    activeNav: "releases",
    extraActionsHtml: `<a class="btn btn-primary btn-sm" href="/login">${isZh ? "进入控制台" : "Open Console"}</a>`,
  });

  const assetCardsHtml = RELEASE_ASSETS.map(
    (asset) => `<div class="release-card" data-release-asset="${escapeHtml(asset.id)}">
        <div>
          <div class="between" style="margin-bottom: 4px;">
            <h3 class="release-card-title">${escapeHtml(isZh ? asset.titleZh : asset.titleEn)}</h3>
            <span class="badge badge-accent">${escapeHtml(asset.os)}/${escapeHtml(asset.arch)}</span>
          </div>
          <p class="release-card-sub">${escapeHtml(isZh ? asset.subtitleZh : asset.subtitleEn)}</p>
          <code class="release-filename">${escapeHtml(asset.filename)}</code>
        </div>
        <div class="row">
          <a class="btn btn-primary btn-sm" href="${escapeHtml(asset.downloadUrl)}" rel="noopener noreferrer">${isZh ? "直接下载 (.tar.gz)" : "Download (.tar.gz)"}</a>
        </div>
      </div>`,
  ).join("\n      ");

  const body = `<div class="container">
      ${header}

      <div class="card">
        <div class="between" style="margin-bottom: 10px;">
          <h1 style="font-size: 1.65rem; margin-bottom: 0;">${isZh ? "下载与安装 Tether CLI" : "Download &amp; Install Tether CLI"}</h1>
          <span class="badge badge-ok">${isZh ? `最新版本：${LATEST_RELEASE_TAG}` : `Latest: ${LATEST_RELEASE_TAG}`}</span>
        </div>
        <p style="max-width: 740px;">${
          isZh
            ? "单文件 Go 客户端，零运行时依赖。安装脚本会自动检测你的系统与架构，严格校验 <code>SHA256SUMS</code> 后安装到 <code>~/.local/bin/tether</code>。"
            : "Single-binary Go CLI agent with zero runtime dependencies. The installer detects your OS and CPU architecture, strictly verifies <code>SHA256SUMS</code>, and installs to <code>~/.local/bin/tether</code>."
        }</p>
        <div class="copy-stack">
          ${renderCopyBox({
            label: isZh ? "一键安装（macOS 与 Linux）" : "One-Click Install (macOS & Linux)",
            value: installCmd,
            locale,
            extraHeadHtml: `<a class="copy-link" href="/install.sh" target="_blank" rel="noopener noreferrer">${isZh ? "查看 install.sh &rarr;" : "Inspect install.sh &rarr;"}</a>`,
            hint: isZh
              ? "支持通过 <code>TETHER_INSTALL_DIR=/usr/local/bin</code> 覆盖安装目录，或通过 <code>TETHER_VERSION</code> 指定版本。"
              : "Override the destination with <code>TETHER_INSTALL_DIR=/usr/local/bin</code> or pin a tag with <code>TETHER_VERSION</code>.",
            testId: "releases-install-sh",
          })}
          ${renderCopyBox({
            label: isZh ? `指定版本安装（${LATEST_RELEASE_TAG}）` : `Pin Exact Release (${LATEST_RELEASE_TAG})`,
            value: pinnedInstallCmd,
            locale,
            testId: "releases-install-pinned",
          })}
        </div>
        <div class="alert alert-warn" style="margin-top: 16px; margin-bottom: 0;">
          <strong>${isZh ? "平台支持说明：" : "Platform Support Note: "}</strong>${
            isZh
              ? "当前原生支持 <strong>Linux（x86_64 / ARM64）</strong> 与 <strong>macOS（Apple Silicon / Intel）</strong>。Windows 原生版本尚未适配，建议 Windows 用户在 <strong>WSL2</strong> 中按上述 Linux 一键命令安装运行。"
              : "Native binaries are built for <strong>Linux (x86_64 / ARM64)</strong> and <strong>macOS (Apple Silicon / Intel)</strong>. Native Windows builds are not yet available—Windows users are recommended to install and run Tether inside <strong>WSL2</strong> using the Linux command above."
          }
        </div>
      </div>

      <div class="card">
        <div class="between" style="margin-bottom: 12px;">
          <h2 style="margin-bottom: 0;">${isZh ? `直接下载预编译二进制（${LATEST_RELEASE_TAG}）` : `Direct Binary Downloads (${LATEST_RELEASE_TAG})`}</h2>
          <a class="copy-link" href="${GITHUB_LATEST_RELEASE_URL}" target="_blank" rel="noopener noreferrer">${isZh ? `查看 ${LATEST_RELEASE_TAG} 发布说明 &rarr;` : `View ${LATEST_RELEASE_TAG} Release Notes &rarr;`}</a>
        </div>
        <div class="release-grid">
          ${assetCardsHtml}
        </div>
        <div class="divider"></div>
        <div class="between">
          <div>
            <strong>${isZh ? "校验与历史版本" : "Checksums &amp; All Releases"}</strong>
            <p class="muted" style="margin: 4px 0 0;">${
              isZh
                ? "手动下载压缩包后，可使用 <code>sha256sum -c --ignore-missing SHA256SUMS</code>（Linux）或 <code>shasum -a 256 -c --ignore-missing SHA256SUMS</code>（macOS）核验完整性。"
                : "Verify manual downloads with <code>sha256sum -c --ignore-missing SHA256SUMS</code> (Linux) or <code>shasum -a 256 -c --ignore-missing SHA256SUMS</code> (macOS)."
            }</p>
          </div>
          <div class="row">
            <a class="btn btn-sm" href="${RELEASE_CHECKSUMS_URL}" rel="noopener noreferrer">SHA256SUMS</a>
            <a class="btn btn-sm btn-icon" href="${GITHUB_RELEASES_URL}" target="_blank" rel="noopener noreferrer">${GITHUB_ICON_SVG}<span>${isZh ? "全部 GitHub Releases" : "All GitHub Releases"}</span></a>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>${isZh ? "安装完成后快速启动" : "After Installing"}</h2>
        <div class="copy-stack">
          ${renderCopyBox({
            label: isZh ? "1. 验证版本" : "1. Verify installation",
            value: "tether version",
            locale,
            testId: "releases-verify-version",
          })}
          ${renderCopyBox({
            label: isZh ? "2. 登录并绑定设备" : "2. Authenticate & link machine",
            value: loginCmd,
            locale,
            testId: "releases-login-cmd",
          })}
          ${renderCopyBox({
            label: isZh ? "3. 启动代理并暴露工作目录" : "3. Start agent with workspace directory",
            value: upCmd,
            locale,
            hint: isZh
              ? "支持重复传入多个 <code>--dir</code>，也可运行 <code>tether service install --dir ./your-project</code> 安装为开机自启后台服务。"
              : "Repeat <code>--dir</code> for multiple workspaces, or run <code>tether service install --dir ./your-project</code> to install as a background service.",
            testId: "releases-up-cmd",
          })}
        </div>
        <div class="row" style="margin-top: 16px;">
          <a class="btn btn-primary" href="/login">${isZh ? "登录并打开控制台" : "Sign in / Open Console"}</a>
          <a class="btn" href="/">${isZh ? "返回首页" : "Back to Home"}</a>
        </div>
      </div>

      ${renderSiteFooter(locale)}
    </div>`;

  return layout(
    isZh ? `下载与安装 (${LATEST_RELEASE_TAG})` : `Download & Install (${LATEST_RELEASE_TAG})`,
    body,
    {
      locale,
      extraScripts: `<script src="/assets/dashboard.js" defer></script>`,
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
          Tether 遵循严格的数据最小化与零内容持久化原则。本隐私政策说明 Tether 收集哪些有限信息、如何使用和保护这些信息、何时向第三方转发数据，以及你如何随时导出或删除全部数据。
        </p>

        <h2>1. 我们收集与保存的信息</h2>
        <ul>
          <li>
            <strong>账户身份信息（OAuth 登录）：</strong>当你使用 Google 或 GitHub 登录时，Tether 仅请求最基础的身份权限（Google：<code>openid</code>、<code>email</code>、<code>profile</code>；GitHub：<code>read:user</code>、<code>user:email</code>），用于识别账户、在控制台显示姓名/邮箱，并隔离你的专属网关空间。
          </li>
          <li>
            <strong>已绑定设备元数据：</strong>针对你通过 <code>tether login</code> 绑定的每台设备，Tether 仅保存自定义设备名、随机生成的设备 ID、设备令牌的 SHA-256 哈希（绝不保存明文设备令牌）、操作系统/架构、代理版本、你通过 <code>--dir</code> 指定的工作目录路径（<code>root_dir</code>，保存在个人隔离的 Durable Object SQLite 中以供控制台展示与路由）与最近在线时间。
          </li>
          <li>
            <strong>不持久化工具调用历史日志：</strong>网关不在数据库或持久化存储中保存工具调用历史或审计日志，仅在运行时向服务端日志输出不含参数、路径与内容负载的瞬态元数据，用于基础故障排查。
          </li>
          <li>
            <strong>可选 BYOK Gemini AI 自动审查配置：</strong>若你自愿开启 AI 自动审查并提供自己的 Google Gemini API Key，Tether 会使用 AES-256-GCM（通过 HKDF-SHA256 派生 256 位密钥，每次保存生成独立 96 位随机 IV 并绑定个人隔离空间 AAD）静态加密保存。任何 API、数据导出或控制台页面绝不会回传明文或密文密钥。
          </li>
          <li>
            <strong>瞬态待审批摘要（仅在触发人工确认时）：</strong>当你启用三态 AI 审查且审查模型判定需要人工确认（<code>ask</code>）时，Tether 会在你的隔离存储中短暂保留该次操作的脱敏/截断摘要（最长 5 分钟 TTL）供网页端核对；一旦你点击批准/拒绝或过期，摘要内容立即物理删除。
          </li>
        </ul>

        <h2>2. 零内容持久化（仅内存实时转发）</h2>
        <p>
          Tether 作为你的 MCP 客户端（如 Gemini）与你本地 Tether 代理之间的已认证内存转发通道运行。<strong>除上述你配置的设备 <code>root_dir</code> 与最长 5 分钟的瞬态待审批摘要外，Tether 绝不在数据库、对象存储或服务端日志中持久化保存单次工具调用涉及的文件路径、文件内容、代码差异、Shell 命令或命令的标准输出/错误输出。</strong>
        </p>

        <h2>3. 第三方服务与数据传输（Google Gemini API 与基础设施）</h2>
        <ul>
          <li>
            <strong>Google Gemini API（仅在你主动启用 BYOK AI 自动审查时）：</strong>当你开启 BYOK 审查器后，变更/执行类工具调用（<code>write</code>、<code>edit</code>、<code>bash</code>、<code>bash_cancel</code>）的完整参数（最高 64 KiB，包含待写入文件内容、编辑差异或 Shell 命令）会通过 HTTPS 直接发送至 Google Gemini API（<code>generativelanguage.googleapis.com</code>）进行安全裁决，并受 <a href="https://ai.google.dev/gemini-api/terms" rel="noopener noreferrer" target="_blank">Google Gemini API Additional Terms</a> 约束。<strong>请注意：若你使用免费层（Unpaid Services）API Key，Google 条款允许将提交数据用于模型训练及人工审阅，请勿在包含敏感或机密代码的仓库中使用免费层 Key；强烈建议使用付费层（Paid Services）Key。</strong>
          </li>
          <li>
            <strong>基础设施处理者：</strong>公网托管服务运行在 Cloudflare Workers、Cloudflare D1、Workers KV 与 Durable Objects 基础设施上。
          </li>
          <li>
            <strong>绝不出售或用于广告：</strong>Tether 绝不向第三方出售、出租或共享你的个人信息用于广告、营销或数据交易。
          </li>
        </ul>

        <h2>4. Google API Services 用户数据政策（Limited Use）</h2>
        <p>
          Tether 对从 Google API 获取的信息的使用及向其他应用的传输，将严格遵守
          <a href="https://developers.google.com/terms/api-services-user-data-policy" rel="noopener noreferrer" target="_blank">Google API Services User Data Policy</a>，包括其中的 Limited Use（有限使用）要求。Google 用户数据仅用于认证你的 Tether 账户并运行你主动发起的 MCP 网关会话。
        </p>

        <h2>5. 数据保留、自助导出与彻底删除</h2>
        <ul>
          <li>浏览器、MCP 客户端、本地代理与 Tether 网关之间的全部流量均通过 HTTPS/WSS 加密传输。</li>
          <li><strong>自助导出数据：</strong>你可随时在 <a href="/dashboard/settings">控制台 → 个人配置</a> 一键下载你的账户元数据、已绑定设备列表与脱敏配置（JSON 格式，不含任何密钥或令牌哈希）。</li>
          <li><strong>自助删除账户：</strong>你可随时在 <a href="/dashboard/settings">控制台 → 个人配置</a> 一键永久删除你的 Tether 账户；删除将立即断开全部活跃设备连接、吊销所有 OAuth 授权，并原子清除 D1 与 Durable Object 中的全部云端数据。</li>
          <li>临时设备授权码（<code>device_codes</code>）10 分钟自动过期；瞬态待审批单最长 5 分钟自动清理；临时会话放行规则最长 30 分钟自动过期。如需人工协助，也可发送邮件至 <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>。</li>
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
          what limited information Tether collects, how it is used and protected, when data is transmitted to third-party
          services, and how you can export or permanently delete all of your data at any time.
        </p>

        <h2>1. Information We Collect &amp; Store</h2>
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
            device token), OS/architecture, agent version, your configured agent root directory path (<code>root_dir</code>,
            stored in your isolated Durable Object SQLite for Console display and routing), and last-seen timestamps.
          </li>
          <li>
            <strong>No Persisted Tool Invocation History:</strong> The gateway does not persist tool invocation history or
            audit logs in databases or durable storage. Only transient metadata-only runtime diagnostics (excluding all tool
            arguments, paths, and payloads) are emitted for troubleshooting.
          </li>
          <li>
            <strong>Optional BYOK Gemini AI Auto-Reviewer Settings:</strong> If you voluntarily enable the AI Auto-Reviewer and
            provide your own Google Gemini API key, Tether encrypts your API key at rest using AES-256-GCM (with a 256-bit key
            derived via HKDF-SHA256, a random 96-bit IV per save, and per-user AAD binding) inside your isolated storage. Neither
            plaintext nor encrypted keys are ever returned by any API, data export, or console UI.
          </li>
          <li>
            <strong>Ephemeral Pending Approval Summaries (Only on Human Escalation):</strong> When the 3-state AI reviewer
            escalates an uncertain tool call (<code>ask</code>) to out-of-band Web approval, Tether holds a truncated approval
            summary temporarily (up to 5 minutes TTL) inside your isolated Durable Object so you can review it; it is purged
            immediately upon approval, denial, or expiration.
          </li>
        </ul>

        <h2>2. Zero Content Persistence (In-Memory Relay Only)</h2>
        <p>
          Tether operates as an authenticated in-memory relay between your MCP client (such as Gemini) and your own local
          Tether agent. <strong>Except for your configured device <code>root_dir</code> metadata and ephemeral 5-minute Web
          approval summaries purged upon decision/expiry, Tether never persists per-call file paths, file contents, edit diffs,
          shell commands, or command stdout/stderr outputs</strong> in databases, object storage, or server logs.
        </p>

        <h2>3. Third-Party Data Transfers (Google Gemini API &amp; Infrastructure)</h2>
        <ul>
          <li>
            <strong>Google Gemini API (Only When You Enable BYOK AI Auto-Reviewer):</strong> When enabled, full tool-call
            arguments for mutating/execution calls (<code>write</code>, <code>edit</code>, <code>bash</code>, <code>bash_cancel</code>;
            up to 64 KiB, including file contents, edit diffs, or shell commands) are transmitted over HTTPS to Google&rsquo;s
            Gemini API (<code>generativelanguage.googleapis.com</code>) using your own API key and are governed by the
            <a href="https://ai.google.dev/gemini-api/terms" rel="noopener noreferrer" target="_blank">Google Gemini API Additional Terms</a>.
            <strong>Important: Under Google&rsquo;s Unpaid Services (free-tier) terms, submitted data may be used by Google to improve
            products/train models and read by human reviewers. Never submit sensitive or confidential code with a free-tier key;
            Paid Services keys are strongly recommended.</strong>
          </li>
          <li>
            <strong>Infrastructure Processor:</strong> The hosted gateway operates on Cloudflare Workers, D1, Workers KV, and
            Durable Objects infrastructure.
          </li>
          <li>
            <strong>No Sale or Advertising Use:</strong> Tether never sells, rents, or shares your personal information with third
            parties for advertising, marketing, or data brokerage.
          </li>
        </ul>

        <h2>4. Google API Services User Data Policy (Limited Use)</h2>
        <p>
          Tether&rsquo;s use and transfer to any other app of information received from Google APIs will adhere to the
          <a href="https://developers.google.com/terms/api-services-user-data-policy" rel="noopener noreferrer" target="_blank">Google API Services User Data Policy</a>,
          including the Limited Use requirements. Google user data is used strictly to authenticate your Tether account and
          operate your user-requested MCP gateway session.
        </p>

        <h2>5. Data Retention, Self-Service Export &amp; Account Deletion</h2>
        <ul>
          <li>All traffic between your browser, MCP client, local agent, and the Tether gateway is encrypted in transit over HTTPS/WSS.</li>
          <li><strong>Self-Service Data Export:</strong> You can download your account profile, linked device metadata, and redacted settings as JSON at any time from <a href="/dashboard/settings">Console &rarr; Settings</a> (secrets and token hashes are never included).</li>
          <li><strong>Self-Service Account Deletion:</strong> You can permanently delete your Tether account at any time from <a href="/dashboard/settings">Console &rarr; Settings</a>. Deletion immediately disconnects all active agent WebSockets, revokes all OAuth 2.1 grants, and atomically purges all records in D1 and your Durable Object.</li>
          <li>Device login codes expire in 10 minutes; ephemeral pending approvals expire in 5 minutes; temporary session allow rules expire in 30 minutes. For assistance, email <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>.</li>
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

        <h2>1. 服务说明与独立声明</h2>
        <p>
          Tether 提供经身份认证的 Model Context Protocol（MCP）转发服务，可与 Gemini Custom Apps（MCP）及其他兼容 MCP 的客户端协同工作，连接你在自有设备上自愿安装和运行的本地 CLI 代理。
        </p>
        <p>
          <strong>非关联声明：</strong>Tether 为独立开源项目，与 Google LLC 无隶属、赞助或背书关系。Google 与 Gemini 为 Google LLC 的商标。
        </p>

        <h2>2. 使用资格（年龄与地域）</h2>
        <ul>
          <li>本服务仅面向年满 <strong>18 周岁</strong>且具备完全民事行为能力的开发者用于软件开发与专业用途。</li>
          <li>若你启用自带密钥（BYOK）的 Gemini API 审查功能，你必须位于 <a href="https://aistudio.google.com/docs/available-regions" rel="noopener noreferrer" target="_blank">Google Gemini API 官方支持地区</a> 并遵守当地适用法律。</li>
        </ul>

        <h2>3. 本地执行责任与 BYOK Gemini API 条款</h2>
        <ul>
          <li>你需自行决定通过 <code>--dir</code> 向 Tether 暴露哪个本地工作目录，并对在自有设备上执行的所有文件编辑与 Shell 命令承担审查与全部责任。</li>
          <li>Tether 始终对写操作与命令工具（<code>write</code>、<code>edit</code>、<code>bash</code>、<code>bash_cancel</code>）诚实申报 <code>destructiveHint: true</code>。自带密钥（BYOK）的 AI 三态审查与网页端人工审批仅作为纵深防御护栏，不保证能识别所有非预期或破坏性操作。</li>
          <li>启用 BYOK 审查时，你确认自己是所填 Gemini API Key 的合法持有人，并遵守 <a href="https://ai.google.dev/gemini-api/terms" rel="noopener noreferrer" target="_blank">Google Gemini API Additional Terms</a>：<strong>① 免费层（Unpaid Services）提交的数据可能被 Google 用于模型训练与人工审阅，严禁向免费层提交敏感或机密代码，强烈建议使用付费层（Paid Services）Key；② 位于欧洲经济区（EEA）、瑞士或英国的用户依法仅可使用付费层（Paid Services）。</strong></li>
        </ul>

        <h2>4. 合规使用</h2>
        <p>
          你同意仅在自己拥有或获得明确授权的设备与代码库上使用 Tether，不得尝试干扰、滥用或绕过网关的身份认证、多租户隔离或客户端确认安全防护机制。
        </p>

        <h2>5. 免责声明与责任限制</h2>
        <p>
          Tether 按“现状”与“可用性”提供，不作任何明示或默示担保。在法律允许的最大范围内，Tether 运营方不对因在你本地设备上执行工具调用所导致的任何数据丢失、系统损坏或间接损失承担责任。
        </p>

        <h2>6. 终止使用与联系方式</h2>
        <p style="margin-bottom:0;">
          你可随时在控制台 <a href="/dashboard/settings">个人配置</a> 中导出数据、撤销设备或一键永久删除账户并卸载本地代理。如需技术支持或滥用举报，请联系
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

        <h2>1. Service Description &amp; Independent Status</h2>
        <p>
          Tether provides an authenticated Model Context Protocol (MCP) relay that works with Gemini Custom Apps (MCP) and
          other MCP-compatible clients to connect to a local CLI agent that you voluntarily install and operate on your own computer.
        </p>
        <p>
          <strong>Non-Affiliation Notice:</strong> Tether is an independent open-source project and is not affiliated with,
          sponsored by, or endorsed by Google LLC. Google and Gemini are trademarks of Google LLC.
        </p>

        <h2>2. Eligibility (Age &amp; Supported Regions)</h2>
        <ul>
          <li>Tether is intended solely for developers aged <strong>18 or older</strong> for software development and professional use.</li>
          <li>If you enable the BYOK Gemini API Auto-Reviewer, you must be located within an <a href="https://aistudio.google.com/docs/available-regions" rel="noopener noreferrer" target="_blank">officially supported Gemini API region</a> and comply with all applicable laws.</li>
        </ul>

        <h2>3. Local Execution Responsibility &amp; BYOK Gemini API Terms</h2>
        <ul>
          <li>You are solely responsible for choosing which local workspace directory (<code>--dir</code>) you expose to Tether and for reviewing all file edits and shell commands executed on your machines.</li>
          <li>Tether always declares honest MCP annotations (<code>destructiveHint: true</code>) for mutating and execution tools (<code>write</code>, <code>edit</code>, <code>bash</code>, <code>bash_cancel</code>). The optional BYOK 3-state AI Auto-Reviewer and Web approval page are defense-in-depth safeguards only and do not guarantee detection of all unintended or destructive actions.</li>
          <li>When enabling BYOK review, you confirm you are the authorized holder of your Gemini API key and agree to the <a href="https://ai.google.dev/gemini-api/terms" rel="noopener noreferrer" target="_blank">Google Gemini API Additional Terms</a>: <strong>(1) Data sent under Unpaid Services (free tier) may be used by Google for model training and human review—never submit sensitive or confidential code on the free tier, and strongly prefer a Paid Services key; (2) Users in the EEA, Switzerland, or the United Kingdom may use Paid Services only.</strong></li>
        </ul>

        <h2>4. Acceptable Use</h2>
        <p>
          You agree to use Tether only on machines and repositories you own or are explicitly authorized to access. Do not
          attempt to disrupt, abuse, or bypass authentication, tenant isolation, or client confirmation safeguards.
        </p>

        <h2>5. Disclaimer &amp; Limitation of Liability</h2>
        <p>
          Tether is provided &ldquo;as is&rdquo; and &ldquo;as available&rdquo; without warranties of any kind. To the maximum
          extent permitted by law, the operators of Tether are not liable for any data loss, local system damage, or indirect
          damages arising from tool calls executed on your machines.
        </p>

        <h2>6. Termination &amp; Contact</h2>
        <p style="margin-bottom:0;">
          You may export your metadata, revoke linked machines, or permanently delete your account at any time from
          <a href="/dashboard/settings">Console &rarr; Settings</a> and uninstall the local agent. For support or abuse reports,
          contact <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a>.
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

const GOOGLE_G_ICON_SVG = `<svg class="gsi-icon" width="18" height="18" viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>`;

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
      `<a class="btn-oauth btn-google" href="/auth/google${escapeHtml(qs)}">${GOOGLE_G_ICON_SVG}<span>${isZh ? "使用 Google 登录" : "Continue with Google"}</span></a>`,
    );
  }
  if (options.githubEnabled) {
    buttons.push(
      `<a class="btn-oauth btn-github" href="/auth/github${escapeHtml(qs)}">${GITHUB_ICON_SVG}<span>${isZh ? "使用 GitHub 登录" : "Continue with GitHub"}</span></a>`,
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

function renderCopyBox(options: {
  label: string;
  value: string;
  locale: Locale;
  hint?: string;
  extraHeadHtml?: string;
  testId?: string;
}): string {
  const isZh = options.locale === "zh";
  const copyLabel = isZh ? "复制" : "Copy";
  const escapedVal = escapeHtml(options.value);
  const titleAttr = isZh ? "点击整块或复制按钮复制到剪贴板" : "Click anywhere or press Copy to copy to clipboard";
  return `<div class="copy-item"${options.testId ? ` data-copy-item="${escapeHtml(options.testId)}"` : ""}>
    <div class="copy-item-head">
      <span class="copy-label">${escapeHtml(options.label)}</span>
      ${options.extraHeadHtml ?? ""}
    </div>
    <div class="copy-field" data-copy-box data-copy-text="${escapedVal}" role="button" tabindex="0" title="${titleAttr}" aria-label="${escapeHtml(`${options.label}: ${copyLabel}`)}">
      <code class="copy-code">${escapedVal}</code>
      <button type="button" class="btn btn-sm copy-btn" data-action="copy-text" data-copy-text="${escapedVal}" data-copy-label="${copyLabel}">
        ${COPY_ICON_SVG}
        <span class="copy-btn-label">${copyLabel}</span>
      </button>
    </div>
    ${options.hint ? `<span class="muted">${options.hint}</span>` : ""}
  </div>`;
}

export function renderApprovalDetailPage(
  options: {
    userEmail: string;
    approval: PendingApprovalPublic;
    csrfToken: string;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const a = options.approval;
  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    brandTitle: isZh ? "Tether 人工审批" : "Tether Approval",
    brandSubtitle: options.userEmail,
    extraActionsHtml: `<a class="btn btn-sm" href="/approvals">${isZh ? "待审批列表" : "All Approvals"}</a>
      <a class="btn btn-sm" href="/dashboard">${isZh ? "控制台" : "Console"}</a>`,
  });

  const riskBadgeClass =
    a.ai_risk === "high" ? "badge-err" : a.ai_risk === "medium" ? "badge-warn" : "badge-accent";
  const riskLabel = isZh ? `风险：${a.ai_risk}` : `Risk: ${a.ai_risk}`;

  const detailRows: string[] = [];
  if (a.summary.workspace) {
    detailRows.push(
      `<tr><th>${isZh ? "工作区" : "Workspace"}</th><td><code>${escapeHtml(a.summary.workspace)}</code></td></tr>`,
    );
  }
  if (a.summary.path) {
    detailRows.push(
      `<tr><th>${isZh ? "目标路径" : "Target Path"}</th><td><code>${escapeHtml(a.summary.path)}</code></td></tr>`,
    );
  }
  if (a.summary.cwd) {
    detailRows.push(
      `<tr><th>${isZh ? "工作目录" : "Working Dir"}</th><td><code>${escapeHtml(a.summary.cwd)}</code></td></tr>`,
    );
  }
  if (a.summary.job_id) {
    detailRows.push(
      `<tr><th>${isZh ? "任务 ID" : "Job ID"}</th><td><code>${escapeHtml(a.summary.job_id)}</code></td></tr>`,
    );
  }
  if (a.summary.reason) {
    detailRows.push(
      `<tr><th>${isZh ? "调用理由" : "Model Reason"}</th><td>${escapeHtml(a.summary.reason)}</td></tr>`,
    );
  }

  const commandOrPreview = a.summary.command
    ? `<label>${isZh ? "待执行命令" : "Shell Command"}</label><pre class="pre-box">${escapeHtml(a.summary.command)}</pre>`
    : a.summary.preview
      ? `<label>${isZh ? "内容 / 变更预览" : "Content / Edit Preview"}</label><pre class="pre-box">${escapeHtml(a.summary.preview)}</pre>`
      : "";

  const isPending = a.status === "pending";
  const allowSimilarCheckbox =
    isPending && a.scope_key
      ? `<label class="checkbox-row" for="allow-similar-checkbox">
          <input id="allow-similar-checkbox" type="checkbox" name="allow_similar" value="1" />
          <span><strong>${isZh ? "本会话内放行同类操作（30 分钟）" : "Allow similar operations in this session (30 min)"}</strong> — ${
            isZh
              ? `匹配范围：<code>${escapeHtml(a.scope_label)}</code>（仅对 AI 判为 <code>ask</code> 的调用免重复跳转，高危 <code>deny</code> 仍会被拦截；可随时在控制台撤销）。`
              : `Scope: <code>${escapeHtml(a.scope_label)}</code> (skips Web prompts for AI <code>ask</code> verdicts only; high-risk <code>deny</code> blocks remain enforced; revocable anytime in Console).`
          }</span>
        </label>`
      : "";

  const actionArea = isPending
    ? `<form method="POST" action="/approvals/${encodeURIComponent(a.approval_id)}">
        <input type="hidden" name="csrf_token" value="${escapeHtml(options.csrfToken)}" />
        ${allowSimilarCheckbox}
        <div class="row">
          <button class="btn btn-primary" type="submit" name="decision" value="approve">${isZh ? "批准执行" : "Approve Action"}</button>
          <button class="btn btn-danger" type="submit" name="decision" value="deny">${isZh ? "拒绝" : "Deny"}</button>
        </div>
      </form>`
    : `<div class="alert ${a.status === "approved" ? "alert-ok" : "alert-warn"}">${
        a.status === "approved"
          ? isZh
            ? "该审批单已批准，请返回 Gemini 继续执行（一次有效，执行后自动作废）。"
            : "This action has already been approved. Return to Gemini to continue (single-use)."
          : isZh
            ? "该审批单已被拒绝。"
            : "This action has been denied."
      }</div>`;

  return layout(
    isZh ? "确认待执行操作" : "Review Pending Action",
    `<div class="container">
      ${header}
      <div class="card">
        <div class="between" style="margin-bottom: 12px;">
          <h1 style="margin-bottom: 0;">${isZh ? "AI 审查存疑 — 请人工确认" : "Human Confirmation Required"}</h1>
          <span class="badge ${riskBadgeClass}">${escapeHtml(riskLabel)}</span>
        </div>
        <div class="alert alert-warn">
          <strong>${isZh ? "AI 审查说明：" : "AI Reviewer Note: "}</strong>${escapeHtml(a.ai_reason)}
        </div>
        <table style="margin-bottom: 16px;">
          <tr><th>${isZh ? "目标设备" : "Target Machine"}</th><td><strong>${escapeHtml(a.machine_name)}</strong></td></tr>
          <tr><th>${isZh ? "工具" : "Tool"}</th><td><code>${escapeHtml(a.tool)}</code></td></tr>
          ${detailRows.join("\n")}
          <tr><th>${isZh ? "过期时间 (UTC)" : "Expires (UTC)"}</th><td><span class="muted">${escapeHtml(a.expires_at)}</span></td></tr>
        </table>
        ${commandOrPreview}
        ${actionArea}
      </div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

export function renderApprovalResultPage(
  options: {
    decision: "approve" | "deny";
    mode: "sync_resumed" | "async_ready";
    tool: ReviewedToolName;
    machineName: string;
    sessionRuleCreated: boolean;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const approved = options.decision === "approve";
  const header = renderSiteHeader({
    locale,
    toggleHref: options.toggleHref,
    brandTitle: isZh ? "Tether 人工审批" : "Tether Approval",
    extraActionsHtml: `<a class="btn btn-sm" href="/approvals">${isZh ? "待审批列表" : "Approvals"}</a>
      <a class="btn btn-sm" href="/dashboard">${isZh ? "控制台" : "Console"}</a>`,
  });

  let alertText: string;
  if (approved && options.mode === "sync_resumed") {
    alertText = isZh
      ? `已批准 <code>${escapeHtml(options.tool)}</code>（设备 <strong>${escapeHtml(options.machineName)}</strong>），原请求已立即恢复执行，可切回 Gemini 查看结果。`
      : `Approved <code>${escapeHtml(options.tool)}</code> on <strong>${escapeHtml(options.machineName)}</strong>. Execution resumed immediately—return to Gemini for the result.`;
  } else if (approved) {
    alertText = isZh
      ? `已批准 <code>${escapeHtml(options.tool)}</code>（设备 <strong>${escapeHtml(options.machineName)}</strong>）。请返回 Gemini 回复「已批准，请继续」，单次审批凭证将在执行后自动作废。`
      : `Approved <code>${escapeHtml(options.tool)}</code> on <strong>${escapeHtml(options.machineName)}</strong>. Return to Gemini and ask it to retry/continue (this one-time approval is consumed automatically).`;
  } else {
    alertText = isZh
      ? `已拒绝 <code>${escapeHtml(options.tool)}</code>（设备 <strong>${escapeHtml(options.machineName)}</strong>），该操作不会被执行。`
      : `Denied <code>${escapeHtml(options.tool)}</code> on <strong>${escapeHtml(options.machineName)}</strong>. The action will not run.`;
  }

  const ruleNote = options.sessionRuleCreated
    ? `<p class="muted">${
        isZh
          ? "已添加 30 分钟同类操作会话放行规则，可随时在「个人配置」或「审批」页撤销。"
          : "A 30-minute session allow rule for similar actions was added. You can revoke it anytime in Settings or Approvals."
      }</p>`
    : "";

  return layout(
    approved ? (isZh ? "已批准操作" : "Action Approved") : isZh ? "已拒绝操作" : "Action Denied",
    `<div class="container">
      ${header}
      <div class="narrow-wrap"><div class="card">
        <h1>${approved ? (isZh ? "已批准" : "Action Approved") : isZh ? "已拒绝" : "Action Denied"}</h1>
        <div class="alert ${approved ? "alert-ok" : "alert-warn"}">${alertText}</div>
        ${ruleNote}
        <div class="row">
          <a class="btn btn-primary" href="/approvals">${isZh ? "返回审批页" : "Back to Approvals"}</a>
          <a class="btn" href="/dashboard">${isZh ? "进入控制台" : "Open Console"}</a>
        </div>
      </div></div>
      ${renderSiteFooter(locale)}
    </div>`,
    { locale },
  );
}

function renderDashboardNav(options: {
  activeTab: DashboardTab;
  deviceCount: number;
  locale: Locale;
}): string {
  const isZh = options.locale === "zh";
  const tabs: Array<{ id: DashboardTab; href: string; label: string; badge?: string }> = [
    {
      id: "devices",
      href: "/dashboard",
      label: isZh ? "设备管理" : "Devices",
      badge: String(options.deviceCount),
    },
    {
      id: "approvals",
      href: "/approvals",
      label: isZh ? "人工审批" : "Approvals",
    },
    {
      id: "guide",
      href: "/dashboard/guide",
      label: isZh ? "使用教程" : "Setup Guide",
    },
    {
      id: "settings",
      href: "/dashboard/settings",
      label: isZh ? "个人配置" : "Settings",
    },
  ];

  return `<nav class="dash-nav" aria-label="${isZh ? "控制台页面导航" : "Console sections"}">
    ${tabs
      .map((tab) => {
        const isActive = tab.id === options.activeTab;
        return `<a class="dash-tab${isActive ? " active" : ""}" href="${tab.href}"${isActive ? ' aria-current="page"' : ""}>
          <span>${escapeHtml(tab.label)}</span>${tab.badge !== undefined ? `<span class="tab-count">${escapeHtml(tab.badge)}</span>` : ""}
        </a>`;
      })
      .join("\n    ")}
  </nav>`;
}

function reviewerErrorPolicyLabel(
  policy: UserSettingsPublic["reviewer_error_policy"],
  locale: Locale,
): string {
  if (locale === "zh") {
    return policy === "ask" ? "转人工审批 (ask)" : "严格拒绝 (deny)";
  }
  return policy === "ask" ? "Escalate to Human (ask)" : "Fail-Closed (deny)";
}

function renderMachineWorkspacesCell(d: MachineInfo, isZh: boolean): string {
  const workspaces = d.workspaces && d.workspaces.length > 0 ? d.workspaces : null;
  if (workspaces && workspaces.length > 1) {
    const fullTitle = workspaces.map((w) => `${w.name}: ${w.path}`).join("\n");
    const maxVisible = 3;
    const visible = workspaces.slice(0, maxVisible);
    const remaining = workspaces.length - visible.length;
    const linesHtml = visible
      .map(
        (w) =>
          `<span class="device-path"><span class="device-ws-name">${escapeHtml(w.name)}</span>: ${escapeHtml(w.path)}</span>`,
      )
      .join("");
    const moreHtml =
      remaining > 0
        ? `<span class="device-path-more">${
            isZh
              ? `+${remaining} 个目录（共 ${workspaces.length} 个）`
              : `+${remaining} more (${workspaces.length} total)`
          }</span>`
        : "";
    return `<div class="device-paths" title="${escapeHtml(fullTitle)}">${linesHtml}${moreHtml}</div>`;
  }
  const singlePath = workspaces?.[0]?.path ?? d.root_dir;
  if (singlePath) {
    return `<span class="device-path" title="${escapeHtml(singlePath)}">${escapeHtml(singlePath)}</span>`;
  }
  return `<span class="muted">—</span>`;
}

function renderDashboardDevicesSection(options: {
  publicOrigin: string;
  devices: MachineInfo[];
  settings: UserSettingsPublic;
  locale: Locale;
}): string {
  const isZh = options.locale === "zh";
  const mcpUrl = `${options.publicOrigin}/mcp`;
  const loginCmd = `tether login --gateway ${options.publicOrigin}`;
  const onlineCount = options.devices.filter((d) => d.online).length;

  const deviceTableHtml =
    options.devices.length === 0
      ? `<div class="empty-state">
          <p>${
            isZh
              ? "尚未绑定任何本地开发机。复制上方登录命令在终端运行，或在浏览器中完成设备授权即可接入。"
              : "No local machines linked yet. Copy the login command above to run in your terminal, then approve the device in your browser."
          }</p>
          <div class="row" style="justify-content: center;">
            <a class="btn btn-primary btn-sm" href="/dashboard/guide">${isZh ? "查看使用教程" : "Open Setup Guide"}</a>
            <a class="btn btn-sm" href="/device">${isZh ? "输入设备验证码" : "Enter Device Code"}</a>
          </div>
        </div>`
      : `<div class="table-wrap">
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
            <tbody>
              ${options.devices
                .map((d) => {
                  const statusBadge = d.online
                    ? `<span class="badge badge-ok">${isZh ? "在线" : "Online"}</span>`
                    : `<span class="badge badge-off">${isZh ? "离线" : "Offline"}</span>`;
                  const defaultBadge = d.is_default
                    ? `<span class="badge badge-accent">${isZh ? "默认" : "Default"}</span>`
                    : "";
                  const envText = [d.os, d.arch].filter(Boolean).join("/") || "—";
                  const rootDirHtml = renderMachineWorkspacesCell(d, isZh);
                  return `<tr>
                    <td>
                      <div class="device-name"><strong>${escapeHtml(d.name)}</strong>${defaultBadge}</div>
                    </td>
                    <td>${statusBadge}</td>
                    <td>${escapeHtml(envText)}${d.agent_version ? `<br /><span class="muted">v${escapeHtml(d.agent_version)}</span>` : ""}</td>
                    <td>${rootDirHtml}</td>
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
                .join("\n")}
            </tbody>
          </table>
        </div>`;

  return `<div class="stat-strip">
      <div class="stat-pill">
        <span class="dot${onlineCount > 0 ? " dot-ok" : ""}"></span>
        <span>${isZh ? "在线设备" : "Online"}: <strong>${onlineCount} / ${options.devices.length}</strong></span>
      </div>
      <a class="stat-pill" href="/dashboard/settings">
        <span>${isZh ? "AI 三态审查" : "AI Reviewer"}: <strong>${
          options.settings.reviewer_enabled
            ? isZh
              ? "已开启"
              : "Enabled"
            : isZh
              ? "未开启"
              : "Off"
        }</strong></span>
      </a>
      <a class="stat-pill" href="/dashboard/settings">
        <span>${isZh ? "审查异常策略" : "Fallback Policy"}: <strong>${escapeHtml(reviewerErrorPolicyLabel(options.settings.reviewer_error_policy, options.locale))}</strong></span>
      </a>
    </div>

    <div class="card">
      <div class="between" style="margin-bottom: 12px;">
        <h2 style="margin-bottom: 0;">${isZh ? "快速接入（点击即可复制）" : "Quick Connect (Click to Copy)"}</h2>
        <a class="copy-link" href="/dashboard/guide">${isZh ? "完整使用教程 &rarr;" : "Full Setup Guide &rarr;"}</a>
      </div>
      <div class="copy-stack">
        ${renderCopyBox({
          label: isZh ? "MCP 地址" : "MCP Endpoint URL",
          value: mcpUrl,
          locale: options.locale,
          hint: isZh
            ? "粘贴到 Gemini「已关联的应用」→ 添加自定义应用。"
            : "Paste into Gemini Settings → Connected Apps → Add custom app.",
          testId: "mcp-url",
        })}
        ${renderCopyBox({
          label: isZh ? "登录设备命令" : "Link Machine Command",
          value: loginCmd,
          locale: options.locale,
          extraHeadHtml: `<a class="copy-link" href="/device">${isZh ? "输入验证码 &rarr;" : "Enter code &rarr;"}</a>`,
          hint: isZh
            ? "在本地终端运行后，按提示在浏览器批准设备即可。"
            : "Run in your local terminal, then approve the device in your browser.",
          testId: "device-login",
        })}
      </div>
    </div>

    <div class="card">
      <div class="between" style="margin-bottom: 14px;">
        <h2 style="margin-bottom: 0;">${isZh ? `已绑定设备（${options.devices.length}）` : `Linked Machines (${options.devices.length})`}</h2>
        <a class="btn btn-sm" href="/device">${isZh ? "绑定新设备" : "Link Machine"}</a>
      </div>
      ${deviceTableHtml}
    </div>`;
}

function renderSessionAllowRulesCard(options: {
  sessionRules: SessionAllowRulePublic[];
  locale: Locale;
}): string {
  const isZh = options.locale === "zh";
  const body =
    options.sessionRules.length === 0
      ? `<p class="muted" style="margin-bottom:0;">${
          isZh
            ? "当前没有活跃的本会话临时放行规则。"
            : "No active temporary session allow rules."
        }</p>`
      : `<div class="table-wrap"><table>
          <thead>
            <tr>
              <th>${isZh ? "设备" : "Machine"}</th>
              <th>${isZh ? "范围" : "Scope"}</th>
              <th>${isZh ? "过期时间 (UTC)" : "Expires (UTC)"}</th>
              <th>${isZh ? "操作" : "Action"}</th>
            </tr>
          </thead>
          <tbody>
            ${options.sessionRules
              .map(
                (r) => `<tr>
                  <td><strong>${escapeHtml(r.machine_name)}</strong></td>
                  <td><code>${escapeHtml(r.scope_label)}</code></td>
                  <td><span class="muted">${escapeHtml(r.expires_at)}</span></td>
                  <td><button type="button" class="btn btn-sm btn-danger" data-action="revoke-session-rule" data-rule-id="${escapeHtml(r.rule_id)}">${isZh ? "撤销" : "Revoke"}</button></td>
                </tr>`,
              )
              .join("\n")}
          </tbody>
        </table></div>`;

  return `<div class="card">
      <div class="between" style="margin-bottom: 10px;">
        <h2 style="margin-bottom: 0;">${isZh ? "本会话同类放行规则（30 分钟有效）" : "Active Session Allow Rules (30-min TTL)"}</h2>
        ${
          options.sessionRules.length > 0
            ? `<button type="button" class="btn btn-sm btn-danger" data-action="clear-session-rules">${isZh ? "全部清除" : "Clear All"}</button>`
            : ""
        }
      </div>
      <p class="muted">${
        isZh
          ? "仅用于减少 AI 判为 <code>ask</code> 时的重复跳转；高危 <code>deny</code> 仍始终拦截。"
          : "Reduces repeated hops only for AI <code>ask</code> escalations; high-risk <code>deny</code> verdicts are always blocked."
      }</p>
      ${body}
    </div>`;
}

function renderDashboardApprovalsSection(options: {
  pendingApprovals: PendingApprovalPublic[];
  sessionRules: SessionAllowRulePublic[];
  locale: Locale;
}): string {
  const isZh = options.locale === "zh";
  const pendingHtml =
    options.pendingApprovals.length === 0
      ? `<div class="empty-state">
          <p style="margin-bottom:0;">${
            isZh
              ? "当前没有待处理的人工审批单。当 BYOK Gemini AI 三态审查遇到拿不准（<code>ask</code>）的危险操作时，会在此或直达链接中展示（页面不做后台轮询，按需刷新即可）。"
              : "No pending human approvals right now. When the 3-state BYOK Gemini reviewer returns <code>ask</code>, open the direct link or refresh this page (zero background polling)."
          }</p>
        </div>`
      : `<div class="table-wrap"><table>
          <thead>
            <tr>
              <th>${isZh ? "设备" : "Machine"}</th>
              <th>${isZh ? "工具" : "Tool"}</th>
              <th>${isZh ? "AI 风险与理由" : "AI Risk &amp; Note"}</th>
              <th>${isZh ? "操作" : "Action"}</th>
            </tr>
          </thead>
          <tbody>
            ${options.pendingApprovals
              .map(
                (a) => `<tr>
                  <td><strong>${escapeHtml(a.machine_name)}</strong></td>
                  <td><code>${escapeHtml(a.tool)}</code></td>
                  <td><span class="badge ${a.ai_risk === "high" ? "badge-err" : "badge-warn"}">${escapeHtml(a.ai_risk)}</span> ${escapeHtml(a.ai_reason)}</td>
                  <td><a class="btn btn-primary btn-sm" href="/approvals/${encodeURIComponent(a.approval_id)}">${isZh ? "去审批" : "Review"}</a></td>
                </tr>`,
              )
              .join("\n")}
          </tbody>
        </table></div>`;

  return `<div class="card">
      <div class="between" style="margin-bottom: 12px;">
        <h1 style="font-size: 1.35rem; margin-bottom: 0;">${isZh ? "待人工审批队列" : "Pending Human Approvals"}</h1>
        <a class="btn btn-sm" href="/approvals">${isZh ? "刷新列表" : "Refresh"}</a>
      </div>
      ${pendingHtml}
    </div>
    ${renderSessionAllowRulesCard({ sessionRules: options.sessionRules, locale: options.locale })}`;
}

function renderDashboardGuideSection(options: {
  publicOrigin: string;
  locale: Locale;
}): string {
  const isZh = options.locale === "zh";
  const installCmd = `curl -fsSL ${options.publicOrigin}/install.sh | sh`;
  const mcpUrl = `${options.publicOrigin}/mcp`;
  const loginCmd = `tether login --gateway ${options.publicOrigin}`;
  const upCmd = "tether up --dir ./your-project";
  const upMultiCmd = "tether up --dir api=./api --dir web=./web";
  const serviceCmd = "tether service install --dir ./your-project";
  const serviceMultiCmd = "tether service install --dir api=./api --dir web=./web";

  return `<div class="card">
      <h1 style="font-size: 1.35rem;">${isZh ? "Tether 使用教程" : "Tether Setup Guide"}</h1>
      <p class="section-sub" style="margin-bottom: 0;">${
        isZh
          ? "4 步将你的本地开发机安全接入 Gemini。下方所有安装脚本、地址与命令均支持点击一键复制。"
          : "Connect your local machine to Gemini in 4 steps. Every install command, URL, and CLI snippet below supports one-click copy."
      }</p>
    </div>

    <div class="card guide-step">
      <h3><span class="step-num">1</span>${isZh ? "一键安装本地 Tether CLI" : "Install the Local Tether CLI"}</h3>
      ${renderCopyBox({
        label: isZh ? "一键安装命令（macOS 与 Linux）" : "One-Click Install Command (macOS & Linux)",
        value: installCmd,
        locale: options.locale,
        extraHeadHtml: `<a class="copy-link" href="/releases">${isZh ? `下载页与校验（${LATEST_RELEASE_TAG}）&rarr;` : `Downloads &amp; Checksums (${LATEST_RELEASE_TAG}) &rarr;`}</a>`,
        hint: isZh
          ? "原生支持 Linux（x86_64 / ARM64）与 macOS（Apple Silicon / Intel），自动校验 SHA-256 并安装到 ~/.local/bin/tether。Windows 用户建议在 WSL2 中按 Linux 方式安装。"
          : "Native support for Linux (x86_64 / ARM64) and macOS (Apple Silicon / Intel) with strict SHA-256 verification into ~/.local/bin/tether. Windows users are recommended to run inside WSL2.",
        testId: "guide-install-sh",
      })}
    </div>

    <div class="card guide-step">
      <h3><span class="step-num">2</span>${isZh ? "登录并绑定本地设备" : "Link Your Machine"}</h3>
      ${renderCopyBox({
        label: isZh ? "登录设备命令" : "Link Machine Command",
        value: loginCmd,
        locale: options.locale,
        extraHeadHtml: `<a class="copy-link" href="/device">${isZh ? "打开设备授权页 &rarr;" : "Open Device Approval &rarr;"}</a>`,
        testId: "guide-device-login",
      })}
      <p class="muted" style="margin-bottom: 0;">${
        isZh
          ? "终端会输出一次性配对链接与 8 位验证码，在浏览器中确认批准后即自动完成绑定（凭据以 0600 权限保存在本机，网关仅存哈希）。"
          : "Your terminal will print a verification link and 8-character code. Approve it in your browser to finish linking (credentials stay local with 0600 permissions; the gateway stores only a hash)."
      }</p>
    </div>

    <div class="card guide-step">
      <h3><span class="step-num">3</span>${isZh ? "启动代理并暴露工作目录" : "Start Agent &amp; Expose Workspaces"}</h3>
      ${renderCopyBox({
        label: isZh ? "前台启动 — 单目录（推荐首次测试）" : "Foreground Run — Single Directory (Recommended First Try)",
        value: upCmd,
        locale: options.locale,
        hint: isZh
          ? "所有文件读写与 Shell 命令均被严格限制在 --dir 目录边界内，通过纯出站 WSS 隧道连接，无需开放端口。"
          : "All file operations and shell commands are strictly confined to --dir over an outbound WSS tunnel—no inbound ports required.",
        testId: "guide-tether-up",
      })}
      ${renderCopyBox({
        label: isZh ? "前台启动 — 多工作目录（重复传入 --dir）" : "Foreground Run — Multiple Workspaces (Repeat --dir)",
        value: upMultiCmd,
        locale: options.locale,
        hint: isZh
          ? "支持重复传入多个 --dir（可选使用 name=/path 命名别名，不写名称则自动取目录基名并在重名时追加后缀）；每个目录均独立校验沙箱边界。"
          : "Repeat --dir to expose multiple folders (optionally with name=/path aliases; unnamed folders use their basename with automatic deduplication). Every directory is independently sandboxed.",
        testId: "guide-tether-up-multi",
      })}
      <div class="divider" style="margin: 8px 0;"></div>
      ${renderCopyBox({
        label: isZh ? "可选：安装为后台常驻服务 — 单目录（launchd / systemd）" : "Optional: Install Background Service — Single Directory (launchd / systemd)",
        value: serviceCmd,
        locale: options.locale,
        testId: "guide-tether-service",
      })}
      ${renderCopyBox({
        label: isZh ? "可选：后台常驻服务 — 多工作目录" : "Optional: Background Service — Multiple Workspaces",
        value: serviceMultiCmd,
        locale: options.locale,
        hint: isZh
          ? "同样支持重复传入多个 --dir；服务启动后，Gemini 可通过 list_machines 查看全部 workspaces，并用 workspace 参数或绝对路径切换目录。"
          : "Supports repeating --dir as well. Once running, Gemini inspects all workspaces via list_machines and targets them via the workspace parameter or absolute paths.",
        testId: "guide-tether-service-multi",
      })}
    </div>

    <div class="card guide-step">
      <h3><span class="step-num">4</span>${isZh ? "在 Gemini 中添加 MCP 地址" : "Add MCP Endpoint in Gemini"}</h3>
      ${renderCopyBox({
        label: isZh ? "MCP 地址" : "MCP Endpoint URL",
        value: mcpUrl,
        locale: options.locale,
        testId: "guide-mcp-url",
      })}
      <ol class="guide-list">
        <li>${
          isZh
            ? "打开 <a href=\"https://gemini.google.com\" target=\"_blank\" rel=\"noopener noreferrer\" style=\"color:var(--accent);\">gemini.google.com</a>，进入 <strong>设置 (Settings)</strong> → <strong>已关联的应用 (Connected Apps)</strong> → <strong>添加自定义应用</strong>。"
            : "Open <a href=\"https://gemini.google.com\" target=\"_blank\" rel=\"noopener noreferrer\" style=\"color:var(--accent);\">gemini.google.com</a> → <strong>Settings</strong> → <strong>Connected Apps</strong> → <strong>Add a custom app</strong>."
        }</li>
        <li>${
          isZh
            ? "粘贴上方 MCP 地址并完成 OAuth 2.1 授权。授权成功后，Gemini 网页端与手机 App 将自动同步该连接，后续新增本地设备无需在 Gemini 重新配置。"
            : "Paste the MCP URL above and finish OAuth 2.1 authorization. The connection automatically syncs across Gemini Web and Mobile, and adding new machines later requires zero reconfiguration."
        }</li>
      </ol>
    </div>

    <div class="card">
      <div class="between" style="margin-bottom: 8px;">
        <h2 style="margin-bottom: 0;">${isZh ? "可用 MCP 工具与安全护栏" : "Available MCP Tools &amp; Safety Guardrails"}</h2>
        <a class="btn btn-sm" href="/dashboard/settings">${isZh ? "前往个人配置" : "Open Settings"}</a>
      </div>
      <p style="margin-bottom: 10px;">${
        isZh
          ? "Tether 始终向 MCP 客户端诚实申报工具注解：只读工具标为 <code>readOnlyHint: true</code>，全部变更与执行工具标为 <code>destructiveHint: true</code>。你可在「个人配置」中开启自带密钥（BYOK）的 Gemini API 三态自动审查（<code>allow</code> / <code>ask</code> / <code>deny</code>）作为纵深防御护栏，遇到拿不准的操作自动转至网页端人工审批。"
          : "Tether always declares honest MCP annotations: read-only tools set <code>readOnlyHint: true</code> while all mutating/execution tools set <code>destructiveHint: true</code>. Enable the BYOK Gemini API 3-state Auto-Reviewer (<code>allow</code> / <code>ask</code> / <code>deny</code>) in Settings as a defense-in-depth guardrail with out-of-band Web approvals."
      }</p>
      <div class="grid-2">
        <div>
          <span class="copy-label">${isZh ? "只读工具（5 个）" : "Read-Only Tools (5)"}</span>
          <div class="tool-pills">
            <code>list_machines</code><code>read</code><code>glob</code><code>grep</code><code>bash_status</code>
          </div>
        </div>
        <div>
          <span class="copy-label">${isZh ? "变更与执行工具（4 个）" : "Mutating &amp; Exec Tools (4)"}</span>
          <div class="tool-pills">
            <code>write</code><code>edit</code><code>bash</code><code>bash_cancel</code>
          </div>
        </div>
      </div>
    </div>`;
}

function renderDashboardSettingsSection(options: {
  userEmail: string;
  userName: string | null;
  settings: UserSettingsPublic;
  sessionRules: SessionAllowRulePublic[];
  locale: Locale;
}): string {
  const isZh = options.locale === "zh";
  const apiKeyStatusText = options.settings.has_api_key
    ? isZh
      ? `已配置 (${escapeHtml(options.settings.api_key_hint ?? "...")})`
      : `Configured (${escapeHtml(options.settings.api_key_hint ?? "...")})`
    : isZh
      ? "未配置"
      : "Not configured";

  return `<div class="card">
      <div class="between">
        <div>
          <h2 style="margin-bottom: 4px;">${isZh ? "当前账户" : "Account"}</h2>
          <p class="muted" style="margin-bottom: 0;">${
            options.userName
              ? `<strong>${escapeHtml(options.userName)}</strong> &middot; ${escapeHtml(options.userEmail)}`
              : `<strong>${escapeHtml(options.userEmail)}</strong>`
          }</p>
        </div>
        <a class="btn btn-sm" href="/dashboard">${isZh ? "管理已绑定设备" : "Manage Machines"}</a>
      </div>
    </div>

    <div class="card">
      <div class="between" style="margin-bottom: 10px;">
        <h2 style="margin-bottom: 0;">${isZh ? "服务端安全护栏与 AI 三态审查" : "Server-Side Guardrail &amp; 3-State AI Reviewer"}</h2>
        <span id="api-key-status" class="badge ${options.settings.has_api_key ? "badge-ok" : "badge-off"}">${apiKeyStatusText}</span>
      </div>
      <p class="muted">${
        isZh
          ? "Tether 始终对变更/执行类工具（<code>write</code>、<code>edit</code>、<code>bash</code>、<code>bash_cancel</code>）诚实申报 <code>destructiveHint: true</code>（绝不伪造只读注解）。开启下方自带密钥（BYOK）Gemini API 三态审查后，每次危险操作会先由 Gemini 裁决为 <code>allow</code>（放行）、<code>ask</code>（转网页端人工确认）或 <code>deny</code>（直接拦截）；密钥以 AES-256-GCM 静态加密保存。"
          : "Tether always declares honest <code>destructiveHint: true</code> annotations on mutating/execution tools (<code>write</code>, <code>edit</code>, <code>bash</code>, <code>bash_cancel</code>) and never spoofs read-only hints. Enable the BYOK Gemini API 3-state reviewer below to classify each call as <code>allow</code>, <code>ask</code> (escalate to Web approval), or <code>deny</code> (API key encrypted at rest via AES-256-GCM)."
      }</p>

      <div id="settings-status" class="alert" hidden></div>

      <label class="checkbox-row" for="setting-reviewer-enabled">
        <input id="setting-reviewer-enabled" type="checkbox"${options.settings.reviewer_enabled ? " checked" : ""} />
        <span><strong>${isZh ? "启用 Gemini API 三态自动审查" : "Enable 3-State Gemini AI Auto-Reviewer"}</strong> — ${
          isZh
            ? "在转发至本地代理前审查 <code>write</code>、<code>edit</code>、<code>bash</code> 和 <code>bash_cancel</code>（只读工具直通；<code>ask</code> 自动转至网页端 12 秒短等待 + 一次性审批链接）。"
            : "Review <code>write</code>, <code>edit</code>, <code>bash</code>, and <code>bash_cancel</code> before forwarding to local agents (read-only tools bypass review; <code>ask</code> escalates to a 12s sync wait + one-time Web approval link)."
        }</span>
      </label>

      <label for="setting-reviewer-error-policy">${isZh ? "审查超时或 API 异常时的兜底策略" : "Fallback Policy on Reviewer Timeout / API Error"}</label>
      <select id="setting-reviewer-error-policy" name="reviewer_error_policy">
        <option value="ask"${options.settings.reviewer_error_policy === "ask" ? " selected" : ""}>${
          isZh
            ? "转人工审批（默认）— 审查超时或异常时转交网页端人工确认，绝不静默放行"
            : "Escalate to Human Approval (Default) — require out-of-band Web approval on errors; never silently allow"
        }</option>
        <option value="deny"${options.settings.reviewer_error_policy === "deny" ? " selected" : ""}>${
          isZh
            ? "严格失败关闭（Fail-Closed）— 审查超时或异常时立即拒绝执行"
            : "Strict Fail-Closed — immediately reject execution on any reviewer timeout or error"
        }</option>
      </select>

      <div class="alert alert-warn" style="font-size: 0.85rem; line-height: 1.55;">
        <strong>${isZh ? "BYOK Gemini API 合规与使用提示（请仔细阅读）：" : "BYOK Gemini API Compliance &amp; Eligibility Notice:"}</strong>
        <ul style="margin: 6px 0 0; padding-left: 18px;">
          <li>${
            isZh
              ? "<strong>免费层数据训练与人工审阅风险：</strong>Google Gemini API 免费层（Unpaid Services）条款允许将提交的数据（含待审查的文件内容与命令）用于改进模型与人工审阅。<strong>严禁在包含敏感或机密代码的仓库中使用免费层 Key</strong>，强烈建议使用已绑定结算账户的<strong>付费层（Paid Services）Key</strong>。"
              : "<strong>Free Tier (Unpaid Services) Warning:</strong> Under Google&rsquo;s Unpaid Services terms, submitted data (including code/commands sent for review) may be used to train models and read by human reviewers. <strong>Never submit sensitive or confidential code with a free-tier key</strong>; strongly prefer a <strong>Paid Services</strong> key with Cloud Billing enabled."
          }</li>
          <li>${
            isZh
              ? "<strong>EEA / 瑞士 / 英国用户要求：</strong>位于欧洲经济区（EEA）、瑞士或英国的用户仅可使用 Paid Services Key。"
              : "<strong>EEA / Switzerland / UK Requirement:</strong> Users in the EEA, Switzerland, or the United Kingdom may use Paid Services keys only."
          }</li>
          <li>${
            isZh
              ? `<strong>年龄与地域资格：</strong>仅限年满 18 周岁的开发者在 Gemini API 官方支持地区使用。详见 <a href="https://ai.google.dev/gemini-api/terms" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline;">Gemini API 条款</a> 与 <a href="https://aistudio.google.com/docs/available-regions" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline;">支持地区列表</a>。`
              : `<strong>Eligibility (18+ &amp; Regions):</strong> For developers aged 18+ located in officially supported Gemini API regions. See <a href="https://ai.google.dev/gemini-api/terms" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline;">Gemini API Terms</a> and <a href="https://aistudio.google.com/docs/available-regions" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline;">Available Regions</a>.`
          }</li>
        </ul>
      </div>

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
          ? "可选的放行/存疑/拒绝偏好，例如：允许 npm test 和 go test；修改生产部署脚本时返回 ask。"
          : "Optional allow/ask/deny preferences, e.g. Allow npm test and go test; return ask for deployment script edits."
      }">${escapeHtml(options.settings.reviewer_custom_rules)}</textarea>

      <div class="row">
        <button type="button" class="btn btn-primary" data-action="save-settings">${isZh ? "保存设置" : "Save Settings"}</button>
        <button type="button" class="btn" data-action="test-reviewer">${isZh ? "测试审查器" : "Test Reviewer"}</button>
      </div>
    </div>

    ${renderSessionAllowRulesCard({ sessionRules: options.sessionRules, locale: options.locale })}

    <div class="card">
      <h2 style="margin-bottom: 8px;">${isZh ? "账户数据与隐私权利" : "Account Data &amp; Privacy Rights"}</h2>
      <p class="muted">${
        isZh
          ? "Tether 仅保存你的账户身份元数据、已绑定设备元数据（含 <code>root_dir</code>）及加密后的 BYOK 配置，不持久化工具调用内容或历史日志。你可随时导出全部脱敏云端元数据，或一键永久删除账户及所有关联数据。"
          : "Tether stores only your account profile metadata, linked machine metadata (including <code>root_dir</code>), and encrypted BYOK settings—never tool call contents or history logs. Export your redacted cloud metadata or permanently delete your account anytime."
      }</p>
      <div class="row">
        <a class="btn" href="/api/account/export" download="tether-account-export.json">${isZh ? "导出我的数据 (JSON)" : "Export My Data (JSON)"}</a>
        <button type="button" class="btn btn-danger" data-action="delete-account">${isZh ? "永久删除账户" : "Delete Account"}</button>
      </div>
    </div>`;
}

export function renderDashboardPage(
  options: {
    userEmail: string;
    userName: string | null;
    publicOrigin: string;
    csrfToken: string;
    devices: MachineInfo[];
    settings: UserSettingsPublic;
    pendingApprovals?: PendingApprovalPublic[];
    sessionRules?: SessionAllowRulePublic[];
    activeTab?: DashboardTab;
  } & PageLocaleOptions,
): string {
  const locale = options.locale ?? "en";
  const isZh = locale === "zh";
  const activeTab: DashboardTab = options.activeTab ?? "devices";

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

  const nav = renderDashboardNav({
    activeTab,
    deviceCount: options.devices.length,
    locale,
  });

  let pageTitle: string;
  let contentHtml: string;
  if (activeTab === "approvals") {
    pageTitle = isZh ? "人工审批" : "Approvals";
    contentHtml = renderDashboardApprovalsSection({
      pendingApprovals: options.pendingApprovals ?? [],
      sessionRules: options.sessionRules ?? [],
      locale,
    });
  } else if (activeTab === "guide") {
    pageTitle = isZh ? "使用教程" : "Setup Guide";
    contentHtml = renderDashboardGuideSection({
      publicOrigin: options.publicOrigin,
      locale,
    });
  } else if (activeTab === "settings") {
    pageTitle = isZh ? "个人配置" : "Settings";
    contentHtml = renderDashboardSettingsSection({
      userEmail: options.userEmail,
      userName: options.userName,
      settings: options.settings,
      sessionRules: options.sessionRules ?? [],
      locale,
    });
  } else {
    pageTitle = isZh ? "设备管理" : "Devices";
    contentHtml = renderDashboardDevicesSection({
      publicOrigin: options.publicOrigin,
      devices: options.devices,
      settings: options.settings,
      locale,
    });
  }

  return layout(
    pageTitle,
    `<div class="container">
      ${header}
      ${nav}
      ${contentHtml}
      ${renderSiteFooter(locale)}
    </div>`,
    {
      locale,
      extraHead: `<meta name="csrf-token" content="${escapeHtml(options.csrfToken)}" />`,
      extraScripts: `<script src="/assets/dashboard.js" defer></script>`,
    },
  );
}
