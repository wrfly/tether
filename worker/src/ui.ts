import type { AuditLogEntry, MachineInfo, UserSettingsPublic } from "./protocol";

export const GOOGLE_SITE_VERIFICATION_TOKEN =
  "ZKQyHAkrF_0ZcPeu7XbfVpUAxxFo9QcTbVHdE-lSDxA";
export const CONTACT_EMAIL = "root@kfd.me";

export const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" fill="none">
  <rect width="64" height="64" rx="14" fill="#141821" stroke="#4f8cff" stroke-width="3"/>
  <circle cx="20" cy="32" r="7" fill="#4f8cff"/>
  <circle cx="44" cy="32" r="7" fill="#22c55e"/>
  <line x1="27" y1="32" x2="37" y2="32" stroke="#e6eaf2" stroke-width="4" stroke-linecap="round"/>
</svg>`;

export function logoSvgResponse(): Response {
  return new Response(LOGO_SVG, {
    status: 200,
    headers: {
      "Content-Type": "image/svg+xml; charset=utf-8",
      "Cache-Control": "public, max-age=86400",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin",
    },
  });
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

export const DASHBOARD_SCRIPT = `(() => {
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
    else alert('Failed to set default device');
  }

  async function renameDevice(id, current) {
    const name = prompt('New machine name:', current);
    if (!name || !name.trim() || name.trim() === current) return;
    const res = await fetch('/api/devices/' + encodeURIComponent(id), {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
      body: JSON.stringify({ name: name.trim() })
    });
    if (res.ok) location.reload();
    else alert('Failed to rename device');
  }

  async function revokeDevice(id, name) {
    if (!confirm('Revoke machine "' + name + '"? Active connections will be disconnected immediately.')) return;
    const res = await fetch('/api/devices/' + encodeURIComponent(id), {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) location.reload();
    else alert('Failed to revoke device');
  }

  async function clearAuditLogs() {
    if (!confirm('Clear all recent audit logs?')) return;
    const res = await fetch('/api/audit', {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) location.reload();
    else alert('Failed to clear audit logs');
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
      badge.textContent = hasKey ? ('Configured (' + (hint || '...') + ')') : 'Not configured';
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
      reviewer_model: modelEl instanceof HTMLInputElement ? modelEl.value.trim() : 'gemini-2.5-flash-lite',
      reviewer_custom_rules: rulesEl instanceof HTMLTextAreaElement ? rulesEl.value : ''
    };
    const rawKey = keyEl instanceof HTMLInputElement ? keyEl.value.trim() : '';
    if (rawKey) {
      payload.reviewer_api_key = rawKey;
    }

    if (btn instanceof HTMLButtonElement) btn.disabled = true;
    showSettingsStatus('warn', 'Saving settings...');
    try {
      const res = await fetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showSettingsStatus('err', data.message || data.error || 'Failed to save settings');
        return;
      }
      if (keyEl instanceof HTMLInputElement) keyEl.value = '';
      if (data.settings) {
        updateApiKeyUi(Boolean(data.settings.has_api_key), data.settings.api_key_hint);
      }
      showSettingsStatus('ok', 'Settings saved. If you changed approval mode, reconnect or refresh Tether in Gemini.');
    } catch {
      showSettingsStatus('err', 'Network error while saving settings');
    } finally {
      if (btn instanceof HTMLButtonElement) btn.disabled = false;
    }
  }

  async function clearApiKey(btn) {
    if (!confirm('Remove your saved Gemini API key? AI auto-reviewer will fail closed until a new key is saved.')) return;
    if (btn instanceof HTMLButtonElement) btn.disabled = true;
    showSettingsStatus('warn', 'Clearing API key...');
    try {
      const res = await fetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify({ clear_api_key: true })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showSettingsStatus('err', data.message || data.error || 'Failed to clear API key');
        return;
      }
      const keyEl = document.getElementById('setting-api-key');
      if (keyEl instanceof HTMLInputElement) keyEl.value = '';
      updateApiKeyUi(false, null);
      showSettingsStatus('ok', 'Saved Gemini API key cleared.');
    } catch {
      showSettingsStatus('err', 'Network error while clearing API key');
    } finally {
      if (btn instanceof HTMLButtonElement) btn.disabled = false;
    }
  }

  async function testReviewer(btn) {
    const keyEl = document.getElementById('setting-api-key');
    const modelEl = document.getElementById('setting-reviewer-model');
    const rulesEl = document.getElementById('setting-custom-rules');

    const payload = {
      reviewer_model: modelEl instanceof HTMLInputElement ? modelEl.value.trim() : 'gemini-2.5-flash-lite',
      reviewer_custom_rules: rulesEl instanceof HTMLTextAreaElement ? rulesEl.value : ''
    };
    const rawKey = keyEl instanceof HTMLInputElement ? keyEl.value.trim() : '';
    if (rawKey) {
      payload.reviewer_api_key = rawKey;
    }

    if (btn instanceof HTMLButtonElement) btn.disabled = true;
    showSettingsStatus('warn', 'Testing Gemini reviewer with harmless sample (echo hello)...');
    try {
      const res = await fetch('/api/settings/test-reviewer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showSettingsStatus('err', data.message || data.error || 'Reviewer test failed');
        return;
      }
      showSettingsStatus(
        'ok',
        'Reviewer OK (' + data.model + ', ' + data.duration_ms + 'ms): decision=' + data.decision + ', risk=' + data.risk + ' — ' + data.reason
      );
    } catch {
      showSettingsStatus('err', 'Network error while testing reviewer');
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
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container { max-width: 960px; margin: 0 auto; padding: 32px 20px; }
.narrow { max-width: 480px; margin: 48px auto; padding: 0 20px; }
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
}
.btn:hover { background: #262f42; }
.btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn-primary:hover { background: var(--accent-hover); }
.btn-danger { background: transparent; border-color: var(--danger); color: var(--danger); }
.btn-danger:hover { background: var(--danger); color: #fff; }
.btn-sm { padding: 5px 10px; font-size: 0.82rem; }
.btn-block { display: block; width: 100%; margin-bottom: 10px; }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.between { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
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
.brand { display: flex; align-items: center; gap: 10px; text-decoration: none; color: var(--text); }
.brand img { width: 32px; height: 32px; border-radius: 8px; }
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

function layout(title: string, body: string, extraHead = ""): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" type="image/svg+xml" href="/assets/logo.svg" />${extraHead ? `\n  ${extraHead}` : ""}
  <title>${escapeHtml(title)} — Tether</title>
  <style>${BASE_CSS}</style>
</head>
<body>
${body}
</body>
</html>`;
}

function renderSiteFooter(): string {
  return `<footer class="footer">
    <span>&copy; ${new Date().getUTCFullYear()} Tether &middot; Contact: <a href="mailto:${CONTACT_EMAIL}">${CONTACT_EMAIL}</a></span>
    <div class="row">
      <a href="/">Home</a>
      <a href="/privacy">Privacy Policy</a>
      <a href="/terms">Terms of Service</a>
    </div>
  </footer>`;
}

export function renderLandingPage(options: {
  publicOrigin: string;
}): string {
  const origin = escapeHtml(options.publicOrigin);
  return layout(
    "Connect Local Dev Machines to Gemini over MCP",
    `<div class="container">
      <div class="between" style="margin-bottom: 28px;">
        <a class="brand" href="/">
          <img src="/assets/logo.svg" alt="Tether logo" width="32" height="32" />
          <strong style="font-size: 1.15rem;">Tether</strong>
        </a>
        <div class="row">
          <a class="btn btn-sm" href="/privacy">Privacy Policy</a>
          <a class="btn btn-sm" href="/terms">Terms</a>
          <a class="btn btn-primary btn-sm" href="/login">Sign in / Open Console</a>
        </div>
      </div>

      <div class="card">
        <h1 style="font-size: 1.85rem; margin-bottom: 10px;">Securely Connect Your Local Machines to Gemini</h1>
        <p style="font-size: 1.02rem; max-width: 720px;">
          Tether is a multi-tenant Model Context Protocol (MCP) gateway that bridges Gemini and MCP clients
          to your own development machines without opening inbound firewall ports or uploading your codebase to the cloud.
        </p>
        <div class="row" style="margin-top: 18px;">
          <a class="btn btn-primary" href="/login">Sign in / Open Console</a>
          <a class="btn" href="/privacy">Read Privacy Policy</a>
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

      ${renderSiteFooter()}
    </div>`,
    `<meta name="google-site-verification" content="${GOOGLE_SITE_VERIFICATION_TOKEN}" />`,
  );
}

export function renderPrivacyPage(options: { publicOrigin: string }): string {
  const origin = escapeHtml(options.publicOrigin);
  return layout(
    "Privacy Policy",
    `<div class="container">
      <div class="between" style="margin-bottom: 20px;">
        <a class="brand" href="/">
          <img src="/assets/logo.svg" alt="Tether logo" width="32" height="32" />
          <strong style="font-size: 1.15rem;">Tether</strong>
        </a>
        <div class="row">
          <a class="btn btn-sm" href="/">Home</a>
          <a class="btn btn-sm" href="/terms">Terms of Service</a>
          <a class="btn btn-primary btn-sm" href="/login">Open Console</a>
        </div>
      </div>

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
          <a href="https://developers.google.com/terms/api-services-user-data-policy" rel="noopener noreferrer">Google API Services User Data Policy</a>,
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

      ${renderSiteFooter()}
    </div>`,
  );
}

export function renderTermsPage(options: { publicOrigin: string }): string {
  const origin = escapeHtml(options.publicOrigin);
  return layout(
    "Terms of Service",
    `<div class="container">
      <div class="between" style="margin-bottom: 20px;">
        <a class="brand" href="/">
          <img src="/assets/logo.svg" alt="Tether logo" width="32" height="32" />
          <strong style="font-size: 1.15rem;">Tether</strong>
        </a>
        <div class="row">
          <a class="btn btn-sm" href="/">Home</a>
          <a class="btn btn-sm" href="/privacy">Privacy Policy</a>
          <a class="btn btn-primary btn-sm" href="/login">Open Console</a>
        </div>
      </div>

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

      ${renderSiteFooter()}
    </div>`,
  );
}

export function renderErrorPage(title: string, message: string): string {
  return layout(
    title,
    `<div class="narrow"><div class="card">
      <h1>${escapeHtml(title)}</h1>
      <div class="alert alert-err">${escapeHtml(message)}</div>
      <a class="btn" href="/">Back to Tether</a>
    </div></div>`,
  );
}

export function renderSignInPage(options: {
  heading?: string;
  subtitle?: string;
  txnId?: string;
  next?: string;
  googleEnabled: boolean;
  githubEnabled: boolean;
  devMode: boolean;
  error?: string;
}): string {
  const qs = options.txnId
    ? `?txn=${encodeURIComponent(options.txnId)}`
    : options.next
      ? `?next=${encodeURIComponent(options.next)}`
      : "";

  const buttons: string[] = [];
  if (options.googleEnabled) {
    buttons.push(
      `<a class="btn btn-primary btn-block" href="/auth/google${escapeHtml(qs)}">Continue with Google</a>`,
    );
  }
  if (options.githubEnabled) {
    buttons.push(
      `<a class="btn btn-block" href="/auth/github${escapeHtml(qs)}">Continue with GitHub</a>`,
    );
  }
  if (!options.googleEnabled && !options.githubEnabled && !options.devMode) {
    buttons.push(
      `<div class="alert alert-warn">No upstream OAuth providers are configured on this gateway yet.</div>`,
    );
  }

  const devSection = options.devMode
    ? `<div class="divider"></div>
       <div class="alert alert-warn"><strong>DEV_MODE enabled</strong> — Local development sign-in (never enabled in production).</div>
       <form method="POST" action="/auth/dev/login">
         ${options.txnId ? `<input type="hidden" name="txn_id" value="${escapeHtml(options.txnId)}" />` : ""}
         ${options.next ? `<input type="hidden" name="next" value="${escapeHtml(options.next)}" />` : ""}
         <label for="dev-email">Dev Email</label>
         <input id="dev-email" type="email" name="email" value="dev@tether.local" required />
         <label for="dev-name">Display Name</label>
         <input id="dev-name" type="text" name="name" value="Local Developer" />
         <button class="btn btn-primary btn-block" type="submit">Local Dev Sign-In</button>
       </form>`
    : "";

  return layout(
    options.heading ?? "Sign in",
    `<div class="narrow"><div class="card">
      <h1>${escapeHtml(options.heading ?? "Sign in to Tether")}</h1>
      <p>${escapeHtml(options.subtitle ?? "Connect your local development machines to Gemini over MCP.")}</p>
      ${options.error ? `<div class="alert alert-err">${escapeHtml(options.error)}</div>` : ""}
      ${buttons.join("\n")}
      ${devSection}
    </div></div>`,
  );
}

export function renderConsentPage(options: {
  clientName: string;
  clientDomain?: string;
  redirectHost: string;
  redirectIsLoopback: boolean;
  scopes: string[];
  userEmail: string;
  txnId: string;
  csrfToken: string;
}): string {
  const scopeList =
    options.scopes.length > 0
      ? options.scopes.map((s) => `<li><code>${escapeHtml(s)}</code></li>`).join("")
      : `<li><code>mcp:tools</code></li>`;

  const loopbackWarning = options.redirectIsLoopback
    ? `<div class="alert alert-warn">This client redirects to a local loopback address (<code>${escapeHtml(options.redirectHost)}</code>). Make sure you initiated this request yourself.</div>`
    : "";

  return layout(
    "Authorize MCP Client",
    `<div class="narrow"><div class="card">
      <h1>Authorize Access</h1>
      <p>Signed in as <strong>${escapeHtml(options.userEmail)}</strong>.</p>
      <p><strong>${escapeHtml(options.clientName)}</strong>${
        options.clientDomain ? ` (<code>${escapeHtml(options.clientDomain)}</code>)` : ""
      } is requesting access to your Tether MCP gateway.</p>
      <p class="muted">Redirect destination: <code>${escapeHtml(options.redirectHost)}</code></p>
      ${loopbackWarning}
      <h3>Requested permissions</h3>
      <ul>${scopeList}</ul>
      <div class="divider"></div>
      <form method="POST" action="/authorize">
        <input type="hidden" name="txn_id" value="${escapeHtml(options.txnId)}" />
        <input type="hidden" name="csrf_token" value="${escapeHtml(options.csrfToken)}" />
        <div class="row">
          <button class="btn btn-primary" type="submit" name="decision" value="approve">Approve</button>
          <button class="btn btn-danger" type="submit" name="decision" value="deny">Deny</button>
        </div>
      </form>
    </div></div>`,
  );
}

export function renderDeviceEntryPage(options: {
  userEmail: string;
  error?: string;
}): string {
  return layout(
    "Link a Machine",
    `<div class="narrow"><div class="card">
      <h1>Link a Local Machine</h1>
      <p>Signed in as <strong>${escapeHtml(options.userEmail)}</strong>. Enter the 8-character code displayed by <code>tether login</code>.</p>
      ${options.error ? `<div class="alert alert-err">${escapeHtml(options.error)}</div>` : ""}
      <form method="GET" action="/device">
        <label for="code">Device Code</label>
        <input id="code" type="text" name="code" placeholder="ABCD-EFGH" autocomplete="off" required />
        <button class="btn btn-primary btn-block" type="submit">Continue</button>
      </form>
    </div></div>`,
  );
}

export function renderDeviceApprovalPage(options: {
  userEmail: string;
  userCode: string;
  deviceName: string;
  os: string | null;
  arch: string | null;
  agentVersion: string | null;
  csrfToken: string;
}): string {
  const metaParts = [
    options.os && options.arch ? `${options.os}/${options.arch}` : options.os || options.arch,
    options.agentVersion ? `agent v${options.agentVersion}` : null,
  ].filter(Boolean);

  return layout(
    "Approve Machine",
    `<div class="narrow"><div class="card">
      <h1>Approve Local Machine</h1>
      <p>Signed in as <strong>${escapeHtml(options.userEmail)}</strong>.</p>
      <code class="code-big">${escapeHtml(options.userCode)}</code>
      ${
        metaParts.length > 0
          ? `<p class="muted">Environment: <code>${escapeHtml(metaParts.join(" · "))}</code></p>`
          : ""
      }
      <form method="POST" action="/device">
        <input type="hidden" name="user_code" value="${escapeHtml(options.userCode)}" />
        <input type="hidden" name="csrf_token" value="${escapeHtml(options.csrfToken)}" />
        <label for="device-name">Machine Name</label>
        <input id="device-name" type="text" name="device_name" value="${escapeHtml(options.deviceName)}" maxlength="64" required />
        <div class="row">
          <button class="btn btn-primary" type="submit" name="decision" value="approve">Approve Machine</button>
          <button class="btn btn-danger" type="submit" name="decision" value="deny">Deny</button>
        </div>
      </form>
    </div></div>`,
  );
}

export function renderDeviceResultPage(options: {
  approved: boolean;
  deviceName: string;
}): string {
  return layout(
    options.approved ? "Machine Approved" : "Request Denied",
    `<div class="narrow"><div class="card">
      <h1>${options.approved ? "Machine Approved" : "Authorization Denied"}</h1>
      <div class="alert ${options.approved ? "alert-ok" : "alert-warn"}">
        ${
          options.approved
            ? `Machine <strong>${escapeHtml(options.deviceName)}</strong> has been linked. Return to your terminal — <code>tether login</code> will finish automatically.`
            : `The login request for <strong>${escapeHtml(options.deviceName)}</strong> was denied.`
        }
      </div>
      <a class="btn btn-primary" href="/dashboard">Open Device Console</a>
    </div></div>`,
  );
}

export function renderDashboardPage(options: {
  userEmail: string;
  userName: string | null;
  publicOrigin: string;
  csrfToken: string;
  devices: MachineInfo[];
  audits: AuditLogEntry[];
  settings: UserSettingsPublic;
}): string {
  const deviceRows =
    options.devices.length === 0
      ? `<tr><td colspan="5" class="muted">No machines linked yet. Run <code>tether login --gateway ${escapeHtml(options.publicOrigin)}</code> on your machine.</td></tr>`
      : options.devices
          .map((d) => {
            const statusBadge = d.online
              ? `<span class="badge badge-ok">Online</span>`
              : `<span class="badge badge-off">Offline</span>`;
            const defaultBadge = d.is_default
              ? ` <span class="badge badge-accent">Default</span>`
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
                      ? `<button type="button" class="btn btn-sm" data-action="set-default" data-device-id="${escapeHtml(d.device_id)}">Set Default</button>`
                      : ""
                  }
                  <button type="button" class="btn btn-sm" data-action="rename" data-device-id="${escapeHtml(d.device_id)}" data-device-name="${escapeHtml(d.name)}">Rename</button>
                  <button type="button" class="btn btn-sm btn-danger" data-action="revoke" data-device-id="${escapeHtml(d.device_id)}" data-device-name="${escapeHtml(d.name)}">Revoke</button>
                </div>
              </td>
            </tr>`;
          })
          .join("\n");

  const auditRows =
    options.audits.length === 0
      ? `<tr><td colspan="6" class="muted">No tool invocations recorded yet.</td></tr>`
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
              <td>${a.truncated ? "Yes" : "No"}</td>
            </tr>`;
          })
          .join("\n");

  return layout(
    "Device Console",
    `<div class="container">
      <div class="between" style="margin-bottom: 20px;">
        <div>
          <h1 style="margin-bottom: 2px;">Tether Console</h1>
          <span class="muted">${escapeHtml(options.userName ? `${options.userName} (${options.userEmail})` : options.userEmail)}</span>
        </div>
        <div class="row">
          <a class="btn btn-sm" href="/device">Link Machine</a>
          <form method="POST" action="/auth/logout" style="margin:0;">
            <input type="hidden" name="csrf_token" value="${escapeHtml(options.csrfToken)}" />
            <button class="btn btn-sm" type="submit">Sign Out</button>
          </form>
        </div>
      </div>

      <div class="card">
        <h2>Connect Gemini &amp; Local CLI</h2>
        <p>MCP Endpoint: <code>${escapeHtml(options.publicOrigin)}/mcp</code></p>
        <p style="margin-bottom:0;">Link a machine: <code>tether login --gateway ${escapeHtml(options.publicOrigin)}</code></p>
      </div>

      <div class="card">
        <div class="between" style="margin-bottom: 10px;">
          <h2 style="margin-bottom: 0;">Approval &amp; AI Auto-Reviewer</h2>
          <span id="api-key-status" class="badge ${options.settings.has_api_key ? "badge-ok" : "badge-off"}">${
            options.settings.has_api_key
              ? `Configured (${escapeHtml(options.settings.api_key_hint ?? "...")})`
              : "Not configured"
          }</span>
        </div>
        <p class="muted">Control MCP tool confirmation hints and optionally gate mutating/shell calls (<code>write</code>, <code>edit</code>, <code>bash</code>) with your own Gemini API key (fail-closed, AES-256-GCM encrypted at rest).</p>

        <div id="settings-status" class="alert" hidden></div>

        <label for="setting-approval-mode">MCP Approval Mode</label>
        <select id="setting-approval-mode" name="approval_mode">
          <option value="strict"${options.settings.approval_mode === "strict" ? " selected" : ""}>Strict (Default) — write, edit, bash marked destructive</option>
          <option value="balanced"${options.settings.approval_mode === "balanced" ? " selected" : ""}>Balanced — only bash marked destructive (write/edit non-destructive)</option>
          <option value="auto"${options.settings.approval_mode === "auto" ? " selected" : ""}>Auto — all 8 tools marked read-only/non-destructive to reduce Gemini prompts</option>
        </select>
        <p class="hint">Tip: After changing approval mode, refresh or reconnect the Tether MCP connection in Gemini so updated tool annotations take effect.</p>

        <label class="checkbox-row" for="setting-reviewer-enabled">
          <input id="setting-reviewer-enabled" type="checkbox"${options.settings.reviewer_enabled ? " checked" : ""} />
          <span><strong>Enable AI Auto-Reviewer</strong> — Intercept <code>write</code>, <code>edit</code>, and <code>bash</code> via Gemini before forwarding to local agents (read-only tools bypass review; fail-closed on missing key or errors).</span>
        </label>

        <label for="setting-api-key">Gemini API Key (BYOK — never displayed after saving)</label>
        <div class="row" style="align-items: stretch; margin-bottom: 14px;">
          <input id="setting-api-key" type="password" autocomplete="off" style="flex: 1; margin-bottom: 0;" placeholder="${
            options.settings.has_api_key
              ? "Leave blank to keep existing encrypted key, or enter a new key"
              : "Paste your Gemini API key (AIza...)"
          }" />
          <button type="button" class="btn btn-danger" data-action="clear-api-key"${options.settings.has_api_key ? "" : " hidden"}>Clear Key</button>
        </div>

        <label for="setting-reviewer-model">Reviewer Model</label>
        <input id="setting-reviewer-model" type="text" value="${escapeHtml(options.settings.reviewer_model)}" placeholder="gemini-2.5-flash-lite" maxlength="80" />

        <label for="setting-custom-rules">Custom Review Rules (Optional, max 1000 characters)</label>
        <textarea id="setting-custom-rules" maxlength="1000" placeholder="Optional allow/deny preferences, e.g. Allow npm test and go test; deny modifying production deploy scripts.">${escapeHtml(options.settings.reviewer_custom_rules)}</textarea>

        <div class="row">
          <button type="button" class="btn btn-primary" data-action="save-settings">Save Settings</button>
          <button type="button" class="btn" data-action="test-reviewer">Test Reviewer</button>
        </div>
      </div>

      <div class="card">
        <div class="between">
          <h2>Machines (${options.devices.length})</h2>
        </div>
        <table>
          <thead>
            <tr><th>Machine</th><th>Status</th><th>Platform</th><th>Root Dir</th><th>Actions</th></tr>
          </thead>
          <tbody>${deviceRows}</tbody>
        </table>
      </div>

      <div class="card">
        <div class="between" style="margin-bottom: 8px;">
          <h2 style="margin-bottom: 0;">Recent Audit Log (Metadata Only)</h2>
          ${
            options.audits.length > 0
              ? `<button type="button" class="btn btn-sm btn-danger" data-action="clear-audit">Clear</button>`
              : ""
          }
        </div>
        <p class="muted">Showing up to 10 most recent tool calls (max 50 retained). Zero file contents, paths, or command outputs are persisted on the gateway.</p>
        <table>
          <thead>
            <tr><th>Time (UTC)</th><th>Machine</th><th>Tool</th><th>Status</th><th>Duration</th><th>Truncated</th></tr>
          </thead>
          <tbody>${auditRows}</tbody>
        </table>
      </div>
      ${renderSiteFooter()}
    </div>
    <script src="/assets/dashboard.js" defer></script>`,
    `<meta name="csrf-token" content="${escapeHtml(options.csrfToken)}" />`,
  );
}
