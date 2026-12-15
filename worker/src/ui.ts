import type { AuditLogEntry, MachineInfo } from "./protocol";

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

  document.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target.closest('button[data-action]') : null;
    if (!target) return;
    const action = target.getAttribute('data-action');
    if (action === 'clear-audit') {
      void clearAuditLogs();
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
input[type="text"], input[type="email"] {
  width: 100%;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: #0d1017;
  color: var(--text);
  font-size: 0.95rem;
  margin-bottom: 14px;
}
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
  <meta name="viewport" content="width=device-width, initial-scale=1" />${extraHead ? `\n  ${extraHead}` : ""}
  <title>${escapeHtml(title)} — Tether</title>
  <style>${BASE_CSS}</style>
</head>
<body>
${body}
</body>
</html>`;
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
        <h2>Connect Gemini & Local CLI</h2>
        <p>MCP Endpoint: <code>${escapeHtml(options.publicOrigin)}/mcp</code></p>
        <p style="margin-bottom:0;">Link a machine: <code>tether login --gateway ${escapeHtml(options.publicOrigin)}</code></p>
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
    </div>
    <script src="/assets/dashboard.js" defer></script>`,
    `<meta name="csrf-token" content="${escapeHtml(options.csrfToken)}" />`,
  );
}
