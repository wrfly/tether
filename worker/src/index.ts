import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { handleAgentConnect } from "./agent-connect";
import {
  handleAuthorizeConsentGet,
  handleAuthorizeGet,
  handleAuthorizePost,
  handleDevLogin,
  handleLoginPage,
  handleLogout,
  handleUpstreamCallback,
  handleUpstreamLoginStart,
} from "./auth";
import {
  handleAccountDelete,
  handleAccountExportGet,
  handleApprovalDecisionPost,
  handleApprovalDetailGet,
  handleDashboardGet,
  handleDeviceCodePost,
  handleDeviceDecisionPost,
  handleDeviceDelete,
  handleDevicePageGet,
  handleDevicePatch,
  handleDevicesListGet,
  handleDeviceTokenPost,
  handleHomeGet,
  handlePrivacyGet,
  handleReleasesGet,
  handleSessionRuleDelete,
  handleSessionRulesClear,
  handleSettingsGet,
  handleSettingsPut,
  handleSettingsTestReviewerPost,
  handleTermsGet,
} from "./device-api";
import { getPublicOrigin, isLoopbackHostname, logEvent, type TetherEnv } from "./env";
import { installScriptResponse } from "./install-script";
import { mcpApiHandler } from "./mcp";
import {
  appleTouchIconResponse,
  faviconIcoResponse,
  logoJpgResponse,
  logoPngResponse,
} from "./logo-asset";
import { MCP_TOOLS, PROTOCOL_VERSION } from "./protocol";
import { dashboardScriptResponse, siteScriptResponse } from "./ui";

export { UserHubDO } from "./user-hub";
export type {
  InvokeToolParams,
  InvokeToolResult,
  MachineSocketAttachment,
  ReviewerRuntimeConfig,
  UpdateUserSettingsInput,
  UpsertMachineInput,
} from "./user-hub";

function matchStaticAsset(pathname: string, method: string): Response | null {
  const isReadMethod = method === "GET" || method === "HEAD";

  if (pathname === "/favicon.ico") {
    return isReadMethod
      ? faviconIcoResponse(method)
      : new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  if (pathname === "/assets/logo.png") {
    return isReadMethod
      ? logoPngResponse(method)
      : new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  if (
    pathname === "/apple-touch-icon.png" ||
    pathname === "/apple-touch-icon-precomposed.png"
  ) {
    return isReadMethod
      ? appleTouchIconResponse(method)
      : new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  if (pathname === "/assets/logo.jpg") {
    return isReadMethod
      ? logoJpgResponse(method)
      : new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  if (pathname === "/assets/site.js") {
    return isReadMethod
      ? siteScriptResponse(method)
      : new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  if (pathname === "/assets/dashboard.js") {
    return isReadMethod
      ? dashboardScriptResponse(method)
      : new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  if (pathname === "/install.sh") {
    return isReadMethod
      ? installScriptResponse(method)
      : new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  return null;
}

const controlPlaneHandler: ExportedHandler<TetherEnv> & {
  fetch: NonNullable<ExportedHandler<TetherEnv>["fetch"]>;
} = {
  async fetch(request: Request, env: TetherEnv, _ctx: ExecutionContext): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;
      const method = request.method;

      // Health liveness endpoint
      if (pathname === "/health" && method === "GET") {
        return Response.json({
          ok: true,
          service: "tether-gateway",
          protocol_version: PROTOCOL_VERSION,
          tools_count: MCP_TOOLS.length,
        });
      }

      // Agent outbound WSS entry point
      if (pathname === "/agent/connect" && method === "GET") {
        return handleAgentConnect(request, env);
      }

      // OAuth 2.1 authorization & consent routes
      if (pathname === "/authorize") {
        if (method === "GET") return handleAuthorizeGet(request, env);
        if (method === "POST") return handleAuthorizePost(request, env);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "GET, POST" },
        });
      }

      if (pathname === "/authorize/consent" && method === "GET") {
        return handleAuthorizeConsentGet(request, env);
      }

      // Standalone login & upstream Google / GitHub OAuth routes
      if (pathname === "/login" && method === "GET") {
        return handleLoginPage(request, env);
      }

      if ((pathname === "/auth/google" || pathname === "/oauth/login/google") && method === "GET") {
        return handleUpstreamLoginStart(request, env, "google");
      }

      if ((pathname === "/auth/github" || pathname === "/oauth/login/github") && method === "GET") {
        return handleUpstreamLoginStart(request, env, "github");
      }

      if (
        (pathname === "/oauth/callback/google" || pathname === "/auth/google/callback") &&
        method === "GET"
      ) {
        return handleUpstreamCallback(request, env, "google");
      }

      if (
        (pathname === "/oauth/callback/github" || pathname === "/auth/github/callback") &&
        method === "GET"
      ) {
        return handleUpstreamCallback(request, env, "github");
      }

      if (pathname === "/auth/dev/login") {
        return handleDevLogin(request, env);
      }

      if (pathname === "/auth/logout" && method === "POST") {
        return handleLogout(request, env);
      }

      // CLI Device Flow endpoints
      if (pathname === "/api/device/code" && method === "POST") {
        return handleDeviceCodePost(request, env);
      }

      if (pathname === "/api/device/token" && method === "POST") {
        return handleDeviceTokenPost(request, env);
      }

      if (pathname === "/device") {
        if (method === "GET") return handleDevicePageGet(request, env);
        if (method === "POST") return handleDeviceDecisionPost(request, env);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "GET, POST" },
        });
      }

      if (pathname === "/device/decision" && method === "POST") {
        return handleDeviceDecisionPost(request, env);
      }

      // Same-origin static assets & brand icons (GET + HEAD; no inline scripts allowed by CSP)
      const staticAsset = matchStaticAsset(pathname, method);
      if (staticAsset) {
        return staticAsset;
      }

      // Public landing, downloads & legal/compliance pages (unauthenticated 200 OK)
      if (pathname === "/" && method === "GET") {
        return handleHomeGet(request, env);
      }

      if ((pathname === "/releases" || pathname === "/releases/") && method === "GET") {
        return handleReleasesGet(request, env);
      }

      if (pathname === "/privacy" && method === "GET") {
        return handlePrivacyGet(request, env);
      }

      if (pathname === "/terms" && method === "GET") {
        return handleTermsGet(request, env);
      }

      // Web Device Management Console (multi-page), Out-of-Band Approvals & authenticated APIs
      if ((pathname === "/dashboard" || pathname === "/dashboard/") && method === "GET") {
        return handleDashboardGet(request, env, "devices");
      }

      if ((pathname === "/dashboard/guide" || pathname === "/dashboard/guide/") && method === "GET") {
        return handleDashboardGet(request, env, "guide");
      }

      if (
        (pathname === "/dashboard/settings" || pathname === "/dashboard/settings/") &&
        method === "GET"
      ) {
        return handleDashboardGet(request, env, "settings");
      }

      if ((pathname === "/approvals" || pathname === "/approvals/") && method === "GET") {
        return handleDashboardGet(request, env, "approvals");
      }

      if (pathname.startsWith("/approvals/")) {
        let approvalId = "";
        try {
          approvalId = decodeURIComponent(pathname.slice("/approvals/".length)).trim();
        } catch {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        if (!approvalId || approvalId.includes("/")) {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        if (method === "GET") return handleApprovalDetailGet(request, env, approvalId);
        if (method === "POST") return handleApprovalDecisionPost(request, env, approvalId);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "GET, POST" },
        });
      }

      if (pathname === "/api/session-rules") {
        if (method === "DELETE") return handleSessionRulesClear(request, env);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "DELETE" },
        });
      }

      if (pathname.startsWith("/api/session-rules/")) {
        let ruleId = "";
        try {
          ruleId = decodeURIComponent(pathname.slice("/api/session-rules/".length)).trim();
        } catch {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        if (!ruleId || ruleId.includes("/")) {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        if (method === "DELETE") return handleSessionRuleDelete(request, env, ruleId);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "DELETE" },
        });
      }

      if (pathname === "/api/account/export") {
        if (method === "GET") return handleAccountExportGet(request, env);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "GET" },
        });
      }

      if (pathname === "/api/account") {
        if (method === "DELETE") return handleAccountDelete(request, env);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "DELETE" },
        });
      }

      if (pathname === "/api/settings") {
        if (method === "GET") return handleSettingsGet(request, env);
        if (method === "PUT") return handleSettingsPut(request, env);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "GET, PUT" },
        });
      }

      if (pathname === "/api/settings/test-reviewer") {
        if (method === "POST") return handleSettingsTestReviewerPost(request, env);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "POST" },
        });
      }

      if (pathname === "/api/devices" && method === "GET") {
        return handleDevicesListGet(request, env);
      }

      if (pathname.startsWith("/api/devices/")) {
        let deviceId = "";
        try {
          deviceId = decodeURIComponent(pathname.slice("/api/devices/".length)).trim();
        } catch {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        if (!deviceId || deviceId.includes("/")) {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        if (method === "PATCH") return handleDevicePatch(request, env, deviceId);
        if (method === "DELETE") return handleDeviceDelete(request, env, deviceId);
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "PATCH, DELETE" },
        });
      }

      return Response.json({ error: "not_found" }, { status: 404 });
    } catch (error) {
      logEvent("error", "unhandled_worker_error", {
        error: error instanceof Error ? error.message : String(error),
      });
      return Response.json({ error: "internal_error" }, { status: 500 });
    }
  },
};

function createOAuthProvider(publicOrigin: string): OAuthProvider<TetherEnv> {
  return new OAuthProvider<TetherEnv>({
    apiRoute: "/mcp",
    apiHandler: mcpApiHandler,
    defaultHandler: controlPlaneHandler,
    authorizeEndpoint: "/authorize",
    tokenEndpoint: "/oauth/token",
    clientRegistrationEndpoint: "/oauth/register",
    scopesSupported: ["mcp:tools"],
    requiredScopes: ["mcp:tools"],
    resourceMetadata: {
      resource: `${publicOrigin}/mcp`,
      resource_name: "Tether MCP Gateway",
    },
    accessTokenTTL: 3600,
    refreshTokenTTL: 2_592_000,
    refreshTokenIdleTTL: 2_592_000,
    onError: ({ status, code, internal }) => {
      logEvent("warn", "oauth_provider_error", {
        status,
        code,
        category: internal.category,
        reason: internal.reason,
      });
    },
  });
}

function withMcpCorsHeaders(response: Response, request: Request): Response {
  const origin = request.headers.get("Origin");
  if (!origin) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.set("Access-Control-Allow-Origin", origin);
  headers.set("Access-Control-Allow-Methods", "POST, DELETE, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type, *");
  headers.set("Access-Control-Max-Age", "86400");
  const existingVary = headers.get("Vary");
  headers.set("Vary", existingVary ? `${existingVary}, Origin` : "Origin");
  headers.set("Access-Control-Expose-Headers", "Allow, WWW-Authenticate, Retry-After");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request: Request, env: TetherEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    // Health liveness endpoint works even on internal/plaintext probes before OAuthProvider.
    if (url.pathname === "/health" && request.method === "GET") {
      return Response.json({
        ok: true,
        service: "tether-gateway",
        protocol_version: PROTOCOL_VERSION,
        tools_count: MCP_TOOLS.length,
      });
    }

    // Enforce HTTPS on non-loopback hosts before OAuthProvider or cookie/token handling.
    if (url.protocol === "http:" && !isLoopbackHostname(url.hostname)) {
      if (
        (request.method === "GET" || request.method === "HEAD") &&
        request.headers.get("Upgrade")?.toLowerCase() !== "websocket" &&
        !url.pathname.startsWith("/api/") &&
        url.pathname !== "/mcp" &&
        url.pathname !== "/agent/connect"
      ) {
        const httpsUrl = new URL(request.url);
        httpsUrl.protocol = "https:";
        return Response.redirect(httpsUrl.toString(), 301);
      }
      return Response.json(
        {
          error: "https_required",
          message: "Plaintext HTTP is not allowed for non-loopback hosts; use HTTPS.",
        },
        { status: 400, headers: { "Cache-Control": "no-store" } },
      );
    }

    // Serve public static assets & icons directly before OAuthProvider (supports GET & HEAD).
    const staticAsset = matchStaticAsset(url.pathname, request.method);
    if (staticAsset) {
      return staticAsset;
    }

    // MCP Streamable HTTP method enforcement before OAuthProvider auth check:
    // GET /mcp -> 405 (stateless JSON responses over POST /mcp), DELETE /mcp -> 204.
    if (url.pathname === "/mcp") {
      if (request.method === "GET") {
        return withMcpCorsHeaders(
          new Response("Method Not Allowed", {
            status: 405,
            headers: { Allow: "POST, DELETE" },
          }),
          request,
        );
      }
      if (request.method === "DELETE") {
        return withMcpCorsHeaders(new Response(null, { status: 204 }), request);
      }
    }

    const publicOrigin = getPublicOrigin(request, env);
    const oauthProvider = createOAuthProvider(publicOrigin);

    // Serve RFC 9728 Protected Resource Metadata at both root and path-specific locations:
    //   GET /.well-known/oauth-protected-resource
    //   GET /.well-known/oauth-protected-resource/mcp
    if (
      url.pathname === "/.well-known/oauth-protected-resource" &&
      (request.method === "GET" || request.method === "HEAD" || request.method === "OPTIONS")
    ) {
      const rewrittenUrl = new URL(request.url);
      rewrittenUrl.pathname = "/.well-known/oauth-protected-resource/mcp";
      const rewrittenReq = new Request(rewrittenUrl.toString(), request);
      return oauthProvider.fetch(rewrittenReq, env, ctx);
    }

    return oauthProvider.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<TetherEnv>;
