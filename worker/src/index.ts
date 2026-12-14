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
  handleAuditGet,
  handleDashboardGet,
  handleDeviceCodePost,
  handleDeviceDecisionPost,
  handleDeviceDelete,
  handleDevicePageGet,
  handleDevicePatch,
  handleDevicesListGet,
  handleDeviceTokenPost,
} from "./device-api";
import { getPublicOrigin, logEvent, type TetherEnv } from "./env";
import { mcpApiHandler } from "./mcp";
import { MCP_TOOLS, PROTOCOL_VERSION } from "./protocol";

export { UserHubDO } from "./user-hub";
export type {
  InvokeToolParams,
  InvokeToolResult,
  MachineSocketAttachment,
  RecordAuditInput,
  UpsertMachineInput,
} from "./user-hub";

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

      // Web Device Management Console & authenticated APIs
      if ((pathname === "/" || pathname === "/dashboard") && method === "GET") {
        return handleDashboardGet(request, env);
      }

      if (pathname === "/api/devices" && method === "GET") {
        return handleDevicesListGet(request, env);
      }

      if (pathname.startsWith("/api/devices/")) {
        const deviceId = decodeURIComponent(pathname.slice("/api/devices/".length)).trim();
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

      if (pathname === "/api/audit" && method === "GET") {
        return handleAuditGet(request, env);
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

export default {
  async fetch(request: Request, env: TetherEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    // MCP Streamable HTTP method enforcement before OAuthProvider auth check:
    // GET /mcp -> 405 (stateless JSON responses over POST /mcp), DELETE /mcp -> 204.
    if (url.pathname === "/mcp") {
      if (request.method === "GET") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "POST, DELETE" },
        });
      }
      if (request.method === "DELETE") {
        return new Response(null, { status: 204 });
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
