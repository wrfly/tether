import { z } from "zod";
import { redactSecret } from "./crypto";
import { logEvent, type OAuthUserProps, type TetherEnv } from "./env";
import {
  ERROR_CODES,
  getMcpToolsForApprovalMode,
  isReviewedToolName,
  MAX_BASH_COMMAND_CHARS,
  MAX_BASH_MAX_RUNTIME_SEC,
  MAX_BASH_WAIT_SEC,
  MAX_TOOL_OUTPUT_BYTES,
  MAX_WRITE_CONTENT_BYTES,
  TOOL_NAMES,
  truncateToolOutput,
  type ToolName,
} from "./protocol";
import { reviewToolCall } from "./reviewer";
import type { ToolArgs } from "./user-hub";

const SUPPORTED_MCP_PROTOCOL_VERSIONS = new Set([
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);
const DEFAULT_MCP_PROTOCOL_VERSION = "2025-03-26";
const MAX_MCP_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB (accommodates 1 MiB write.content + JSON overhead)
export const MAX_MCP_BATCH_SIZE = 20;

const utf8Encoder = new TextEncoder();

const machineSchema = z.string().min(1).optional();
const reasonSchema = z.string().min(1);

const TOOL_ARG_SCHEMAS: Record<ToolName, z.ZodType<ToolArgs>> = {
  list_machines: z.object({}).strict(),
  read: z
    .object({
      path: z.string().min(1),
      offset: z.number().int().min(1).optional(),
      limit: z.number().int().min(1).max(2000).optional(),
      machine: machineSchema,
    })
    .strict(),
  glob: z
    .object({
      pattern: z.string().min(1),
      path: z.string().optional(),
      max_results: z.number().int().min(1).max(1000).optional(),
      machine: machineSchema,
    })
    .strict(),
  grep: z
    .object({
      pattern: z.string().min(1),
      path: z.string().optional(),
      glob: z.string().optional(),
      case_insensitive: z.boolean().optional(),
      literal: z.boolean().optional(),
      context_lines: z.number().int().min(0).max(10).optional(),
      max_matches: z.number().int().min(1).max(500).optional(),
      machine: machineSchema,
    })
    .strict(),
  bash_status: z
    .object({
      job_id: z.string().min(1),
      wait_sec: z.number().int().min(0).max(15).optional(),
      stdout_offset: z.number().int().min(0).optional(),
      stderr_offset: z.number().int().min(0).optional(),
      cancel: z.boolean().optional(),
      machine: machineSchema,
    })
    .strict(),
  write: z
    .object({
      path: z.string().min(1),
      content: z.string(),
      create_dirs: z.boolean().optional(),
      reason: reasonSchema,
      machine: machineSchema,
    })
    .strict(),
  edit: z
    .object({
      path: z.string().min(1),
      old_string: z.string().min(1),
      new_string: z.string(),
      replace_all: z.boolean().optional(),
      reason: reasonSchema,
      machine: machineSchema,
    })
    .strict(),
  bash: z
    .object({
      command: z.string().min(1).max(MAX_BASH_COMMAND_CHARS),
      cwd: z.string().optional(),
      wait_sec: z.number().int().min(1).max(MAX_BASH_WAIT_SEC).optional(),
      max_runtime_sec: z.number().int().min(1).max(MAX_BASH_MAX_RUNTIME_SEC).optional(),
      reason: reasonSchema,
      machine: machineSchema,
    })
    .strict(),
};

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: unknown;
}

interface JsonRpcSuccessResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result: unknown;
}

interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  error: {
    code: number;
    message: string;
    data?: unknown;
  };
}

type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
): JsonRpcErrorResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: { code, message },
  };
}

function rpcResult(
  id: string | number | null,
  result: unknown,
): JsonRpcSuccessResponse {
  return {
    jsonrpc: "2.0",
    id,
    result,
  };
}

function mcpToolError(code: string, message: string) {
  return {
    content: [{ type: "text" as const, text: `[${code}] ${message}` }],
    isError: true,
  };
}

function isToolName(value: string): value is ToolName {
  return (TOOL_NAMES as readonly string[]).includes(value);
}

async function handleSingleRpcMessage(
  raw: unknown,
  userId: string,
  env: TetherEnv,
): Promise<JsonRpcResponse | null> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return rpcError(null, -32600, "Invalid Request: expected JSON-RPC object");
  }

  const msg = raw as Partial<JsonRpcRequest>;
  const hasId = Object.prototype.hasOwnProperty.call(msg, "id");
  const id = hasId ? (msg.id ?? null) : null;

  if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string" || !msg.method) {
    return rpcError(id, -32600, "Invalid Request: jsonrpc='2.0' and string method are required");
  }

  // Notifications carry no `id` and receive no JSON-RPC response body.
  if (!hasId || msg.method === "notifications/initialized" || msg.method.startsWith("notifications/")) {
    return null;
  }

  switch (msg.method) {
    case "initialize": {
      const params =
        msg.params && typeof msg.params === "object"
          ? (msg.params as { protocolVersion?: unknown })
          : {};
      const requestedVersion =
        typeof params.protocolVersion === "string" ? params.protocolVersion : "";
      const protocolVersion = SUPPORTED_MCP_PROTOCOL_VERSIONS.has(requestedVersion)
        ? requestedVersion
        : DEFAULT_MCP_PROTOCOL_VERSION;

      return rpcResult(id, {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "tether-gateway",
          version: "0.1.0",
        },
      });
    }

    case "ping": {
      return rpcResult(id, {});
    }

    case "tools/list": {
      const hub = env.USER_HUB.getByName(userId);
      const settings = await hub.getSettings();
      return rpcResult(id, { tools: getMcpToolsForApprovalMode(settings.approval_mode) });
    }

    case "tools/call": {
      const params =
        msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
          ? (msg.params as { name?: unknown; arguments?: unknown })
          : null;

      if (!params || typeof params.name !== "string" || !params.name) {
        return rpcError(id, -32602, "Invalid params: 'name' string is required");
      }

      if (!isToolName(params.name)) {
        return rpcError(id, -32602, `Unknown tool: ${params.name}`);
      }

      const rawArgs = params.arguments === undefined ? {} : params.arguments;
      if (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs)) {
        return rpcResult(
          id,
          mcpToolError(ERROR_CODES.INVALID_ARGUMENT, "Tool arguments must be a JSON object"),
        );
      }

      const schema = TOOL_ARG_SCHEMAS[params.name];
      const parsed = schema.safeParse(rawArgs);
      if (!parsed.success) {
        const issueSummary = parsed.error.issues
          .slice(0, 3)
          .map((i) => (i.path.length > 0 ? `${i.path.join(".")}: ${i.message}` : i.message))
          .join("; ");
        return rpcResult(
          id,
          mcpToolError(ERROR_CODES.INVALID_ARGUMENT, `Invalid arguments: ${issueSummary}`),
        );
      }

      // Enforce 1 MiB write.content cap before forwarding over WSS.
      if (params.name === "write") {
        const content = parsed.data.content as string;
        if (utf8Encoder.encode(content).byteLength > MAX_WRITE_CONTENT_BYTES) {
          return rpcResult(
            id,
            mcpToolError(
              ERROR_CODES.PAYLOAD_TOO_LARGE,
              `write.content exceeds maximum allowed size of ${MAX_WRITE_CONTENT_BYTES} bytes (1 MiB)`,
            ),
          );
        }
      }

      const callId = crypto.randomUUID();
      const hub = env.USER_HUB.getByName(userId);

      // Independent AI Auto-Reviewer gate for mutating/exec tools (write, edit, bash).
      // Read-only tools (list_machines, read, glob, grep, bash_status) bypass review.
      if (isReviewedToolName(params.name)) {
        const reviewerCfg = await hub.getReviewerRuntimeConfig();
        if (reviewerCfg.reviewer_enabled) {
          if (!reviewerCfg.has_api_key || !reviewerCfg.api_key) {
            const msg = reviewerCfg.decrypt_error
              ? "AI auto-reviewer could not decrypt your stored Gemini API key. Please re-save your API key in the Tether console."
              : "AI auto-reviewer is enabled, but no Gemini API key is configured. Please configure your Gemini API key in the Tether console.";
            await hub.recordAudit({
              call_id: callId,
              device_id: null,
              machine_name: null,
              tool_name: params.name,
              status: "review_error",
              error_code: ERROR_CODES.REVIEW_ERROR,
              duration_ms: 0,
              truncated: false,
            });
            logEvent("warn", "ai_reviewer_blocked", {
              user_id: userId,
              call_id: callId,
              tool: params.name,
              status: "review_error",
              reason_code: reviewerCfg.decrypt_error ? "decrypt_error" : "missing_api_key",
            });
            return rpcResult(id, mcpToolError(ERROR_CODES.REVIEW_ERROR, msg));
          }

          const review = await reviewToolCall({
            tool: params.name,
            args: parsed.data,
            model: reviewerCfg.reviewer_model,
            apiKey: reviewerCfg.api_key,
            customRules: reviewerCfg.reviewer_custom_rules,
          });

          if (!review.allowed) {
            await hub.recordAudit({
              call_id: callId,
              device_id: null,
              machine_name: null,
              tool_name: params.name,
              status: review.status,
              error_code: review.errorCode,
              duration_ms: review.durationMs,
              truncated: false,
            });
            logEvent("warn", "ai_reviewer_blocked", {
              user_id: userId,
              call_id: callId,
              tool: params.name,
              status: review.status,
              risk: review.risk ?? null,
              model: reviewerCfg.reviewer_model,
              duration_ms: review.durationMs,
              http_status: review.httpStatus ?? null,
              ...(review.status === "review_error"
                ? { reason: redactSecret(review.reason, reviewerCfg.api_key) }
                : {}),
            });
            return rpcResult(id, mcpToolError(review.errorCode, review.message));
          }

          logEvent("info", "ai_reviewer_allowed", {
            user_id: userId,
            call_id: callId,
            tool: params.name,
            risk: review.risk,
            model: reviewerCfg.reviewer_model,
            duration_ms: review.durationMs,
          });
        }
      }

      const result = await hub.invokeTool({
        callId,
        tool: params.name,
        args: parsed.data,
      });

      if (result.ok) {
        const safeText = truncateToolOutput(result.text ?? "", MAX_TOOL_OUTPUT_BYTES).text;
        return rpcResult(id, {
          content: [{ type: "text", text: safeText }],
          isError: false,
        });
      }

      const code = result.error?.code ?? ERROR_CODES.INTERNAL_ERROR;
      const message = result.error?.message ?? "Tool invocation failed";
      return rpcResult(id, mcpToolError(code, message));
    }

    default: {
      return rpcError(id, -32601, `Method not found: ${msg.method}`);
    }
  }
}

function extractRpcId(raw: unknown): string | number | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const id = (raw as { id?: unknown }).id;
  if (typeof id === "string" || typeof id === "number") {
    return id;
  }
  return null;
}

async function safeHandleSingleRpcMessage(
  raw: unknown,
  userId: string,
  env: TetherEnv,
): Promise<JsonRpcResponse | null> {
  try {
    return await handleSingleRpcMessage(raw, userId, env);
  } catch (err) {
    logEvent("error", "mcp_handler_error", {
      user_id: userId,
      error: err instanceof Error ? err.message : String(err),
    });
    return rpcError(extractRpcId(raw), -32603, "Internal server error");
  }
}

/**
 * Authenticated `/mcp` Streamable HTTP handler mounted behind `OAuthProvider`.
 *
 * Strictly derives `userId` from verified `ctx.props.userId` (never from headers
 * or tool arguments) and relays payloads strictly in memory.
 */
export const mcpApiHandler: ExportedHandler<TetherEnv> & {
  fetch: NonNullable<ExportedHandler<TetherEnv>["fetch"]>;
} = {
  async fetch(request, env, ctx): Promise<Response> {
    if (request.method === "GET") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { Allow: "POST, DELETE" },
      });
    }

    if (request.method === "DELETE") {
      return new Response(null, { status: 204 });
    }

    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { Allow: "POST, DELETE" },
      });
    }

    const props = ctx.props as Partial<OAuthUserProps> | undefined;
    const userId = props?.userId;
    if (!userId || typeof userId !== "string") {
      return Response.json(
        { error: "unauthorized", message: "Missing verified OAuth subject" },
        { status: 401 },
      );
    }

    const contentLength = Number.parseInt(request.headers.get("Content-Length") ?? "", 10);
    if (Number.isFinite(contentLength) && contentLength > MAX_MCP_BODY_BYTES) {
      return Response.json(
        rpcError(null, -32600, "Request payload too large"),
        { status: 413 },
      );
    }

    const rawText = await request.text();
    if (utf8Encoder.encode(rawText).byteLength > MAX_MCP_BODY_BYTES) {
      return Response.json(
        rpcError(null, -32600, "Request payload too large"),
        { status: 413 },
      );
    }

    let body: unknown;
    try {
      body = JSON.parse(rawText);
    } catch {
      return Response.json(rpcError(null, -32700, "Parse error: invalid JSON"), {
        status: 400,
      });
    }

    if (Array.isArray(body)) {
      if (body.length === 0) {
        return Response.json(rpcError(null, -32600, "Invalid Request: empty batch"), {
          status: 400,
        });
      }
      if (body.length > MAX_MCP_BATCH_SIZE) {
        return Response.json(
          rpcError(
            null,
            -32600,
            `Invalid Request: batch size ${body.length} exceeds maximum of ${MAX_MCP_BATCH_SIZE}`,
          ),
          { status: 400 },
        );
      }
      try {
        const responses = (
          await Promise.all(body.map((item) => safeHandleSingleRpcMessage(item, userId, env)))
        ).filter((r): r is JsonRpcResponse => r !== null);

        if (responses.length === 0) {
          return new Response(null, { status: 202 });
        }
        return Response.json(responses, {
          status: 200,
          headers: { "Cache-Control": "no-store" },
        });
      } catch (err) {
        logEvent("error", "mcp_batch_handler_error", {
          user_id: userId,
          error: err instanceof Error ? err.message : String(err),
        });
        return Response.json(rpcError(null, -32603, "Internal server error"), {
          status: 500,
        });
      }
    }

    try {
      const response = await handleSingleRpcMessage(body, userId, env);
      if (response === null) {
        return new Response(null, { status: 202 });
      }
      return Response.json(response, {
        status: 200,
        headers: { "Cache-Control": "no-store" },
      });
    } catch (err) {
      logEvent("error", "mcp_handler_error", {
        user_id: userId,
        error: err instanceof Error ? err.message : String(err),
      });
      return Response.json(rpcError(null, -32603, "Internal server error"), {
        status: 500,
      });
    }
  },
};
