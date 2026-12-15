import { z } from "zod";
import { randomBase64Url, redactSecret, sha256Hex } from "./crypto";
import { getPublicOrigin, logEvent, type OAuthUserProps, type TetherEnv } from "./env";
import {
  APPROVAL_SYNC_WAIT_MS,
  ERROR_CODES,
  getHonestMcpTools,
  isReviewedToolName,
  MAX_BASH_COMMAND_CHARS,
  MAX_BASH_MAX_RUNTIME_SEC,
  MAX_BASH_WAIT_SEC,
  MAX_TOOL_OUTPUT_BYTES,
  MAX_WRITE_CONTENT_BYTES,
  TOOL_NAMES,
  truncateToolOutput,
  type PendingApprovalSummary,
  type ReviewedToolName,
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
const workspaceSchema = z.string().min(1).optional();
const reasonSchema = z.string().min(1);
const approvalIdSchema = z.string().min(1).max(128).optional();

const TOOL_ARG_SCHEMAS: Record<ToolName, z.ZodType<ToolArgs>> = {
  list_machines: z.object({}).strict(),
  read: z
    .object({
      path: z.string().min(1),
      workspace: workspaceSchema,
      offset: z.number().int().min(1).optional(),
      limit: z.number().int().min(1).max(2000).optional(),
      machine: machineSchema,
    })
    .strict(),
  glob: z
    .object({
      pattern: z.string().min(1),
      path: z.string().optional(),
      workspace: workspaceSchema,
      max_results: z.number().int().min(1).max(1000).optional(),
      machine: machineSchema,
    })
    .strict(),
  grep: z
    .object({
      pattern: z.string().min(1),
      path: z.string().optional(),
      workspace: workspaceSchema,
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
      machine: machineSchema,
    })
    .strict(),
  bash_cancel: z
    .object({
      job_id: z.string().min(1),
      reason: reasonSchema,
      machine: machineSchema,
      approval_id: approvalIdSchema,
    })
    .strict(),
  write: z
    .object({
      path: z.string().min(1),
      workspace: workspaceSchema,
      content: z.string(),
      create_dirs: z.boolean().optional(),
      reason: reasonSchema,
      machine: machineSchema,
      approval_id: approvalIdSchema,
    })
    .strict(),
  edit: z
    .object({
      path: z.string().min(1),
      workspace: workspaceSchema,
      old_string: z.string().min(1),
      new_string: z.string(),
      replace_all: z.boolean().optional(),
      reason: reasonSchema,
      machine: machineSchema,
      approval_id: approvalIdSchema,
    })
    .strict(),
  bash: z
    .object({
      command: z.string().min(1).max(MAX_BASH_COMMAND_CHARS),
      cwd: z.string().optional(),
      workspace: workspaceSchema,
      wait_sec: z.number().int().min(1).max(MAX_BASH_WAIT_SEC).optional(),
      max_runtime_sec: z.number().int().min(1).max(MAX_BASH_MAX_RUNTIME_SEC).optional(),
      reason: reasonSchema,
      machine: machineSchema,
      approval_id: approvalIdSchema,
    })
    .strict(),
};

const MAX_APPROVAL_PREVIEW_CHARS = 1500;
const UNGROUPABLE_BASH_COMMANDS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "ksh",
  "csh",
  "python",
  "python3",
  "node",
  "deno",
  "bun",
  "perl",
  "ruby",
  "php",
  "awk",
  "eval",
  "exec",
  "sudo",
  "su",
  "doas",
  "rm",
  "dd",
  "mkfs",
  "chmod",
  "chown",
  "curl",
  "wget",
  "nc",
  "ncat",
  "ssh",
  "scp",
  "rsync",
  "env",
  "xargs",
]);

function truncatePreview(text: string, maxChars = MAX_APPROVAL_PREVIEW_CHARS): {
  text: string;
  truncated: boolean;
} {
  if (text.length <= maxChars) {
    return { text, truncated: false };
  }
  return {
    text: `${text.slice(0, maxChars)}\n... [truncated ${text.length - maxChars} chars]`,
    truncated: true,
  };
}

/**
 * Computes a deterministic SHA-256 hash over all execution-affecting arguments
 * (including `workspace`, `path`, `cwd`, `command`, `content`, etc., while
 * excluding routing `machine`, `approval_id`, and human prose `reason`),
 * binding an approval strictly to the exact operation to prevent tampering.
 */
export async function computeExecArgsHash(
  tool: ReviewedToolName,
  args: ToolArgs,
): Promise<string> {
  const canonical: Record<string, unknown> = {};
  const keys = Object.keys(args)
    .filter((k) => k !== "machine" && k !== "approval_id" && k !== "reason" && args[k] !== undefined)
    .sort();
  for (const k of keys) {
    canonical[k] = args[k];
  }
  return sha256Hex(JSON.stringify({ tool, args: canonical }));
}

function computeSessionAllowScope(
  tool: ReviewedToolName,
  args: ToolArgs,
  machineName: string,
): { scopeKey: string; scopeLabel: string } {
  const ws =
    typeof args.workspace === "string" && args.workspace.trim().length > 0
      ? args.workspace.trim()
      : "";
  const wsKeySuffix = ws ? `@${ws}` : "";
  const targetLabel = ws ? `${machineName} / ${ws}` : machineName;

  if (tool === "write") {
    return { scopeKey: `write${wsKeySuffix}`, scopeLabel: `write (${targetLabel})` };
  }
  if (tool === "edit") {
    return { scopeKey: `edit${wsKeySuffix}`, scopeLabel: `edit (${targetLabel})` };
  }
  if (tool === "bash_cancel") {
    return { scopeKey: "bash_cancel", scopeLabel: `bash_cancel (${machineName})` };
  }

  // For `bash`, only allow grouping clean single-command invocations with a safe base command.
  const cmd = typeof args.command === "string" ? args.command.trim() : "";
  if (!cmd || /[;&|`$><\r\n]/.test(cmd)) {
    return { scopeKey: "", scopeLabel: "" };
  }
  const firstToken = cmd.split(/\s+/)[0] ?? "";
  const baseCmd = firstToken.includes("/") ? (firstToken.split("/").pop() ?? "") : firstToken;
  if (!baseCmd || !/^[a-zA-Z0-9._-]{1,40}$/.test(baseCmd)) {
    return { scopeKey: "", scopeLabel: "" };
  }
  if (UNGROUPABLE_BASH_COMMANDS.has(baseCmd.toLowerCase())) {
    return { scopeKey: "", scopeLabel: "" };
  }
  return {
    scopeKey: `bash:${baseCmd.toLowerCase()}${wsKeySuffix}`,
    scopeLabel: `bash: ${baseCmd} (${targetLabel})`,
  };
}

function buildApprovalSummary(tool: ReviewedToolName, args: ToolArgs): PendingApprovalSummary {
  const summary: PendingApprovalSummary = {};
  if (typeof args.workspace === "string" && args.workspace.trim().length > 0) {
    summary.workspace = args.workspace.trim().slice(0, 128);
  }
  if (typeof args.reason === "string") {
    summary.reason = args.reason.slice(0, 400);
  }
  if (typeof args.path === "string") {
    summary.path = args.path.slice(0, 500);
  }
  if (typeof args.cwd === "string") {
    summary.cwd = args.cwd.slice(0, 500);
  }
  if (typeof args.job_id === "string") {
    summary.job_id = args.job_id.slice(0, 128);
  }
  if (tool === "bash" && typeof args.command === "string") {
    const t = truncatePreview(args.command);
    summary.command = t.text;
    if (t.truncated) summary.preview_truncated = true;
  } else if (tool === "write" && typeof args.content === "string") {
    const t = truncatePreview(args.content);
    summary.preview = t.text;
    if (t.truncated) summary.preview_truncated = true;
  } else if (tool === "edit") {
    const oldStr = typeof args.old_string === "string" ? args.old_string : "";
    const newStr = typeof args.new_string === "string" ? args.new_string : "";
    const diffLike = `--- old\n${oldStr}\n+++ new\n${newStr}`;
    const t = truncatePreview(diffLike);
    summary.preview = t.text;
    if (t.truncated) summary.preview_truncated = true;
  }
  return summary;
}

function formatApprovalRequiredMessage(options: {
  tool: ReviewedToolName;
  machineName: string;
  risk: string;
  reason: string;
  approvalId: string;
  approvalUrl: string;
}): string {
  return [
    `Human confirmation required for '${options.tool}' on machine '${options.machineName}' (risk: ${options.risk}).`,
    `Reviewer note: ${options.reason}`,
    `Approval URL (valid 5 minutes): ${options.approvalUrl}`,
    `Approval ID: ${options.approvalId}`,
    `Please ask the user to open the Approval URL above to approve or deny this action. After they approve, retry this exact tool call with approval_id="${options.approvalId}".`,
  ].join("\n");
}

function resolveSyncWaitMs(env: TetherEnv): number {
  const raw = env.APPROVAL_SYNC_WAIT_MS?.trim();
  if (raw) {
    const parsed = Number.parseInt(raw, 10);
    if (Number.isFinite(parsed) && parsed >= 10 && parsed <= 15_000) {
      return parsed;
    }
  }
  return APPROVAL_SYNC_WAIT_MS;
}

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
  publicOrigin: string,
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
      return rpcResult(id, { tools: getHonestMcpTools() });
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

      // Independent 3-state AI Auto-Reviewer + Out-of-Band Web Approval gate for
      // mutating/exec tools (write, edit, bash, bash_cancel).
      // Read-only tools (list_machines, read, glob, grep, bash_status) bypass review.
      if (isReviewedToolName(params.name)) {
        const requestedMachine =
          typeof parsed.data.machine === "string" && parsed.data.machine.trim().length > 0
            ? parsed.data.machine.trim()
            : undefined;
        const explicitApprovalId =
          typeof parsed.data.approval_id === "string" && parsed.data.approval_id.trim().length > 0
            ? parsed.data.approval_id.trim()
            : undefined;

        const targetMachine = await hub.resolveTargetMachineInfo(requestedMachine);
        if (!targetMachine.ok) {
          return rpcResult(id, mcpToolError(targetMachine.error.code, targetMachine.error.message));
        }

        const argsHash = await computeExecArgsHash(params.name, parsed.data);
        const consumed = await hub.consumeApproval({
          approvalId: explicitApprovalId,
          deviceId: targetMachine.deviceId,
          tool: params.name,
          argsHash,
        });

        let approvedByHuman = false;
        if (consumed.status === "consumed") {
          approvedByHuman = true;
          logEvent("info", "human_approval_consumed", {
            user_id: userId,
            call_id: callId,
            device_id: targetMachine.deviceId,
            tool: params.name,
          });
        } else if (consumed.status === "mismatch") {
          logEvent("warn", "human_approval_mismatch", {
            user_id: userId,
            call_id: callId,
            device_id: targetMachine.deviceId,
            tool: params.name,
          });
          return rpcResult(
            id,
            mcpToolError(
              ERROR_CODES.APPROVAL_MISMATCH,
              "Approval ID does not match the tool name, target machine, or exact execution arguments. Request a fresh approval.",
            ),
          );
        } else if (consumed.status === "denied") {
          return rpcResult(
            id,
            mcpToolError(
              ERROR_CODES.APPROVAL_DENIED,
              `User denied '${params.name}' on machine '${targetMachine.machineName}'.`,
            ),
          );
        } else if (consumed.status === "expired") {
          return rpcResult(
            id,
            mcpToolError(
              ERROR_CODES.APPROVAL_EXPIRED,
              "The provided approval_id has expired, does not exist, or has already been used.",
            ),
          );
        } else if (consumed.status === "pending") {
          const approvalUrl = `${publicOrigin}/approvals/${encodeURIComponent(consumed.approval.approval_id)}`;
          return rpcResult(
            id,
            mcpToolError(
              ERROR_CODES.APPROVAL_REQUIRED,
              formatApprovalRequiredMessage({
                tool: params.name,
                machineName: targetMachine.machineName,
                risk: consumed.approval.ai_risk,
                reason: consumed.approval.ai_reason,
                approvalId: consumed.approval.approval_id,
                approvalUrl,
              }),
            ),
          );
        }

        if (!approvedByHuman) {
          const reviewerCfg = await hub.getReviewerRuntimeConfig();
          if (reviewerCfg.reviewer_enabled) {
            if (!reviewerCfg.has_api_key || !reviewerCfg.api_key) {
              const errMsg = reviewerCfg.decrypt_error
                ? "AI auto-reviewer could not decrypt your stored Gemini API key. Please re-save your API key in the Tether console."
                : "AI auto-reviewer is enabled, but no Gemini API key is configured. Please configure your Gemini API key in the Tether console.";
              logEvent("warn", "ai_reviewer_blocked", {
                user_id: userId,
                call_id: callId,
                tool: params.name,
                status: "review_error",
                reason_code: reviewerCfg.decrypt_error ? "decrypt_error" : "missing_api_key",
              });
              return rpcResult(id, mcpToolError(ERROR_CODES.REVIEW_ERROR, errMsg));
            }

            const review = await reviewToolCall({
              tool: params.name,
              args: parsed.data,
              model: reviewerCfg.reviewer_model,
              apiKey: reviewerCfg.api_key,
              customRules: reviewerCfg.reviewer_custom_rules,
            });

            if (review.allowed) {
              logEvent("info", "ai_reviewer_allowed", {
                user_id: userId,
                call_id: callId,
                tool: params.name,
                risk: review.risk,
                model: reviewerCfg.reviewer_model,
                duration_ms: review.durationMs,
              });
            } else if (review.status === "review_denied") {
              logEvent("warn", "ai_reviewer_blocked", {
                user_id: userId,
                call_id: callId,
                tool: params.name,
                status: review.status,
                risk: review.risk ?? null,
                model: reviewerCfg.reviewer_model,
                duration_ms: review.durationMs,
                http_status: review.httpStatus ?? null,
              });
              return rpcResult(id, mcpToolError(review.errorCode, review.message));
            } else if (
              review.status === "review_error" &&
              reviewerCfg.reviewer_error_policy === "deny"
            ) {
              logEvent("warn", "ai_reviewer_blocked", {
                user_id: userId,
                call_id: callId,
                tool: params.name,
                status: review.status,
                risk: null,
                model: reviewerCfg.reviewer_model,
                duration_ms: review.durationMs,
                http_status: review.httpStatus ?? null,
                reason: redactSecret(review.reason, reviewerCfg.api_key),
              });
              return rpcResult(id, mcpToolError(review.errorCode, review.message));
            } else {
              // Either AI returned `ask` (uncertain) OR `review_error` with `reviewer_error_policy === "ask"`.
              const isAiAsk = review.status === "review_ask";
              const aiRisk = isAiAsk ? review.risk : "medium";
              const aiReason = isAiAsk
                ? review.reason
                : redactSecret(review.message, reviewerCfg.api_key);
              const { scopeKey, scopeLabel } = computeSessionAllowScope(
                params.name,
                parsed.data,
                targetMachine.machineName,
              );

              // Session allowlist reduces tab-switching ONLY for AI `ask` verdicts (never for `deny` or `review_error`).
              let sessionAllowed = false;
              if (isAiAsk && scopeKey) {
                sessionAllowed = await hub.hasActiveSessionAllowRule({
                  deviceId: targetMachine.deviceId,
                  tool: params.name,
                  scopeKey,
                });
              }

              if (sessionAllowed) {
                logEvent("info", "ai_reviewer_session_allowed", {
                  user_id: userId,
                  call_id: callId,
                  device_id: targetMachine.deviceId,
                  tool: params.name,
                  risk: aiRisk,
                });
              } else {
                const approvalId = `apr_${randomBase64Url(16)}`;
                const summary = buildApprovalSummary(params.name, parsed.data);
                const awaited = await hub.createAndAwaitApproval({
                  approvalId,
                  deviceId: targetMachine.deviceId,
                  machineName: targetMachine.machineName,
                  tool: params.name,
                  argsHash,
                  scopeKey,
                  scopeLabel,
                  summary,
                  aiRisk,
                  aiReason,
                  syncWaitMs: resolveSyncWaitMs(env),
                });

                if (awaited.outcome === "denied") {
                  logEvent("warn", "human_approval_denied", {
                    user_id: userId,
                    call_id: callId,
                    device_id: targetMachine.deviceId,
                    tool: params.name,
                  });
                  return rpcResult(
                    id,
                    mcpToolError(
                      ERROR_CODES.APPROVAL_DENIED,
                      `User denied '${params.name}' on machine '${targetMachine.machineName}'.`,
                    ),
                  );
                }

                if (awaited.outcome === "timeout") {
                  const approvalUrl = `${publicOrigin}/approvals/${encodeURIComponent(approvalId)}`;
                  logEvent("info", "human_approval_required_async", {
                    user_id: userId,
                    call_id: callId,
                    device_id: targetMachine.deviceId,
                    tool: params.name,
                    risk: aiRisk,
                  });
                  return rpcResult(
                    id,
                    mcpToolError(
                      ERROR_CODES.APPROVAL_REQUIRED,
                      formatApprovalRequiredMessage({
                        tool: params.name,
                        machineName: targetMachine.machineName,
                        risk: aiRisk,
                        reason: aiReason,
                        approvalId,
                        approvalUrl,
                      }),
                    ),
                  );
                }

                logEvent("info", "human_approval_sync_approved", {
                  user_id: userId,
                  call_id: callId,
                  device_id: targetMachine.deviceId,
                  tool: params.name,
                });
              }
            }
          }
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
  publicOrigin: string,
  env: TetherEnv,
): Promise<JsonRpcResponse | null> {
  try {
    return await handleSingleRpcMessage(raw, userId, publicOrigin, env);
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

    const publicOrigin = getPublicOrigin(request, env);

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
          await Promise.all(
            body.map((item) => safeHandleSingleRpcMessage(item, userId, publicOrigin, env)),
          )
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
      const response = await handleSingleRpcMessage(body, userId, publicOrigin, env);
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
