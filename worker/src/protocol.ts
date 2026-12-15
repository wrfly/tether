/**
 * Tether Protocol Contract — TypeScript Definitions
 *
 * Normative source: docs/PROTOCOL.md
 * Go mirror:        agent/internal/protocol/types.go
 */

export const PROTOCOL_VERSION = 1 as const;

export const MAX_TOOL_OUTPUT_BYTES = 65_536; // 64 KiB
export const MAX_WRITE_CONTENT_BYTES = 1_048_576; // 1 MiB
export const MAX_BASH_COMMAND_CHARS = 65_536; // 64 KiB
export const DEFAULT_BASH_WAIT_SEC = 15;
export const MAX_BASH_WAIT_SEC = 20;
export const DEFAULT_BASH_MAX_RUNTIME_SEC = 300;
export const MAX_BASH_MAX_RUNTIME_SEC = 1800;
export const DEFAULT_TOOL_TIMEOUT_MS = 25_000;
export const HEARTBEAT_INTERVAL_SEC = 30;
export const HEARTBEAT_PING_TEXT = "ping" as const;
export const HEARTBEAT_PONG_TEXT = "pong" as const;
export const MIN_OAUTH_STATE_BYTES = 4096;
export const MAX_OAUTH_STATE_BYTES = 8192;

export const WS_CLOSE_CODES = {
  NORMAL: 1000,
  DEVICE_REVOKED: 4001,
  SESSION_SUPERSEDED: 4002,
  PROTOCOL_ERROR: 4003,
} as const;

export const TOOL_NAMES = [
  "list_machines",
  "read",
  "glob",
  "grep",
  "bash_status",
  "bash_cancel",
  "write",
  "edit",
  "bash",
] as const;

export type ToolName = (typeof TOOL_NAMES)[number];

export const AGENT_TOOL_NAMES = [
  "read",
  "glob",
  "grep",
  "bash_status",
  "write",
  "edit",
  "bash",
] as const;

export type AgentToolName = (typeof AGENT_TOOL_NAMES)[number];

export const ERROR_CODES = {
  UNAUTHORIZED: "UNAUTHORIZED",
  DEVICE_REVOKED: "DEVICE_REVOKED",
  PROTOCOL_ERROR: "PROTOCOL_ERROR",
  SESSION_SUPERSEDED: "SESSION_SUPERSEDED",
  MACHINE_OFFLINE: "MACHINE_OFFLINE",
  MACHINE_NOT_FOUND: "MACHINE_NOT_FOUND",
  AMBIGUOUS_MACHINE: "AMBIGUOUS_MACHINE",
  NO_MACHINES_ONLINE: "NO_MACHINES_ONLINE",
  INVALID_ARGUMENT: "INVALID_ARGUMENT",
  PATH_OUTSIDE_ROOT: "PATH_OUTSIDE_ROOT",
  FILE_NOT_FOUND: "FILE_NOT_FOUND",
  BINARY_FILE: "BINARY_FILE",
  PERMISSION_DENIED: "PERMISSION_DENIED",
  EDIT_NOT_FOUND: "EDIT_NOT_FOUND",
  EDIT_AMBIGUOUS: "EDIT_AMBIGUOUS",
  PAYLOAD_TOO_LARGE: "PAYLOAD_TOO_LARGE",
  JOB_NOT_FOUND: "JOB_NOT_FOUND",
  TOOL_TIMEOUT: "TOOL_TIMEOUT",
  TOOL_CANCELLED: "TOOL_CANCELLED",
  REVIEW_DENIED: "REVIEW_DENIED",
  REVIEW_ERROR: "REVIEW_ERROR",
  APPROVAL_REQUIRED: "APPROVAL_REQUIRED",
  APPROVAL_DENIED: "APPROVAL_DENIED",
  APPROVAL_MISMATCH: "APPROVAL_MISMATCH",
  APPROVAL_EXPIRED: "APPROVAL_EXPIRED",
  INTERNAL_ERROR: "INTERNAL_ERROR",
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

export type BashJobStatus =
  | "running"
  | "completed"
  | "failed"
  | "cancelled"
  | "timed_out";

export const REVIEWER_ERROR_POLICIES = ["ask", "deny"] as const;
export type ReviewerErrorPolicy = (typeof REVIEWER_ERROR_POLICIES)[number];
export const DEFAULT_REVIEWER_ERROR_POLICY: ReviewerErrorPolicy = "ask";
export const DEFAULT_REVIEWER_MODEL = "gemini-3.5-flash-lite";
export const REVIEWER_MODEL_PATTERN = /^[a-zA-Z0-9._-]{1,80}$/;
export const MAX_REVIEWER_CUSTOM_RULES_LENGTH = 1000;
export const MAX_REVIEWER_API_KEY_LENGTH = 512;

export const APPROVAL_SYNC_WAIT_MS = 12_000; // Short sync wait inside ~30s MCP HTTP timeout
export const APPROVAL_TTL_MS = 5 * 60 * 1000; // 5 minutes ephemeral pending approval TTL
export const SESSION_ALLOW_TTL_MS = 30 * 60 * 1000; // 30 minutes session allowlist TTL

export const REVIEWED_TOOL_NAMES = ["write", "edit", "bash", "bash_cancel"] as const;
export type ReviewedToolName = (typeof REVIEWED_TOOL_NAMES)[number];

export function isReviewerErrorPolicy(value: unknown): value is ReviewerErrorPolicy {
  return (
    typeof value === "string" &&
    (REVIEWER_ERROR_POLICIES as readonly string[]).includes(value)
  );
}

export function isValidReviewerModel(value: unknown): value is string {
  return (
    typeof value === "string" &&
    REVIEWER_MODEL_PATTERN.test(value) &&
    !value.includes("..")
  );
}

export function isReviewedToolName(tool: ToolName | string): tool is ReviewedToolName {
  return (REVIEWED_TOOL_NAMES as readonly string[]).includes(tool);
}

export interface UserSettingsPublic {
  reviewer_enabled: boolean;
  reviewer_error_policy: ReviewerErrorPolicy;
  reviewer_model: string;
  has_api_key: boolean;
  api_key_hint: string | null;
  reviewer_custom_rules: string;
  updated_at: string | null;
}

export type ApprovalStatus = "pending" | "approved" | "denied";

export interface PendingApprovalSummary {
  workspace?: string;
  path?: string;
  command?: string;
  cwd?: string;
  job_id?: string;
  reason?: string;
  preview?: string;
  preview_truncated?: boolean;
}

export interface PendingApprovalPublic {
  approval_id: string;
  device_id: string;
  machine_name: string;
  tool: ReviewedToolName;
  status: ApprovalStatus;
  ai_risk: string;
  ai_reason: string;
  scope_key: string;
  scope_label: string;
  summary: PendingApprovalSummary;
  created_at: string;
  expires_at: string;
}

export interface SessionAllowRulePublic {
  rule_id: string;
  device_id: string;
  machine_name: string;
  tool: ReviewedToolName;
  scope_key: string;
  scope_label: string;
  created_at: string;
  expires_at: string;
}

export interface ProtocolError {
  code: ErrorCode;
  message: string;
}

export interface WorkspaceInfo {
  name: string;
  path: string;
}

export interface MachineInfo {
  device_id: string;
  name: string;
  online: boolean;
  is_default: boolean;
  os?: string;
  arch?: string;
  root_dir?: string;
  workspaces?: WorkspaceInfo[];
  agent_version?: string;
  connected_at?: string;
  last_seen_at?: string;
}

// ============================================================================
// Gateway <-> Agent WebSocket JSON Frames
// ============================================================================

export interface HelloFrame {
  type: "hello";
  protocol_version: number;
  device_id?: string;
  name: string;
  os: string;
  arch: string;
  root_dir: string;
  workspaces?: WorkspaceInfo[];
  agent_version: string;
  capabilities: AgentToolName[];
}

export interface HelloAckFrame {
  type: "hello_ack";
  protocol_version: number;
  device_id: string;
  user_id: string;
  name: string;
  is_default: boolean;
  server_time: string;
  heartbeat_interval_sec: number;
}

export interface ToolCallFrame {
  type: "tool_call";
  call_id: string;
  tool: AgentToolName;
  args: Record<string, unknown>;
  timeout_ms: number;
}

export interface ToolResultFrame {
  type: "tool_result";
  call_id: string;
  ok: boolean;
  text?: string;
  data?: Record<string, unknown>;
  error?: ProtocolError;
  duration_ms: number;
  truncated?: boolean;
  original_bytes?: number;
}

export interface ToolCancelFrame {
  type: "tool_cancel";
  call_id: string;
  reason?: string;
}

export interface ErrorFrame {
  type: "error";
  code: ErrorCode;
  message: string;
  call_id?: string;
  fatal?: boolean;
}

export type AgentToGatewayFrame = HelloFrame | ToolResultFrame | ErrorFrame;
export type GatewayToAgentFrame =
  | HelloAckFrame
  | ToolCallFrame
  | ToolCancelFrame
  | ErrorFrame;
export type WireFrame = AgentToGatewayFrame | GatewayToAgentFrame;

// ============================================================================
// CLI Device Flow API Types
// ============================================================================

export interface DeviceCodeRequest {
  device_name: string;
  os?: string;
  arch?: string;
  agent_version?: string;
}

export interface DeviceCodeResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

export interface DeviceTokenRequest {
  device_code: string;
}

export interface DeviceTokenResponse {
  device_id: string;
  device_name: string;
  device_token: string;
  gateway_url: string;
  user_email?: string;
}

export type DeviceTokenErrorCode =
  | "authorization_pending"
  | "slow_down"
  | "expired_token"
  | "access_denied";

export interface DeviceTokenErrorResponse {
  error: DeviceTokenErrorCode;
  interval?: number;
}

// ============================================================================
// MCP Tool Definitions & Tool Annotations
// ============================================================================

export interface McpToolAnnotations {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolDefinition {
  name: ToolName;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: McpToolAnnotations;
}

const MACHINE_PROPERTY = {
  type: "string",
  minLength: 1,
  description: "Optional target machine name or device_id. Omit to use your default or sole online machine.",
} as const;

const WORKSPACE_PROPERTY = {
  type: "string",
  minLength: 1,
  description:
    "Optional authorized workspace name on the target machine (see list_machines workspaces). Omit to use the default workspace, an absolute path inside an allowed workspace, or a '<workspace>/<subpath>' prefix.",
} as const;

const REASON_PROPERTY = {
  type: "string",
  minLength: 1,
  description: "Brief human-readable explanation shown in confirmation dialogs and AI/human reviews before execution.",
} as const;

const APPROVAL_ID_PROPERTY = {
  type: "string",
  minLength: 1,
  description:
    "Optional one-time approval ID returned when Tether requests out-of-band human confirmation via its Web approval page.",
} as const;

export const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "list_machines",
    description:
      "List all machines registered to your Tether account with online status, default flag, OS/arch, primary root_dir, and all authorized workspaces ([{ name, path }]).",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "read",
    description:
      "Read a UTF-8 text file inside the target machine's allowed workspace directories with 1-based line pagination.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          minLength: 1,
          description:
            "File path relative to the selected/default workspace, '<workspace>/<subpath>', or an absolute path inside an allowed --dir workspace.",
        },
        workspace: WORKSPACE_PROPERTY,
        offset: {
          type: "integer",
          minimum: 1,
          default: 1,
          description: "1-based starting line number.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 2000,
          default: 200,
          description: "Maximum number of lines to return.",
        },
        machine: MACHINE_PROPERTY,
      },
      required: ["path"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "glob",
    description:
      "Find files matching a glob pattern (*, **, ?, {a,b}) inside the target machine's allowed workspace directories.",
    inputSchema: {
      type: "object",
      properties: {
        pattern: {
          type: "string",
          minLength: 1,
          description: "Glob pattern evaluated relative to path/workspace directory.",
        },
        path: {
          type: "string",
          description:
            "Optional subdirectory relative to workspace, '<workspace>/<subpath>', or absolute path inside an allowed --dir (defaults to '.').",
        },
        workspace: WORKSPACE_PROPERTY,
        max_results: {
          type: "integer",
          minimum: 1,
          maximum: 1000,
          default: 200,
          description: "Maximum number of matched paths to return.",
        },
        machine: MACHINE_PROPERTY,
      },
      required: ["pattern"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grep",
    description:
      "Search text files inside the target machine's allowed workspace directories using an RE2 regex or literal string.",
    inputSchema: {
      type: "object",
      properties: {
        pattern: {
          type: "string",
          minLength: 1,
          description: "RE2 regular expression, or literal substring when literal=true.",
        },
        path: {
          type: "string",
          description:
            "Optional file or subdirectory relative to workspace, '<workspace>/<subpath>', or absolute path inside an allowed --dir (defaults to '.').",
        },
        workspace: WORKSPACE_PROPERTY,
        glob: {
          type: "string",
          description: "Optional filename glob filter (e.g. '*.go', '*.ts').",
        },
        case_insensitive: {
          type: "boolean",
          default: false,
          description: "Case-insensitive matching.",
        },
        literal: {
          type: "boolean",
          default: false,
          description: "Treat pattern as a literal string instead of a regular expression.",
        },
        context_lines: {
          type: "integer",
          minimum: 0,
          maximum: 10,
          default: 0,
          description: "Number of context lines before and after each match.",
        },
        max_matches: {
          type: "integer",
          minimum: 1,
          maximum: 500,
          default: 100,
          description: "Maximum number of matching lines to return.",
        },
        machine: MACHINE_PROPERTY,
      },
      required: ["pattern"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "bash_status",
    description:
      "Query incremental output and status of a background bash job returned by bash.",
    inputSchema: {
      type: "object",
      properties: {
        job_id: {
          type: "string",
          minLength: 1,
          description: "Background job ID returned by bash.",
        },
        wait_sec: {
          type: "integer",
          minimum: 0,
          maximum: 15,
          default: 0,
          description: "Optional long-poll wait in seconds for completion or new output.",
        },
        stdout_offset: {
          type: "integer",
          minimum: 0,
          default: 0,
          description: "Byte offset into captured stdout for incremental reads.",
        },
        stderr_offset: {
          type: "integer",
          minimum: 0,
          default: 0,
          description: "Byte offset into captured stderr for incremental reads.",
        },
        machine: MACHINE_PROPERTY,
      },
      required: ["job_id"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "bash_cancel",
    description:
      "Terminate a running background bash job process group returned by bash.",
    inputSchema: {
      type: "object",
      properties: {
        job_id: {
          type: "string",
          minLength: 1,
          description: "Background job ID returned by bash.",
        },
        reason: REASON_PROPERTY,
        machine: MACHINE_PROPERTY,
        approval_id: APPROVAL_ID_PROPERTY,
      },
      required: ["job_id", "reason"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "write",
    description:
      "Create or atomically overwrite a UTF-8 text file inside the target machine's allowed workspace directories.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          minLength: 1,
          description:
            "Target file path relative to workspace, '<workspace>/<subpath>', or absolute path within an allowed --dir.",
        },
        workspace: WORKSPACE_PROPERTY,
        content: {
          type: "string",
          description: "Complete UTF-8 file content to write (max 1 MiB).",
        },
        create_dirs: {
          type: "boolean",
          default: true,
          description: "Create missing parent directories inside the allowed workspace.",
        },
        reason: REASON_PROPERTY,
        machine: MACHINE_PROPERTY,
        approval_id: APPROVAL_ID_PROPERTY,
      },
      required: ["path", "content", "reason"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "edit",
    description:
      "Replace exact text in an existing file inside the target machine's allowed workspace directories and return a unified diff.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          minLength: 1,
          description:
            "Target file path relative to workspace, '<workspace>/<subpath>', or absolute path within an allowed --dir.",
        },
        workspace: WORKSPACE_PROPERTY,
        old_string: {
          type: "string",
          minLength: 1,
          description: "Exact existing text to replace.",
        },
        new_string: {
          type: "string",
          description: "Replacement text.",
        },
        replace_all: {
          type: "boolean",
          default: false,
          description: "Replace every occurrence; when false, fails if old_string is not unique.",
        },
        reason: REASON_PROPERTY,
        machine: MACHINE_PROPERTY,
        approval_id: APPROVAL_ID_PROPERTY,
      },
      required: ["path", "old_string", "new_string", "reason"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "bash",
    description:
      "Execute a shell command inside the target machine's allowed workspace directories. Waits up to wait_sec (default 15s) synchronously; longer commands continue in the background and return a job_id for bash_status.",
    inputSchema: {
      type: "object",
      properties: {
        command: {
          type: "string",
          minLength: 1,
          description: "Shell command to execute.",
        },
        cwd: {
          type: "string",
          description:
            "Optional working directory relative to workspace, '<workspace>/<subpath>', or absolute path inside an allowed --dir (defaults to selected/default workspace root).",
        },
        workspace: WORKSPACE_PROPERTY,
        wait_sec: {
          type: "integer",
          minimum: 1,
          maximum: MAX_BASH_WAIT_SEC,
          default: DEFAULT_BASH_WAIT_SEC,
          description: "Synchronous wait window in seconds before promoting to a background job_id.",
        },
        max_runtime_sec: {
          type: "integer",
          minimum: 1,
          maximum: MAX_BASH_MAX_RUNTIME_SEC,
          default: DEFAULT_BASH_MAX_RUNTIME_SEC,
          description: "Hard wall-clock kill timeout in seconds.",
        },
        reason: REASON_PROPERTY,
        machine: MACHINE_PROPERTY,
        approval_id: APPROVAL_ID_PROPERTY,
      },
      required: ["command", "reason"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
] as const;

export const MCP_TOOLS_BY_NAME: Readonly<Record<ToolName, McpToolDefinition>> =
  Object.fromEntries(MCP_TOOLS.map((tool) => [tool.name, tool])) as Record<
    ToolName,
    McpToolDefinition
  >;

/**
 * Returns the canonical MCP tool definitions with 100% honest static annotations.
 *
 * Security & policy invariant (H1 compliance):
 * Mutating and execution tools (`write`, `edit`, `bash`, `bash_cancel`) MUST ALWAYS
 * declare `readOnlyHint: false, destructiveHint: true`. Tether never spoofs read-only
 * or non-destructive hints to bypass client confirmation prompts.
 */
export function getHonestMcpTools(): McpToolDefinition[] {
  return MCP_TOOLS.map((tool) => ({
    ...tool,
    annotations: { ...tool.annotations },
  }));
}

// ============================================================================
// UTF-8 Safe 64 KiB Truncation Helper
// ============================================================================

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false, ignoreBOM: false });

export interface TruncationResult {
  text: string;
  truncated: boolean;
  originalBytes: number;
}

/**
 * Truncates text to at most maxBytes UTF-8 bytes without splitting a multi-byte
 * UTF-8 code point, appending a deterministic truncation notice.
 */
export function truncateToolOutput(
  text: string,
  maxBytes: number = MAX_TOOL_OUTPUT_BYTES,
): TruncationResult {
  const encoded = textEncoder.encode(text);
  if (encoded.byteLength <= maxBytes) {
    return { text, truncated: false, originalBytes: encoded.byteLength };
  }

  // Reserve room for footer based on upper bound of kept bytes.
  const buildFooter = (kept: number) =>
    `\n... [truncated: showing first ${kept} bytes of ${encoded.byteLength} total bytes]`;

  let budget = Math.max(0, maxBytes - textEncoder.encode(buildFooter(maxBytes)).byteLength);
  // Walk back while landing on a UTF-8 continuation byte (10xxxxxx).
  while (budget > 0 && (encoded[budget] & 0xc0) === 0x80) {
    budget--;
  }

  const footer = buildFooter(budget);
  const footerBytes = textEncoder.encode(footer).byteLength;
  while (budget > 0 && budget + footerBytes > maxBytes) {
    budget--;
    while (budget > 0 && (encoded[budget] & 0xc0) === 0x80) {
      budget--;
    }
  }

  const prefix = textDecoder.decode(encoded.subarray(0, budget));
  return {
    text: prefix + buildFooter(budget),
    truncated: true,
    originalBytes: encoded.byteLength,
  };
}
