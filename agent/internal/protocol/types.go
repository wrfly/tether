// Package protocol defines the wire types, constants, error codes, and payload
// truncation rules shared between the Tether Go Agent and Cloudflare Worker Gateway.
//
// Normative source: docs/PROTOCOL.md
// TypeScript mirror: worker/src/protocol.ts
package protocol

import (
	"fmt"
	"unicode/utf8"
)

const (
	ProtocolVersion           = 1
	MaxToolOutputBytes        = 65536   // 64 KiB
	MaxWriteContentBytes      = 1048576 // 1 MiB
	DefaultBashWaitSec        = 15
	MaxBashWaitSec            = 20
	DefaultBashMaxRuntimeSec  = 300
	MaxBashMaxRuntimeSec      = 1800
	DefaultToolTimeoutMs      = 25000
	HeartbeatIntervalSec      = 30
	HeartbeatPingText         = "ping"
	HeartbeatPongText         = "pong"
	MinOAuthStateBytes        = 4096
	MaxOAuthStateBytes        = 8192
)

// WebSocket close codes defined in docs/PROTOCOL.md section 3.4.
const (
	WSCloseNormal            = 1000
	WSCloseDeviceRevoked     = 4001
	WSCloseSessionSuperseded = 4002
	WSCloseProtocolError     = 4003
)

// ToolName identifies an MCP tool exposed by Tether.
type ToolName string

const (
	ToolListMachines ToolName = "list_machines"
	ToolRead         ToolName = "read"
	ToolGlob         ToolName = "glob"
	ToolGrep         ToolName = "grep"
	ToolBashStatus   ToolName = "bash_status"
	ToolWrite        ToolName = "write"
	ToolEdit         ToolName = "edit"
	ToolBash         ToolName = "bash"
)

// AgentCapabilities lists the 7 tools executed locally by the Go Agent.
var AgentCapabilities = []ToolName{
	ToolRead,
	ToolGlob,
	ToolGrep,
	ToolBashStatus,
	ToolWrite,
	ToolEdit,
	ToolBash,
}

// ErrorCode is the canonical error code shared by Gateway and Agent.
type ErrorCode string

const (
	ErrUnauthorized      ErrorCode = "UNAUTHORIZED"
	ErrDeviceRevoked     ErrorCode = "DEVICE_REVOKED"
	ErrProtocolError     ErrorCode = "PROTOCOL_ERROR"
	ErrSessionSuperseded ErrorCode = "SESSION_SUPERSEDED"
	ErrMachineOffline    ErrorCode = "MACHINE_OFFLINE"
	ErrMachineNotFound   ErrorCode = "MACHINE_NOT_FOUND"
	ErrAmbiguousMachine  ErrorCode = "AMBIGUOUS_MACHINE"
	ErrNoMachinesOnline  ErrorCode = "NO_MACHINES_ONLINE"
	ErrInvalidArgument   ErrorCode = "INVALID_ARGUMENT"
	ErrPathOutsideRoot   ErrorCode = "PATH_OUTSIDE_ROOT"
	ErrFileNotFound      ErrorCode = "FILE_NOT_FOUND"
	ErrBinaryFile        ErrorCode = "BINARY_FILE"
	ErrPermissionDenied  ErrorCode = "PERMISSION_DENIED"
	ErrEditNotFound      ErrorCode = "EDIT_NOT_FOUND"
	ErrEditAmbiguous     ErrorCode = "EDIT_AMBIGUOUS"
	ErrPayloadTooLarge   ErrorCode = "PAYLOAD_TOO_LARGE"
	ErrJobNotFound       ErrorCode = "JOB_NOT_FOUND"
	ErrToolTimeout       ErrorCode = "TOOL_TIMEOUT"
	ErrToolCancelled     ErrorCode = "TOOL_CANCELLED"
	ErrInternalError     ErrorCode = "INTERNAL_ERROR"
)

// BashJobStatus represents the lifecycle state of a local background bash job.
type BashJobStatus string

const (
	JobStatusRunning   BashJobStatus = "running"
	JobStatusCompleted BashJobStatus = "completed"
	JobStatusFailed    BashJobStatus = "failed"
	JobStatusCancelled BashJobStatus = "cancelled"
	JobStatusTimedOut  BashJobStatus = "timed_out"
)

// Wire frame type discriminators.
const (
	FrameTypeHello      = "hello"
	FrameTypeHelloAck   = "hello_ack"
	FrameTypeToolCall   = "tool_call"
	FrameTypeToolResult = "tool_result"
	FrameTypeToolCancel = "tool_cancel"
	FrameTypeError      = "error"
)

// ProtocolError is a structured error inside tool_result or error frames.
type ProtocolError struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

func (e *ProtocolError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// FrameEnvelope peeks the discriminator of any incoming JSON frame.
type FrameEnvelope struct {
	Type string `json:"type"`
}

// WorkspaceInfo describes an authorized workspace directory exposed by the Agent.
type WorkspaceInfo struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// HelloFrame is sent by the Agent immediately after WebSocket upgrade.
type HelloFrame struct {
	Type            string          `json:"type"`
	ProtocolVersion int             `json:"protocol_version"`
	DeviceID        string          `json:"device_id,omitempty"`
	Name            string          `json:"name"`
	OS              string          `json:"os"`
	Arch            string          `json:"arch"`
	RootDir         string          `json:"root_dir"`
	Workspaces      []WorkspaceInfo `json:"workspaces,omitempty"`
	AgentVersion    string          `json:"agent_version"`
	Capabilities    []ToolName      `json:"capabilities"`
}

// HelloAckFrame is returned by UserHubDO once the session is registered.
type HelloAckFrame struct {
	Type                 string `json:"type"`
	ProtocolVersion      int    `json:"protocol_version"`
	DeviceID             string `json:"device_id"`
	UserID               string `json:"user_id"`
	Name                 string `json:"name"`
	IsDefault            bool   `json:"is_default"`
	ServerTime           string `json:"server_time"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
}

// ToolCallFrame requests execution of one of the 7 local Agent tools.
type ToolCallFrame struct {
	Type      string         `json:"type"`
	CallID    string         `json:"call_id"`
	Tool      ToolName       `json:"tool"`
	Args      map[string]any `json:"args"`
	TimeoutMs int            `json:"timeout_ms"`
}

// ToolResultFrame returns the outcome of a ToolCallFrame.
type ToolResultFrame struct {
	Type          string         `json:"type"`
	CallID        string         `json:"call_id"`
	OK            bool           `json:"ok"`
	Text          string         `json:"text,omitempty"`
	Data          map[string]any `json:"data,omitempty"`
	Error         *ProtocolError `json:"error,omitempty"`
	DurationMs    int64          `json:"duration_ms"`
	Truncated     bool           `json:"truncated,omitempty"`
	OriginalBytes int            `json:"original_bytes,omitempty"`
}

// ToolCancelFrame asks the Agent to abort an in-flight call_id.
type ToolCancelFrame struct {
	Type   string `json:"type"`
	CallID string `json:"call_id"`
	Reason string `json:"reason,omitempty"`
}

// ErrorFrame signals a protocol-level error outside a tool_result.
type ErrorFrame struct {
	Type    string    `json:"type"`
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	CallID  string    `json:"call_id,omitempty"`
	Fatal   bool      `json:"fatal,omitempty"`
}

// ============================================================================
// Tool Argument Types (mirroring MCP inputSchemas in docs/PROTOCOL.md)
// ============================================================================

type ReadArgs struct {
	Path      string `json:"path"`
	Workspace string `json:"workspace,omitempty"`
	Offset    int    `json:"offset,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Machine   string `json:"machine,omitempty"`
}

type GlobArgs struct {
	Pattern    string `json:"pattern"`
	Path       string `json:"path,omitempty"`
	Workspace  string `json:"workspace,omitempty"`
	MaxResults int    `json:"max_results,omitempty"`
	Machine    string `json:"machine,omitempty"`
}

type GrepArgs struct {
	Pattern         string `json:"pattern"`
	Path            string `json:"path,omitempty"`
	Workspace       string `json:"workspace,omitempty"`
	Glob            string `json:"glob,omitempty"`
	CaseInsensitive bool   `json:"case_insensitive,omitempty"`
	Literal         bool   `json:"literal,omitempty"`
	ContextLines    int    `json:"context_lines,omitempty"`
	MaxMatches      int    `json:"max_matches,omitempty"`
	Machine         string `json:"machine,omitempty"`
}

type WriteArgs struct {
	Path       string `json:"path"`
	Workspace  string `json:"workspace,omitempty"`
	Content    string `json:"content"`
	CreateDirs *bool  `json:"create_dirs,omitempty"`
	Reason     string `json:"reason"`
	Machine    string `json:"machine,omitempty"`
}

type EditArgs struct {
	Path       string `json:"path"`
	Workspace  string `json:"workspace,omitempty"`
	OldString  string `json:"old_string"`
	NewString  string `json:"new_string"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
	Reason     string `json:"reason"`
	Machine    string `json:"machine,omitempty"`
}

type BashArgs struct {
	Command       string `json:"command"`
	Cwd           string `json:"cwd,omitempty"`
	Workspace     string `json:"workspace,omitempty"`
	WaitSec       int    `json:"wait_sec,omitempty"`
	MaxRuntimeSec int    `json:"max_runtime_sec,omitempty"`
	Reason        string `json:"reason"`
	Machine       string `json:"machine,omitempty"`
}

type BashStatusArgs struct {
	JobID        string `json:"job_id"`
	WaitSec      int    `json:"wait_sec,omitempty"`
	StdoutOffset int    `json:"stdout_offset,omitempty"`
	StderrOffset int    `json:"stderr_offset,omitempty"`
	Cancel       bool   `json:"cancel,omitempty"`
	Machine      string `json:"machine,omitempty"`
}

// ============================================================================
// CLI Device Flow API Types
// ============================================================================

type DeviceCodeRequest struct {
	DeviceName   string `json:"device_name"`
	OS           string `json:"os,omitempty"`
	Arch         string `json:"arch,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
}

type DeviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type DeviceTokenRequest struct {
	DeviceCode string `json:"device_code"`
}

type DeviceTokenResponse struct {
	DeviceID    string `json:"device_id"`
	DeviceName  string `json:"device_name"`
	DeviceToken string `json:"device_token"`
	GatewayURL  string `json:"gateway_url"`
	UserEmail   string `json:"user_email,omitempty"`
}

type DeviceTokenErrorResponse struct {
	Error    string `json:"error"`
	Interval int    `json:"interval,omitempty"`
}

// ============================================================================
// UTF-8 Safe 64 KiB Output Truncation
// ============================================================================

// TruncateOutput caps text at maxBytes UTF-8 bytes without splitting any rune,
// appending the normative truncation notice defined in docs/PROTOCOL.md section 2.4.
func TruncateOutput(text string, maxBytes int) (out string, truncated bool, originalBytes int) {
	if maxBytes <= 0 {
		maxBytes = MaxToolOutputBytes
	}
	originalBytes = len(text)
	if originalBytes <= maxBytes {
		return text, false, originalBytes
	}

	buildFooter := func(kept int) string {
		return fmt.Sprintf("\n... [truncated: showing first %d bytes of %d total bytes]", kept, originalBytes)
	}

	budget := maxBytes - len(buildFooter(maxBytes))
	if budget < 0 {
		budget = 0
	}
	for budget > 0 && !utf8.RuneStart(text[budget]) {
		budget--
	}

	footer := buildFooter(budget)
	for budget > 0 && budget+len(footer) > maxBytes {
		budget--
		for budget > 0 && !utf8.RuneStart(text[budget]) {
			budget--
		}
		footer = buildFooter(budget)
	}

	return text[:budget] + footer, true, originalBytes
}
