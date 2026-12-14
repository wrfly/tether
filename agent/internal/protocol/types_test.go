package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestWireFrameJSONAlignment(t *testing.T) {
	hello := HelloFrame{
		Type:            FrameTypeHello,
		ProtocolVersion: ProtocolVersion,
		Name:            "macbook",
		OS:              "darwin",
		Arch:            "arm64",
		RootDir:         "/Users/alice/workspace",
		AgentVersion:    "0.1.0",
		Capabilities:    AgentCapabilities,
	}

	raw, err := json.Marshal(hello)
	if err != nil {
		t.Fatalf("marshal hello: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}

	expectedKeys := []string{
		"type", "protocol_version", "name", "os", "arch",
		"root_dir", "agent_version", "capabilities",
	}
	for _, k := range expectedKeys {
		if _, ok := decoded[k]; !ok {
			t.Errorf("missing expected json field %q in HelloFrame", k)
		}
	}

	if len(AgentCapabilities) != 7 {
		t.Fatalf("expected 7 local agent capabilities, got %d", len(AgentCapabilities))
	}

	result := ToolResultFrame{
		Type:   FrameTypeToolResult,
		CallID: "call-123",
		OK:     false,
		Error: &ProtocolError{
			Code:    ErrPathOutsideRoot,
			Message: "escapes root",
		},
		DurationMs: 5,
	}
	resBytes, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal tool_result: %v", err)
	}
	var roundTrip ToolResultFrame
	if err := json.Unmarshal(resBytes, &roundTrip); err != nil {
		t.Fatalf("unmarshal tool_result: %v", err)
	}
	if roundTrip.Error == nil || roundTrip.Error.Code != ErrPathOutsideRoot {
		t.Fatalf("unexpected error round-trip: %+v", roundTrip.Error)
	}
}

func TestTruncateOutputUTF8Safe(t *testing.T) {
	small, truncated, orig := TruncateOutput("hello", MaxToolOutputBytes)
	if truncated || small != "hello" || orig != 5 {
		t.Fatalf("unexpected small output result: %q truncated=%v orig=%d", small, truncated, orig)
	}

	big := strings.Repeat("中", 30000) // 90,000 bytes
	out, truncated, orig := TruncateOutput(big, MaxToolOutputBytes)
	if !truncated {
		t.Fatalf("expected big output to be truncated")
	}
	if orig != 90000 {
		t.Fatalf("expected originalBytes=90000, got %d", orig)
	}
	if len(out) > MaxToolOutputBytes {
		t.Fatalf("output length %d exceeded cap %d", len(out), MaxToolOutputBytes)
	}
	if !utf8.ValidString(out) {
		t.Fatalf("truncated string is not valid UTF-8")
	}
	if !strings.Contains(out, "[truncated:") {
		t.Fatalf("missing truncation notice footer")
	}
}
