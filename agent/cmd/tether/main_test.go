package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wrfly/tether/agent/internal/client"
	"github.com/wrfly/tether/agent/internal/service"
)

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"version"}, &out, &errBuf); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(out.String(), "protocol v1") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if err := run([]string{"--help"}, &out, &errBuf); err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	if !strings.Contains(out.String(), "tether <command>") {
		t.Fatalf("unexpected help output: %q", out.String())
	}

	out.Reset()
	if err := run([]string{"service", "--help"}, &out, &errBuf); err != nil {
		t.Fatalf("service --help failed: %v", err)
	}
	if !strings.Contains(out.String(), "tether service install") {
		t.Fatalf("unexpected service help output: %q", out.String())
	}

	if err := run([]string{"unknown-cmd"}, &out, &errBuf); err == nil {
		t.Fatalf("expected error on unknown command")
	}
}

func TestExitCodeForError(t *testing.T) {
	if got := exitCodeForError(nil); got != 0 {
		t.Fatalf("expected exit code 0 for nil, got %d", got)
	}
	if got := exitCodeForError(errors.New("generic failure")); got != 1 {
		t.Fatalf("expected exit code 1 for generic error, got %d", got)
	}

	fatalErrors := []error{
		client.ErrUnauthorized,
		client.ErrDeviceRevoked,
		client.ErrSessionSuperseded,
		client.ErrProtocolFatal,
		fmt.Errorf("wrapped: %w", client.ErrDeviceRevoked),
	}
	for _, err := range fatalErrors {
		if got := exitCodeForError(err); got != service.FatalExitCode {
			t.Fatalf("expected fatal exit code %d for %v, got %d", service.FatalExitCode, err, got)
		}
	}
}
