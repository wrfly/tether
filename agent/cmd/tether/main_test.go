package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wrfly/tether/agent/internal/client"
	"github.com/wrfly/tether/agent/internal/config"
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

	origCommit := Commit
	Commit = "abc1234"
	out.Reset()
	if err := run([]string{"version"}, &out, &errBuf); err != nil {
		Commit = origCommit
		t.Fatalf("version with commit failed: %v", err)
	}
	Commit = origCommit
	if !strings.Contains(out.String(), "commit abc1234") || !strings.Contains(out.String(), "protocol v1") {
		t.Fatalf("unexpected version output with commit: %q", out.String())
	}

	out.Reset()
	if err := run([]string{"--help"}, &out, &errBuf); err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	if !strings.Contains(out.String(), "tether <command>") {
		t.Fatalf("unexpected help output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"login", "--help"}, &out, &errBuf); err != nil {
		t.Fatalf("login --help failed: %v", err)
	}
	if !strings.Contains(errBuf.String(), config.DefaultGatewayURL) {
		t.Fatalf("expected login --help to show default %s, got:\n%s", config.DefaultGatewayURL, errBuf.String())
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

func TestResolveLoginGatewayURLPrecedence(t *testing.T) {
	if got := resolveLoginGatewayURL("", "", "", ""); got != config.DefaultGatewayURL {
		t.Fatalf("default gateway mismatch: got %q, want %q", got, config.DefaultGatewayURL)
	}
	if got := resolveLoginGatewayURL("", "", "", "https://saved.example.com"); got != "https://saved.example.com" {
		t.Fatalf("saved gateway mismatch: got %q", got)
	}
	if got := resolveLoginGatewayURL("", "", "https://env.example.com", "https://saved.example.com"); got != "https://env.example.com" {
		t.Fatalf("env gateway mismatch: got %q", got)
	}
	if got := resolveLoginGatewayURL("", "https://flag.example.com", "https://env.example.com", "https://saved.example.com"); got != "https://flag.example.com" {
		t.Fatalf("gateway flag mismatch: got %q", got)
	}
	if got := resolveLoginGatewayURL("https://server.example.com", "https://flag.example.com", "https://env.example.com", "https://saved.example.com"); got != "https://server.example.com" {
		t.Fatalf("server flag mismatch: got %q", got)
	}
}

func TestRepeatedDirListFlag(t *testing.T) {
	var dirs dirListFlag
	if err := dirs.Set("/tmp/a"); err != nil {
		t.Fatalf("Set 1: %v", err)
	}
	if err := dirs.Set("web=/tmp/b"); err != nil {
		t.Fatalf("Set 2: %v", err)
	}
	if len(dirs) != 2 || dirs[0] != "/tmp/a" || dirs[1] != "web=/tmp/b" {
		t.Fatalf("unexpected dirListFlag values: %#v", dirs)
	}
	if err := dirs.Set("   "); err == nil {
		t.Fatalf("expected error on blank --dir value")
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"up", "--help"}, &out, &errBuf); err != nil {
		t.Fatalf("up --help failed: %v", err)
	}
	if !strings.Contains(errBuf.String(), "repeatable") {
		t.Fatalf("expected repeatable --dir help in up --help, got:\n%s", errBuf.String())
	}
}
