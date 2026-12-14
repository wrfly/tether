package main

import (
	"bytes"
	"strings"
	"testing"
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
