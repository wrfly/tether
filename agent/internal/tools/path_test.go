package tools

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wrfly/tether/agent/internal/protocol"
)

func TestPathGuardContainment(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	outside := filepath.Join(base, "secret")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	insideFile := filepath.Join(root, "hello.txt")
	outsideFile := filepath.Join(outside, "key.txt")
	if err := os.WriteFile(insideFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink inside root pointing outside root must be rejected.
	escapeLink := filepath.Join(root, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}

	guard, err := NewPathGuard(root)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	// Valid existing file.
	got, err := guard.ResolveExisting("hello.txt")
	if err != nil {
		t.Fatalf("ResolveExisting valid file: %v", err)
	}
	if filepath.Base(got) != "hello.txt" {
		t.Fatalf("unexpected resolved path: %s", got)
	}

	// Traversal via ..
	_, err = guard.ResolveExisting("../secret/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Traversal via symlink inside root.
	_, err = guard.ResolveExisting("escape/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Write target through symlink escaping root must also be rejected.
	_, err = guard.ResolveForWrite("escape/new.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// New nested file inside root is allowed.
	newPath, err := guard.ResolveForWrite("sub/dir/new.txt")
	if err != nil {
		t.Fatalf("ResolveForWrite valid nested file: %v", err)
	}
	if !filepath.IsAbs(newPath) {
		t.Fatalf("expected abs path, got %q", newPath)
	}
}

func assertProtocolError(t *testing.T, err error, want protocol.ErrorCode) {
	t.Helper()
	var pe *protocol.ProtocolError
	if !errors.As(err, &pe) {
		t.Fatalf("expected ProtocolError %q, got %v", want, err)
	}
	if pe.Code != want {
		t.Fatalf("expected code %q, got %q (%s)", want, pe.Code, pe.Message)
	}
}
