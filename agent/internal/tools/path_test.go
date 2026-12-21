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

	// Dangling symlink inside root pointing to non-existent path outside root.
	danglingEscape := filepath.Join(root, "dangling_out")
	if err := os.Symlink(filepath.Join(outside, "future_dir"), danglingEscape); err != nil {
		t.Fatal(err)
	}

	// Dangling symlink pointing to non-existent file inside root.
	danglingInside := filepath.Join(root, "dangling_in")
	if err := os.Symlink(filepath.Join(root, "inside_target.txt"), danglingInside); err != nil {
		t.Fatal(err)
	}

	// Symlink inside root pointing to a valid subdirectory inside root.
	subDir := filepath.Join(root, "real_sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	insideLink := filepath.Join(root, "link_sub")
	if err := os.Symlink(subDir, insideLink); err != nil {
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

	// Non-existent file inside root -> FILE_NOT_FOUND.
	_, err = guard.ResolveExisting("missing.txt")
	assertProtocolError(t, err, protocol.ErrFileNotFound)

	// Non-existent file outside root -> PATH_OUTSIDE_ROOT (do not leak existence).
	_, err = guard.ResolveExisting("../secret/does_not_exist.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Traversal via ..
	_, err = guard.ResolveExisting("../secret/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Absolute path outside root.
	_, err = guard.ResolveExisting(outsideFile)
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Traversal via symlink inside root.
	_, err = guard.ResolveExisting("escape/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Write target through symlink escaping root must also be rejected.
	_, err = guard.ResolveForWrite("escape/new.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Multi-level nested write through symlink escaping root.
	_, err = guard.ResolveForWrite("escape/a/b/c/new.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Dangling symlink escaping root must be rejected on write and read.
	_, err = guard.ResolveForWrite("dangling_out/file.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, err = guard.ResolveForWrite("dangling_out")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, err = guard.ResolveExisting("dangling_out/file.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Dangling symlink pointing inside root resolves inside root for write.
	p, err := guard.ResolveForWrite("dangling_in")
	if err != nil {
		t.Fatalf("ResolveForWrite dangling_in: %v", err)
	}
	if filepath.Base(p) != "inside_target.txt" {
		t.Fatalf("expected inside_target.txt, got %q", p)
	}

	// Valid symlink staying inside root.
	p, err = guard.ResolveForWrite("link_sub/new.txt")
	if err != nil {
		t.Fatalf("ResolveForWrite link_sub/new.txt: %v", err)
	}
	if filepath.Base(filepath.Dir(p)) != "real_sub" {
		t.Fatalf("expected real_sub parent, got %q", p)
	}

	// MkdirAll refuses to create directories through an escaping symlink.
	_, err = guard.MkdirAll("escape/sub1/sub2")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	if _, statErr := os.Stat(filepath.Join(outside, "sub1")); !os.IsNotExist(statErr) {
		t.Fatalf("MkdirAll created directory outside root!")
	}

	// New nested file inside root is allowed.
	newPath, err := guard.ResolveForWrite("sub/dir/new.txt")
	if err != nil {
		t.Fatalf("ResolveForWrite valid nested file: %v", err)
	}
	if !filepath.IsAbs(newPath) {
		t.Fatalf("expected abs path, got %q", newPath)
	}
}

func TestPathGuardRootSlashAllowed(t *testing.T) {
	guard, err := NewPathGuard("/")
	if err != nil {
		t.Fatalf("NewPathGuard('/'): %v", err)
	}
	if guard.Root() != "/" {
		t.Fatalf("expected root '/', got %q", guard.Root())
	}

	tmp := t.TempDir()
	f := filepath.Join(tmp, "allowed.txt")
	if err := os.WriteFile(f, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := guard.ResolveExisting(f)
	if err != nil {
		t.Fatalf("ResolveExisting under '/': %v", err)
	}
	if filepath.Base(got) != "allowed.txt" {
		t.Fatalf("unexpected resolved path: %q", got)
	}

	w, err := guard.ResolveForWrite(filepath.Join(tmp, "nested", "new.txt"))
	if err != nil {
		t.Fatalf("ResolveForWrite under '/': %v", err)
	}
	if filepath.Base(w) != "new.txt" {
		t.Fatalf("unexpected write path: %q", w)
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

func TestPathGuardResolveForWriteDanglingSymlinkThroughSymlinkedDir(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	outside := filepath.Join(base, "secret")
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "deep", "x", "y"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	// Symlink inside deep subdir pointing shallower to root, plus a dangling relative symlink at root
	// pointing outside root (../secret/pwn.txt). Without EvalSymlinks(filepath.Dir(cur)),
	// filepath.Join("root/a/b/up_link", "../secret/pwn.txt") textually collapses to
	// "root/a/b/secret/pwn.txt" and falsely appears inside root!
	if err := os.Symlink(root, filepath.Join(root, "a", "b", "up_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "secret", "pwn.txt"), filepath.Join(root, "dangling_escape")); err != nil {
		t.Fatal(err)
	}

	// Reverse valid case: symlink shortcut to deep/x/y containing a dangling relative symlink ../../ok.txt,
	// whose true physical target is root/deep/ok.txt (inside root).
	if err := os.Symlink(filepath.Join(root, "deep", "x", "y"), filepath.Join(root, "short")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "ok.txt"), filepath.Join(root, "deep", "x", "y", "dangling_ok")); err != nil {
		t.Fatal(err)
	}

	guard, err := NewPathGuard(root)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	_, err = guard.ResolveForWrite("a/b/up_link/dangling_escape")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// MultiPathGuard absolute path path-resolution uses resolveCanonicalForWrite and must also reject it.
	multiGuard, err := NewMultiPathGuard(WorkspaceSpec{Path: root})
	if err != nil {
		t.Fatalf("NewMultiPathGuard: %v", err)
	}
	_, _, err = multiGuard.ResolveForWrite("", filepath.Join(root, "a", "b", "up_link", "dangling_escape"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	got, err := guard.ResolveForWrite("short/dangling_ok")
	if err != nil {
		t.Fatalf("ResolveForWrite short/dangling_ok: %v", err)
	}
	want := filepath.Join(guard.Root(), "deep", "ok.txt")
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}
