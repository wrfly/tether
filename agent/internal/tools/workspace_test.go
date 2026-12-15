package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
)

func TestParseWorkspaceSpecsAndNaming(t *testing.T) {
	// Default empty -> single "."
	specs, err := ParseWorkspaceSpecs(nil)
	if err != nil {
		t.Fatalf("ParseWorkspaceSpecs(nil): %v", err)
	}
	if len(specs) != 1 || specs[0].Path != "." || specs[0].Name != "" {
		t.Fatalf("unexpected default specs: %+v", specs)
	}

	// Explicit alias, plain paths, and paths containing '='
	specs, err = ParseWorkspaceSpecs([]string{
		"api=/tmp/api",
		"/tmp/web",
		"/tmp/dir=with=equals",
		"./rel=dir",
		"docs=./docs",
	})
	if err != nil {
		t.Fatalf("ParseWorkspaceSpecs valid: %v", err)
	}
	if len(specs) != 5 {
		t.Fatalf("expected 5 specs, got %d", len(specs))
	}
	if specs[0] != (WorkspaceSpec{Name: "api", Path: "/tmp/api"}) {
		t.Fatalf("spec[0] mismatch: %+v", specs[0])
	}
	if specs[1] != (WorkspaceSpec{Name: "", Path: "/tmp/web"}) {
		t.Fatalf("spec[1] mismatch: %+v", specs[1])
	}
	if specs[2] != (WorkspaceSpec{Name: "", Path: "/tmp/dir=with=equals"}) {
		t.Fatalf("spec[2] mismatch: %+v", specs[2])
	}
	if specs[3] != (WorkspaceSpec{Name: "", Path: "./rel=dir"}) {
		t.Fatalf("spec[3] mismatch: %+v", specs[3])
	}
	if specs[4] != (WorkspaceSpec{Name: "docs", Path: "./docs"}) {
		t.Fatalf("spec[4] mismatch: %+v", specs[4])
	}

	// Invalid specs rejected
	invalid := []string{
		"",
		"   ",
		"=/tmp/x",
		"api=",
		".=/tmp/x",
		"..=/tmp/x",
		"bad\nname=/tmp/x",
		"/tmp/bad\x00dir",
	}
	for _, raw := range invalid {
		if _, err := ParseWorkspaceSpec(raw); err == nil {
			t.Fatalf("expected error for invalid workspace spec %q", raw)
		}
	}

	// ResolveAbsWorkspaceArg preserves alias while resolving relative path
	absArg, err := ResolveAbsWorkspaceArg("web=./sub")
	if err != nil {
		t.Fatalf("ResolveAbsWorkspaceArg: %v", err)
	}
	if !strings.HasPrefix(absArg, "web=") || !filepath.IsAbs(strings.TrimPrefix(absArg, "web=")) {
		t.Fatalf("unexpected abs arg: %q", absArg)
	}
	if ExtractDirPath(absArg) != strings.TrimPrefix(absArg, "web=") {
		t.Fatalf("ExtractDirPath mismatch for %q", absArg)
	}
}

func TestMultiPathGuardDeduplicationAndAliases(t *testing.T) {
	base := t.TempDir()
	dir1 := filepath.Join(base, "org1", "app")
	dir2 := filepath.Join(base, "org2", "app")
	dir3 := filepath.Join(base, "org3", "app")
	dir4 := filepath.Join(base, "other")
	for _, d := range []string{dir1, dir2, dir3, dir4} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Duplicate basenames auto-suffix (-2, -3); duplicate identical unnamed path deduplicated.
	guard, err := NewMultiPathGuard(
		WorkspaceSpec{Path: dir1},
		WorkspaceSpec{Path: dir2},
		WorkspaceSpec{Path: dir1}, // duplicate unnamed canonical path -> deduped
		WorkspaceSpec{Path: dir3},
	)
	if err != nil {
		t.Fatalf("NewMultiPathGuard: %v", err)
	}
	ws := guard.Workspaces()
	if len(ws) != 3 {
		t.Fatalf("expected 3 workspaces, got %+v", ws)
	}
	if ws[0].Name != "app" || ws[1].Name != "app-2" || ws[2].Name != "app-3" {
		t.Fatalf("unexpected auto-dedup names: %+v", ws)
	}

	// Explicit name takes priority over unnamed basename collision.
	guard2, err := NewMultiPathGuard(
		WorkspaceSpec{Path: dir1},
		WorkspaceSpec{Name: "app", Path: dir4},
	)
	if err != nil {
		t.Fatalf("NewMultiPathGuard explicit collision: %v", err)
	}
	ws2 := guard2.Workspaces()
	if ws2[0].Name != "app-2" || ws2[1].Name != "app" {
		t.Fatalf("expected explicit 'app' reserved and unnamed suffixed 'app-2', got %+v", ws2)
	}

	// Duplicate explicit names must fail.
	if _, err := NewMultiPathGuard(
		WorkspaceSpec{Name: "svc", Path: dir1},
		WorkspaceSpec{Name: "svc", Path: dir2},
	); err == nil {
		t.Fatalf("expected error on duplicate explicit workspace names")
	}
}

func TestMultiPathGuardSecurityBoundaries(t *testing.T) {
	base := t.TempDir()
	wsA := filepath.Join(base, "a")
	wsAB := filepath.Join(base, "ab") // prefix trap: shares "/.../a" prefix with wsA!
	wsB := filepath.Join(base, "b")
	secret := filepath.Join(base, "secret")
	for _, d := range []string{wsA, wsAB, wsB, secret} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(wsA, "a.txt"), []byte("in-a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsAB, "trap.txt"), []byte("prefix-trap"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsB, "b.txt"), []byte("in-b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secret, "key.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink inside wsB escaping to secret, plus dangling symlink escaping to secret.
	if err := os.Symlink(secret, filepath.Join(wsB, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(secret, "future"), filepath.Join(wsB, "dangling_out")); err != nil {
		t.Fatal(err)
	}

	guard, err := NewMultiPathGuard(
		WorkspaceSpec{Name: "a", Path: wsA},
		WorkspaceSpec{Name: "b", Path: wsB},
	)
	if err != nil {
		t.Fatalf("NewMultiPathGuard: %v", err)
	}

	// Prefix trap (/tmp/.../ab) MUST be rejected with PATH_OUTSIDE_ROOT (existing & non-existent).
	_, _, err = guard.ResolveExisting("", filepath.Join(wsAB, "trap.txt"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveExisting("", filepath.Join(wsAB, "nonexistent.txt"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveForWrite("", filepath.Join(wsAB, "new.txt"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Traversal via .. escaping wsA (even toward wsB or secret) MUST be rejected.
	_, _, err = guard.ResolveExisting("", "../secret/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveExisting("", "../b/b.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveExisting("a", "../b/b.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveExisting("", "b/../../secret/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Explicit workspace="a" with absolute path inside wsB MUST be rejected.
	_, _, err = guard.ResolveExisting("a", filepath.Join(wsB, "b.txt"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Symlink escape (existing & dangling) via workspace, prefix, and absolute path MUST be rejected.
	_, _, err = guard.ResolveExisting("b", "escape/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveExisting("", "b/escape/key.txt")
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveExisting("", filepath.Join(wsB, "escape", "key.txt"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveForWrite("", filepath.Join(wsB, "dangling_out", "pwn.txt"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)
	_, _, err = guard.ResolveExisting("", filepath.Join(wsB, "dangling_out", "pwn.txt"))
	assertProtocolError(t, err, protocol.ErrPathOutsideRoot)

	// Absolute path inside wsA and wsB succeeds.
	gotA, gotWSA, err := guard.ResolveExisting("", filepath.Join(wsA, "a.txt"))
	if err != nil || gotWSA.Name != "a" || filepath.Base(gotA) != "a.txt" {
		t.Fatalf("expected wsA match, got path=%q ws=%v err=%v", gotA, gotWSA, err)
	}
	gotB, gotWSB, err := guard.ResolveExisting("", filepath.Join(wsB, "b.txt"))
	if err != nil || gotWSB.Name != "b" || filepath.Base(gotB) != "b.txt" {
		t.Fatalf("expected wsB match, got path=%q ws=%v err=%v", gotB, gotWSB, err)
	}
}

func TestMultiWorkspaceToolsAddressingAndBashCwd(t *testing.T) {
	base := t.TempDir()
	apiDir := filepath.Join(base, "api")
	webDir := filepath.Join(base, "web")
	outsideDir := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(apiDir, "pkg"), filepath.Join(webDir, "src"), outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(apiDir, "main.go"), []byte("package main\n// API_NEEDLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "src", "app.ts"), []byte("export const x = 'WEB_NEEDLE';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "nope.txt"), []byte("OUTSIDE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(webDir, "leak")); err != nil {
		t.Fatal(err)
	}

	exec, err := NewLocalExecutorWithWorkspaces(
		[]WorkspaceSpec{
			{Name: "api", Path: apiDir},
			{Name: "web", Path: webDir},
		},
		LocalExecutorOptions{
			JobManagerOptions: JobManagerOptions{
				DefaultWait:     3 * time.Second,
				KillGracePeriod: 100 * time.Millisecond,
			},
		},
	)
	if err != nil {
		t.Fatalf("NewLocalExecutorWithWorkspaces: %v", err)
	}
	defer exec.Shutdown()

	// 1. Default relative path falls back to primary workspace (api).
	res := mustExec(t, exec, protocol.ToolRead, map[string]any{"path": "main.go"})
	if !res.OK || !strings.Contains(res.Text, "API_NEEDLE") || !strings.Contains(res.Text, "# api/main.go") {
		t.Fatalf("default workspace read failed: %+v", res)
	}

	// 2. Explicit workspace param reads from web.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"workspace": "web", "path": "src/app.ts"})
	if !res.OK || !strings.Contains(res.Text, "WEB_NEEDLE") || !strings.Contains(res.Text, "# web/src/app.ts") {
		t.Fatalf("explicit workspace read failed: %+v", res)
	}

	// 3. <workspace>/<subpath> prefix reads from web without workspace param.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"path": "web/src/app.ts"})
	if !res.OK || !strings.Contains(res.Text, "WEB_NEEDLE") {
		t.Fatalf("prefix workspace read failed: %+v", res)
	}

	// 4. Absolute path inside web works without workspace param.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"path": filepath.Join(webDir, "src", "app.ts")})
	if !res.OK || !strings.Contains(res.Text, "WEB_NEEDLE") {
		t.Fatalf("absolute path read failed: %+v", res)
	}

	// 5. Missing relative path in default workspace includes available workspaces hint.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"path": "src/app.ts"})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrFileNotFound {
		t.Fatalf("expected FILE_NOT_FOUND, got %+v", res)
	}
	if !strings.Contains(res.Error.Message, "api") || !strings.Contains(res.Error.Message, "web") {
		t.Fatalf("expected available workspaces in FILE_NOT_FOUND message, got: %s", res.Error.Message)
	}

	// 6. Unknown workspace returns INVALID_ARGUMENT with available workspaces list.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"workspace": "unknown", "path": "main.go"})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrInvalidArgument || !strings.Contains(res.Error.Message, "web") {
		t.Fatalf("expected INVALID_ARGUMENT with workspace hint, got %+v", res)
	}

	// 7. Write & Edit in second workspace via workspace param and <workspace>/<subpath>.
	res = mustExec(t, exec, protocol.ToolWrite, map[string]any{
		"workspace": "web",
		"path":      "notes/hello.txt",
		"content":   "hello v1\n",
		"reason":    "test write in second workspace",
	})
	if !res.OK || res.Data["path"] != "web/notes/hello.txt" {
		t.Fatalf("write in web failed: %+v", res)
	}
	res = mustExec(t, exec, protocol.ToolEdit, map[string]any{
		"path":       "web/notes/hello.txt",
		"old_string": "v1",
		"new_string": "v2",
		"reason":     "test edit via prefix",
	})
	if !res.OK || !strings.Contains(res.Text, "web/notes/hello.txt") {
		t.Fatalf("edit via prefix failed: %+v", res)
	}

	// 8. Glob & Grep in second workspace skip escaping symlinks and return prefixed paths.
	res = mustExec(t, exec, protocol.ToolGlob, map[string]any{
		"workspace": "web",
		"pattern":   "**/*",
	})
	if !res.OK || !strings.Contains(res.Text, "web/src/app.ts") || strings.Contains(res.Text, "nope.txt") {
		t.Fatalf("glob in web unexpected output: %+v", res)
	}
	res = mustExec(t, exec, protocol.ToolGrep, map[string]any{
		"path":    "web",
		"pattern": "WEB_NEEDLE|OUTSIDE",
	})
	if !res.OK || !strings.Contains(res.Text, "web/src/app.ts:1:") || strings.Contains(res.Text, "OUTSIDE") {
		t.Fatalf("grep in web unexpected output: %+v", res)
	}

	// 9. Ambiguity detection: create api/web/src/app.ts so "web/src/app.ts" matches BOTH api and web!
	if err := os.MkdirAll(filepath.Join(apiDir, "web", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(apiDir, "web", "src", "app.ts"), []byte("SHADOW"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"path": "web/src/app.ts"})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrInvalidArgument || !strings.Contains(res.Error.Message, "ambiguous") {
		t.Fatalf("expected ambiguity error, got %+v", res)
	}
	// Disambiguated explicitly with workspace="api" or workspace="web" succeeds.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"workspace": "api", "path": "web/src/app.ts"})
	if !res.OK || !strings.Contains(res.Text, "SHADOW") {
		t.Fatalf("disambiguated api read failed: %+v", res)
	}

	// 10. Bash cross-workspace cwd: default (api), explicit workspace (web), subdir cwd, absolute cwd, and outside rejected.
	realApiDir, _ := filepath.EvalSymlinks(apiDir)
	realWebDir, _ := filepath.EvalSymlinks(webDir)
	realWebSrc, _ := filepath.EvalSymlinks(filepath.Join(webDir, "src"))

	res = mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "pwd -P",
		"reason":  "verify default cwd",
	})
	if !res.OK || !strings.Contains(res.Text, realApiDir) {
		t.Fatalf("expected default bash cwd %q, got: %+v", realApiDir, res)
	}

	res = mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command":   "pwd -P",
		"workspace": "web",
		"reason":    "verify web workspace cwd",
	})
	if !res.OK || !strings.Contains(res.Text, realWebDir) {
		t.Fatalf("expected web bash cwd %q, got: %+v", realWebDir, res)
	}

	res = mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command":   "pwd -P",
		"workspace": "web",
		"cwd":       "src",
		"reason":    "verify web/src cwd",
	})
	if !res.OK || !strings.Contains(res.Text, realWebSrc) {
		t.Fatalf("expected web/src bash cwd %q, got: %+v", realWebSrc, res)
	}

	res = mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "pwd -P",
		"cwd":     filepath.Join(webDir, "src"),
		"reason":  "verify abs cwd in second workspace",
	})
	if !res.OK || !strings.Contains(res.Text, realWebSrc) {
		t.Fatalf("expected abs bash cwd %q, got: %+v", realWebSrc, res)
	}

	res = mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "pwd -P",
		"cwd":     outsideDir,
		"reason":  "attempt outside cwd",
	})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrPathOutsideRoot {
		t.Fatalf("expected PATH_OUTSIDE_ROOT for outside bash cwd, got %+v", res)
	}
}
