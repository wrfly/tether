package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/wrfly/tether/agent/internal/protocol"
)

func mustExec(t *testing.T, exec *LocalExecutor, tool protocol.ToolName, args map[string]any) protocol.ToolResultFrame {
	t.Helper()
	res := exec.Execute(context.Background(), protocol.ToolCallFrame{
		Type:   protocol.FrameTypeToolCall,
		CallID: "call-1",
		Tool:   tool,
		Args:   args,
	})
	return res
}

func TestReadTool(t *testing.T) {
	root := t.TempDir()
	exec, err := NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	// Normal UTF-8 multi-line file.
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("alpha\nbeta\ngamma\ndelta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := mustExec(t, exec, protocol.ToolRead, map[string]any{
		"path":   "notes.txt",
		"offset": 2,
		"limit":  2,
	})
	if !res.OK {
		t.Fatalf("read failed: %+v", res.Error)
	}
	want := "# notes.txt (lines 2-3 of 4)\n2: beta\n3: gamma"
	if res.Text != want {
		t.Fatalf("read text mismatch:\ngot:\n%s\nwant:\n%s", res.Text, want)
	}
	if res.Data["total_lines"] != 4 || res.Data["start_line"] != 2 || res.Data["end_line"] != 3 {
		t.Fatalf("unexpected read metadata: %+v", res.Data)
	}

	// Binary file must be rejected with BINARY_FILE.
	if err := os.WriteFile(filepath.Join(root, "bin.dat"), []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02}, 0o644); err != nil {
		t.Fatal(err)
	}
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"path": "bin.dat"})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrBinaryFile {
		t.Fatalf("expected BINARY_FILE, got %+v", res)
	}

	// Large multi-byte UTF-8 file must truncate cleanly at <= 64 KiB without splitting runes.
	bigLine := strings.Repeat("你好世界", 6) + "\n" // 73 bytes per line
	bigContent := strings.Repeat(bigLine, 1500)   // ~109 KiB within limit=2000
	if err := os.WriteFile(filepath.Join(root, "big.txt"), []byte(bigContent), 0o644); err != nil {
		t.Fatal(err)
	}
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"path": "big.txt", "limit": 2000})
	if !res.OK {
		t.Fatalf("read big failed: %+v", res.Error)
	}
	if !res.Truncated {
		t.Fatalf("expected big read to be truncated")
	}
	if len(res.Text) > protocol.MaxToolOutputBytes {
		t.Fatalf("output %d exceeded 64KiB", len(res.Text))
	}
	if !utf8.ValidString(res.Text) {
		t.Fatalf("truncated read output is invalid UTF-8")
	}
	if res.OriginalBytes <= protocol.MaxToolOutputBytes {
		t.Fatalf("expected OriginalBytes > 64KiB, got %d", res.OriginalBytes)
	}

	// Invalid offset=0 rejected.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{"path": "notes.txt", "offset": 0})
	if res.OK || res.Error.Code != protocol.ErrInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for offset=0, got %+v", res)
	}
}

func TestGlobTool(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	f1 := filepath.Join(root, "main.go")
	f2 := filepath.Join(root, "a", "util.go")
	f3 := filepath.Join(root, "a", "b", "deep.ts")
	f4 := filepath.Join(outside, "leak.go")
	for _, f := range []string{f1, f2, f3, f4} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Deterministic modification times: f3 newest, f2 middle, f1 oldest.
	now := time.Now()
	_ = os.Chtimes(f1, now.Add(-3*time.Hour), now.Add(-3*time.Hour))
	_ = os.Chtimes(f2, now.Add(-2*time.Hour), now.Add(-2*time.Hour))
	_ = os.Chtimes(f3, now.Add(-1*time.Hour), now.Add(-1*time.Hour))

	// Escaping symlink inside root must be skipped silently by glob.
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	exec, err := NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	// Recursive ** + brace expansion {go,ts}.
	res := mustExec(t, exec, protocol.ToolGlob, map[string]any{
		"pattern": "**/*.{go,ts}",
	})
	if !res.OK {
		t.Fatalf("glob failed: %+v", res.Error)
	}
	lines := strings.Split(res.Text, "\n")
	want := []string{"a/b/deep.ts", "a/util.go", "main.go"}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("glob order/results mismatch: got %v, want %v", lines, want)
	}

	// max_results capping.
	res = mustExec(t, exec, protocol.ToolGlob, map[string]any{
		"pattern":     "**/*",
		"max_results": 2,
	})
	if !res.OK {
		t.Fatalf("glob max_results failed: %+v", res.Error)
	}
	if res.Data["capped"] != true || res.Data["returned"] != 2 || res.Data["total_matches"] != 3 {
		t.Fatalf("unexpected glob cap metadata: %+v", res.Data)
	}
	if !strings.Contains(res.Text, "showing 2 of 3 matches") {
		t.Fatalf("missing cap footer in %q", res.Text)
	}
}

func TestGlobSkipsDotGitAndEnforcesScanCaps(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "objects"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("gitcfg"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "objects", "abc"), []byte("obj"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		name := filepath.Join(root, "file_"+string(rune('a'+i))+".txt")
		if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	exec, err := NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	// Default glob skips .git directory.
	res := mustExec(t, exec, protocol.ToolGlob, map[string]any{"pattern": "**/*"})
	if !res.OK {
		t.Fatalf("glob failed: %+v", res.Error)
	}
	if strings.Contains(res.Text, ".git/") {
		t.Fatalf("expected .git to be skipped by default, got:\n%s", res.Text)
	}
	if res.Data["total_matches"] != 6 {
		t.Fatalf("expected 6 non-.git matches, got %+v", res.Data)
	}

	// Explicit .git pattern still finds .git files.
	res = mustExec(t, exec, protocol.ToolGlob, map[string]any{"pattern": ".git/**"})
	if !res.OK || !strings.Contains(res.Text, ".git/config") {
		t.Fatalf("expected explicit .git/** pattern to match .git/config, got %+v", res)
	}

	// Candidate cap stops walk early and sets scan_capped=true.
	origCand := maxGlobCandidates
	maxGlobCandidates = 3
	t.Cleanup(func() { maxGlobCandidates = origCand })

	res = mustExec(t, exec, protocol.ToolGlob, map[string]any{"pattern": "**/*.txt"})
	if !res.OK {
		t.Fatalf("glob with candidate cap failed: %+v", res.Error)
	}
	if res.Data["capped"] != true || res.Data["scan_capped"] != true || res.Data["total_matches"] != 3 {
		t.Fatalf("expected scan_capped candidate limit=3, got %+v", res.Data)
	}
	if !strings.Contains(res.Text, "scan limit reached") {
		t.Fatalf("expected scan limit note in text:\n%s", res.Text)
	}

	// Entry scan cap also stops walk early.
	maxGlobCandidates = origCand
	origEntries := maxGlobScannedEntries
	maxGlobScannedEntries = 2
	t.Cleanup(func() { maxGlobScannedEntries = origEntries })

	res = mustExec(t, exec, protocol.ToolGlob, map[string]any{"pattern": "**/*.txt"})
	if !res.OK {
		t.Fatalf("glob with entry cap failed: %+v", res.Error)
	}
	if res.Data["capped"] != true || res.Data["scan_capped"] != true {
		t.Fatalf("expected scan_capped entry limit, got %+v", res.Data)
	}
}

func TestGrepTool(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	// .git file should be skipped by default.
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("NEEDLE inside git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Binary file should be skipped.
	if err := os.WriteFile(filepath.Join(root, "src", "bin.go"), append([]byte{0x00}, []byte("NEEDLE in binary")...), 0o644); err != nil {
		t.Fatal(err)
	}
	// Text files.
	if err := os.WriteFile(filepath.Join(root, "src", "app.go"), []byte("line1\nfind needle here\nline3\nline4\nline5\nNEEDLE again\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "readme.md"), []byte("needle in markdown\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	exec, err := NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	res := mustExec(t, exec, protocol.ToolGrep, map[string]any{
		"pattern":          "needle",
		"glob":             "*.go",
		"case_insensitive": true,
		"context_lines":    1,
	})
	if !res.OK {
		t.Fatalf("grep failed: %+v", res.Error)
	}
	if res.Data["matches"] != 2 {
		t.Fatalf("expected 2 matches, got %+v\ntext:\n%s", res.Data, res.Text)
	}
	if strings.Contains(res.Text, ".git") || strings.Contains(res.Text, "bin.go") || strings.Contains(res.Text, "readme.md") {
		t.Fatalf("grep included skipped/filtered files:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "src/app.go-1-line1") ||
		!strings.Contains(res.Text, "src/app.go:2:find needle here") ||
		!strings.Contains(res.Text, "src/app.go-3-line3") ||
		!strings.Contains(res.Text, "--") ||
		!strings.Contains(res.Text, "src/app.go:6:NEEDLE again") {
		t.Fatalf("unexpected grep context formatting:\n%s", res.Text)
	}

	// Literal mode should not treat regex metacharacters as regex.
	res = mustExec(t, exec, protocol.ToolGrep, map[string]any{
		"pattern": "find [a-z]+",
		"literal": true,
	})
	if !res.OK || res.Data["matches"] != 0 {
		t.Fatalf("expected 0 literal matches, got %+v", res)
	}
}

func TestWriteAndEditTools(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "ws")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	exec, err := NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	// Write nested new file atomically.
	res := mustExec(t, exec, protocol.ToolWrite, map[string]any{
		"path":    "nested/dir/hello.txt",
		"content": "one\ntwo\nthree\ntwo\n",
		"reason":  "create fixture",
	})
	if !res.OK {
		t.Fatalf("write failed: %+v", res.Error)
	}
	if res.Data["created"] != true {
		t.Fatalf("expected created=true, got %+v", res.Data)
	}

	// Write exceeding 1 MiB rejected.
	res = mustExec(t, exec, protocol.ToolWrite, map[string]any{
		"path":    "too_big.txt",
		"content": strings.Repeat("a", protocol.MaxWriteContentBytes+1),
		"reason":  "test limit",
	})
	if res.OK || res.Error.Code != protocol.ErrPayloadTooLarge {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", res)
	}

	// Write through escaping symlink rejected.
	res = mustExec(t, exec, protocol.ToolWrite, map[string]any{
		"path":    "escape/pwned.txt",
		"content": "nope",
		"reason":  "escape attempt",
	})
	if res.OK || res.Error.Code != protocol.ErrPathOutsideRoot {
		t.Fatalf("expected PATH_OUTSIDE_ROOT, got %+v", res)
	}

	// Edit ambiguous match (2 occurrences of "two") fails with EDIT_AMBIGUOUS.
	res = mustExec(t, exec, protocol.ToolEdit, map[string]any{
		"path":       "nested/dir/hello.txt",
		"old_string": "two",
		"new_string": "TWO",
		"reason":     "test ambiguous",
	})
	if res.OK || res.Error.Code != protocol.ErrEditAmbiguous {
		t.Fatalf("expected EDIT_AMBIGUOUS, got %+v", res)
	}

	// Edit not found fails with EDIT_NOT_FOUND.
	res = mustExec(t, exec, protocol.ToolEdit, map[string]any{
		"path":       "nested/dir/hello.txt",
		"old_string": "missing",
		"new_string": "x",
		"reason":     "test not found",
	})
	if res.OK || res.Error.Code != protocol.ErrEditNotFound {
		t.Fatalf("expected EDIT_NOT_FOUND, got %+v", res)
	}

	// Edit with replace_all=true succeeds and returns unified diff.
	res = mustExec(t, exec, protocol.ToolEdit, map[string]any{
		"path":        "nested/dir/hello.txt",
		"old_string":  "two",
		"new_string":  "TWO",
		"replace_all": true,
		"reason":      "replace all twos",
	})
	if !res.OK {
		t.Fatalf("edit replace_all failed: %+v", res.Error)
	}
	if res.Data["replacements"] != 2 {
		t.Fatalf("expected 2 replacements, got %+v", res.Data)
	}
	if !strings.Contains(res.Text, "--- a/nested/dir/hello.txt") ||
		!strings.Contains(res.Text, "+++ b/nested/dir/hello.txt") ||
		!strings.Contains(res.Text, "-two") ||
		!strings.Contains(res.Text, "+TWO") {
		t.Fatalf("expected unified diff in edit output:\n%s", res.Text)
	}

	raw, err := os.ReadFile(filepath.Join(root, "nested/dir/hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "one\nTWO\nthree\nTWO\n" {
		t.Fatalf("unexpected edited file content: %q", string(raw))
	}
}
