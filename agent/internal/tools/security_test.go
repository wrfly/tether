//go:build unix

package tools

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/wrfly/tether/agent/internal/protocol"
)

func TestToolsRejectOrSkipFIFO(t *testing.T) {
	root := t.TempDir()
	fifoPath := filepath.Join(root, "hang.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "normal.txt"), []byte("hello FIND_ME_FIFO world\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	exec, err := NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	runWithDeadline := func(name string, tool protocol.ToolName, args map[string]any) protocol.ToolResultFrame {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ch := make(chan protocol.ToolResultFrame, 1)
		go func() {
			ch <- exec.Execute(ctx, protocol.ToolCallFrame{
				Type:   protocol.FrameTypeToolCall,
				CallID: "fifo-" + name,
				Tool:   tool,
				Args:   args,
			})
		}()
		select {
		case res := <-ch:
			return res
		case <-time.After(2 * time.Second):
			t.Fatalf("%s blocked on FIFO instead of returning immediately", name)
			return protocol.ToolResultFrame{}
		}
	}

	// read on FIFO -> INVALID_ARGUMENT immediately
	res := runWithDeadline("read", protocol.ToolRead, map[string]any{"path": "hang.fifo"})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT reading FIFO, got %+v", res)
	}

	// edit on FIFO -> INVALID_ARGUMENT immediately
	res = runWithDeadline("edit", protocol.ToolEdit, map[string]any{
		"path":       "hang.fifo",
		"old_string": "a",
		"new_string": "b",
		"reason":     "test fifo",
	})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT editing FIFO, got %+v", res)
	}

	// grep across directory containing FIFO -> skips FIFO and finds normal.txt match immediately
	res = runWithDeadline("grep-dir", protocol.ToolGrep, map[string]any{
		"pattern": "FIND_ME_FIFO",
	})
	if !res.OK {
		t.Fatalf("grep dir with FIFO failed: %+v", res.Error)
	}
	if !strings.Contains(res.Text, "normal.txt:1:hello FIND_ME_FIFO world") {
		t.Fatalf("expected grep to find match in normal.txt, got:\n%s", res.Text)
	}

	// grep directly on FIFO -> skips cleanly with 0 matches immediately
	res = runWithDeadline("grep-fifo", protocol.ToolGrep, map[string]any{
		"path":    "hang.fifo",
		"pattern": "anything",
	})
	if !res.OK || res.Data["matches"] != 0 {
		t.Fatalf("expected grep directly on FIFO to skip cleanly with 0 matches, got %+v", res)
	}
}

func TestReadEditGrepOversizedFiles(t *testing.T) {
	root := t.TempDir()

	// 1. Create a >16 MiB multi-line file (~17 MiB) to test bounded streaming read and edit/grep caps.
	hugePath := filepath.Join(root, "huge.log")
	{
		f, err := os.Create(hugePath)
		if err != nil {
			t.Fatal(err)
		}
		var chunk bytes.Buffer
		for i := 1; i <= 10; i++ {
			fmt.Fprintf(&chunk, "header-line-%d %s\n", i, strings.Repeat("A", 80))
		}
		if _, err := f.Write(chunk.Bytes()); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		// Write ~17 MiB of repeated text lines
		padLine := []byte("HUGE_FILE_NEEDLE " + strings.Repeat("x", 1000) + "\n")
		written := int64(chunk.Len())
		target := int64(17 * 1024 * 1024)
		for written < target {
			n, err := f.Write(padLine)
			if err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			written += int64(n)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Create a ~2.5 MiB single-line file followed by a second normal line.
	longLinePath := filepath.Join(root, "longline.txt")
	{
		var buf bytes.Buffer
		buf.WriteString("START_LONG_LINE_MATCH ")
		buf.Write(bytes.Repeat([]byte("z"), 2*1024*1024))
		buf.WriteString(" TAIL_AFTER_2MB\n")
		buf.WriteString("SECOND_LINE_MATCH_OK\n")
		if err := os.WriteFile(longLinePath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(root, "small.txt"), []byte("SMALL_FILE_NEEDLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	exec, err := NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	// Streaming read on 17 MiB file at offset=2, limit=3 succeeds quickly without reading whole file.
	res := mustExec(t, exec, protocol.ToolRead, map[string]any{
		"path":   "huge.log",
		"offset": 2,
		"limit":  3,
	})
	if !res.OK {
		t.Fatalf("streaming read on 17MiB file failed: %+v", res.Error)
	}
	if !strings.Contains(res.Text, "2: header-line-2") ||
		!strings.Contains(res.Text, "4: header-line-4") ||
		res.Data["more_lines"] != true {
		t.Fatalf("unexpected streaming read output:\n%s\ndata=%+v", res.Text, res.Data)
	}

	// Read with offset beyond 16 MiB scan cap fails cleanly with PAYLOAD_TOO_LARGE.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{
		"path":   "huge.log",
		"offset": 100000,
		"limit":  5,
	})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrPayloadTooLarge {
		t.Fatalf("expected PAYLOAD_TOO_LARGE for deep offset on 17MiB file, got %+v", res)
	}

	// Edit on 17 MiB file fails cleanly with PAYLOAD_TOO_LARGE.
	res = mustExec(t, exec, protocol.ToolEdit, map[string]any{
		"path":       "huge.log",
		"old_string": "header-line-1",
		"new_string": "changed",
		"reason":     "test oversized edit",
	})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrPayloadTooLarge {
		t.Fatalf("expected PAYLOAD_TOO_LARGE editing 17MiB file, got %+v", res)
	}

	// Grep skips 17 MiB file and still matches small.txt.
	res = mustExec(t, exec, protocol.ToolGrep, map[string]any{
		"pattern": "NEEDLE",
	})
	if !res.OK {
		t.Fatalf("grep failed: %+v", res.Error)
	}
	if strings.Contains(res.Text, "huge.log") || !strings.Contains(res.Text, "small.txt:1:SMALL_FILE_NEEDLE") {
		t.Fatalf("expected grep to skip huge.log and match small.txt, got:\n%s", res.Text)
	}

	// Read on 2+ MiB single line succeeds without OOM and truncates cleanly to valid UTF-8 <= 64 KiB.
	res = mustExec(t, exec, protocol.ToolRead, map[string]any{
		"path":   "longline.txt",
		"offset": 1,
		"limit":  2,
	})
	if !res.OK {
		t.Fatalf("read on longline.txt failed: %+v", res.Error)
	}
	if !res.Truncated || len(res.Text) > protocol.MaxToolOutputBytes || !utf8.ValidString(res.Text) {
		t.Fatalf("expected valid UTF-8 truncated output <= 64KiB, got truncated=%v len=%d", res.Truncated, len(res.Text))
	}
	if !strings.Contains(res.Text, "START_LONG_LINE_MATCH") {
		t.Fatalf("expected start of long line in output")
	}

	// Grep on 2+ MiB single line handles bounded line read and still reaches line 2 cleanly.
	res = mustExec(t, exec, protocol.ToolGrep, map[string]any{
		"path":    "longline.txt",
		"pattern": "SECOND_LINE_MATCH_OK",
	})
	if !res.OK || !strings.Contains(res.Text, "longline.txt:2:SECOND_LINE_MATCH_OK") {
		t.Fatalf("expected grep to match line 2 after draining >1MiB line 1, got %+v", res)
	}
}

func TestOpenFileReadOnlyNoFollowTOCTOU(t *testing.T) {
	root := t.TempDir()
	regPath := filepath.Join(root, "real.txt")
	if err := os.WriteFile(regPath, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "link.txt")
	if err := os.Symlink(regPath, linkPath); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(root, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Regular file opens normally.
	f, err := openFileReadOnlyNoFollow(regPath)
	if err != nil {
		t.Fatalf("openFileReadOnlyNoFollow regular file: %v", err)
	}
	_ = f.Close()

	// Symlink is rejected with ELOOP (O_NOFOLLOW).
	if sf, serr := openFileReadOnlyNoFollow(linkPath); serr == nil {
		_ = sf.Close()
		t.Fatalf("expected O_NOFOLLOW to reject symlink")
	} else if !isNoFollowError(serr) {
		t.Fatalf("expected ELOOP/no-follow error on symlink, got: %v", serr)
	}

	// FIFO opens immediately without blocking (O_NONBLOCK) and is detected as non-regular via f.Stat().
	done := make(chan error, 1)
	go func() {
		pf, perr := openFileReadOnlyNoFollow(fifoPath)
		if perr != nil {
			done <- perr
			return
		}
		defer pf.Close()
		st, serr := pf.Stat()
		if serr != nil {
			done <- serr
			return
		}
		if st.Mode().IsRegular() {
			done <- fmt.Errorf("expected FIFO not to be regular file")
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("openFileReadOnlyNoFollow FIFO check failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("openFileReadOnlyNoFollow blocked on FIFO despite O_NONBLOCK")
	}
}

func TestCountRemainingLinesNonPositiveBudget(t *testing.T) {
	for _, budget := range []int64{0, -1, -1024} {
		r := strings.NewReader("line1\nline2\nline3\n")
		lines, eof, err := countRemainingLines(context.Background(), r, budget)
		if err != nil || lines != 0 || eof {
			t.Fatalf("budget=%d: got (lines=%d, eof=%v, err=%v), want (0, false, nil)", budget, lines, eof, err)
		}
		if r.Len() != len("line1\nline2\nline3\n") {
			t.Fatalf("budget=%d: expected reader not to be consumed, remaining=%d", budget, r.Len())
		}
	}
}
