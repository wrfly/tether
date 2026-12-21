package tools

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
)

func TestBashSyncFastCompletion(t *testing.T) {
	root := t.TempDir()
	exec, err := NewLocalExecutor(root, LocalExecutorOptions{
		JobManagerOptions: JobManagerOptions{
			DefaultWait:     2 * time.Second,
			KillGracePeriod: 150 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	res := mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "echo hello_out && echo hello_err >&2",
		"reason":  "quick test",
	})
	if !res.OK {
		t.Fatalf("bash failed: %+v", res.Error)
	}
	if res.Data["status"] != "completed" || res.Data["exit_code"] != 0 {
		t.Fatalf("unexpected bash data: %+v", res.Data)
	}
	if !strings.Contains(res.Text, "hello_out") || !strings.Contains(res.Text, "hello_err") {
		t.Fatalf("expected stdout and stderr in text:\n%s", res.Text)
	}

	// Non-zero exit code reports status="failed" with exact exit_code.
	res = mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "exit 7",
		"reason":  "nonzero test",
	})
	if !res.OK {
		t.Fatalf("bash frame should be OK even on non-zero command exit: %+v", res.Error)
	}
	if res.Data["status"] != "failed" || res.Data["exit_code"] != 7 {
		t.Fatalf("expected failed exit_code=7, got %+v", res.Data)
	}

	// Cwd outside root must be rejected.
	res = mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "pwd",
		"cwd":     "..",
		"reason":  "escape cwd",
	})
	if res.OK || res.Error.Code != protocol.ErrPathOutsideRoot {
		t.Fatalf("expected PATH_OUTSIDE_ROOT for cwd '..', got %+v", res)
	}
}

func TestBashPromoteBackgroundIncrementalAndCancelProcessGroup(t *testing.T) {
	root := t.TempDir()
	exec, err := NewLocalExecutor(root, LocalExecutorOptions{
		JobManagerOptions: JobManagerOptions{
			DefaultWait:     120 * time.Millisecond,
			KillGracePeriod: 150 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	// Spawn a child sleep process whose PID is written to child.pid so we can verify
	// cancelling via bash_status kills the ENTIRE process group with zero orphans!
	pidFile := filepath.Join(root, "child.pid")
	cmd := "echo part1; sleep 30 & echo $! > " + pidFile + "; sleep 0.25; echo part2; wait"

	res := mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": cmd,
		"reason":  "long running with child",
	})
	if !res.OK {
		t.Fatalf("bash promote failed: %+v", res.Error)
	}
	if res.Data["status"] != "running" {
		t.Fatalf("expected promoted status=running, got %+v", res.Data)
	}
	jobID, _ := res.Data["job_id"].(string)
	if !strings.HasPrefix(jobID, "job_") {
		t.Fatalf("expected job_ prefix, got %q", jobID)
	}
	stdoutOff, _ := res.Data["stdout_next_offset"].(int)

	// Wait via bash_status(wait_sec=2) for part2 to arrive incrementally.
	var gotPart2 bool
	for i := 0; i < 5; i++ {
		st := mustExec(t, exec, protocol.ToolBashStatus, map[string]any{
			"job_id":        jobID,
			"wait_sec":      2,
			"stdout_offset": stdoutOff,
		})
		if !st.OK {
			t.Fatalf("bash_status failed: %+v", st.Error)
		}
		if next, ok := st.Data["stdout_next_offset"].(int); ok {
			stdoutOff = next
		}
		if strings.Contains(st.Text, "part2") {
			gotPart2 = true
			if strings.Contains(st.Text, "part1") {
				t.Fatalf("incremental read repeated part1: %s", st.Text)
			}
			break
		}
	}
	if !gotPart2 {
		t.Fatalf("did not receive incremental part2 output")
	}

	// Read child PID before cancelling.
	rawPid, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid file: %v", err)
	}
	childPid, err := strconv.Atoi(strings.TrimSpace(string(rawPid)))
	if err != nil || childPid <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(rawPid), err)
	}

	// Cancel the job and verify process group + child process are dead.
	cancelRes := mustExec(t, exec, protocol.ToolBashStatus, map[string]any{
		"job_id": jobID,
		"cancel": true,
	})
	if !cancelRes.OK {
		t.Fatalf("bash_status cancel failed: %+v", cancelRes.Error)
	}
	if cancelRes.Data["status"] != "cancelled" {
		t.Fatalf("expected status=cancelled, got %+v", cancelRes.Data)
	}

	// Give OS a tiny moment to reap the child process, then confirm signal 0 fails (ESRCH).
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(childPid, 0); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := syscall.Kill(childPid, 0); err == nil {
		_ = syscall.Kill(childPid, syscall.SIGKILL)
		t.Fatalf("orphan child process pid=%d survived process group cancel!", childPid)
	}
}

func TestBashToolCancelViaContext(t *testing.T) {
	root := t.TempDir()
	exec, err := NewLocalExecutor(root, LocalExecutorOptions{
		JobManagerOptions: JobManagerOptions{
			DefaultWait:     5 * time.Second,
			KillGracePeriod: 150 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	res := exec.Execute(ctx, protocol.ToolCallFrame{
		Type:   protocol.FrameTypeToolCall,
		CallID: "call-cancel",
		Tool:   protocol.ToolBash,
		Args: map[string]any{
			"command": "sleep 30",
			"reason":  "test tool_cancel",
		},
	})
	if res.OK || res.Error == nil || res.Error.Code != protocol.ErrToolCancelled {
		t.Fatalf("expected TOOL_CANCELLED on context cancel, got %+v", res)
	}
}

func TestJobManagerRingBufferAndTTLCleanup(t *testing.T) {
	rb := newRingBuffer(10, nil)
	_, _ = rb.Write([]byte("0123456789"))
	_, _ = rb.Write([]byte("abcde")) // total 15 bytes, baseOffset=5, retained="56789abcde"

	chunk, next, dropped := rb.ReadFrom(0)
	if string(chunk) != "56789abcde" || next != 15 || dropped != 5 {
		t.Fatalf("ringBuffer read(0) got chunk=%q next=%d dropped=%d", chunk, next, dropped)
	}
	chunk, next, dropped = rb.ReadFrom(12)
	if string(chunk) != "cde" || next != 15 || dropped != 0 {
		t.Fatalf("ringBuffer read(12) got chunk=%q next=%d dropped=%d", chunk, next, dropped)
	}

	// Test completed job TTL cleanup.
	fakeNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	exec, err := NewLocalExecutor(root, LocalExecutorOptions{
		JobManagerOptions: JobManagerOptions{
			DefaultWait:  2 * time.Second,
			CompletedTTL: 5 * time.Minute,
			Now:          func() time.Time { return fakeNow },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	res := mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "echo hi",
		"reason":  "ttl test",
	})
	if !res.OK {
		t.Fatalf("bash failed: %+v", res.Error)
	}
	if exec.Jobs().Count() != 1 {
		t.Fatalf("expected 1 retained job before TTL, got %d", exec.Jobs().Count())
	}

	// Advance virtual clock beyond CompletedTTL.
	fakeNow = fakeNow.Add(6 * time.Minute)
	if exec.Jobs().Count() != 0 {
		t.Fatalf("expected 0 jobs after TTL expiry, got %d", exec.Jobs().Count())
	}
}

func TestBashWaitDelayPreventsOrphanPipeHang(t *testing.T) {
	root := t.TempDir()
	exec, err := NewLocalExecutor(root, LocalExecutorOptions{
		JobManagerOptions: JobManagerOptions{
			DefaultWait:     2 * time.Second,
			KillGracePeriod: 100 * time.Millisecond,
			WaitDelay:       150 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	// 1. Spawn a detached grandchild in a new session (setsid) that inherits stdout/stderr
	// and stays alive after the shell exits. WaitDelay must unblock cmd.Wait() promptly!
	pidFile1 := filepath.Join(root, "detached1.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile1); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	start := time.Now()
	res := mustExec(t, exec, protocol.ToolBash, map[string]any{
		"command": "echo before_detach; setsid sleep 30 & echo $! > " + pidFile1 + "; exit 0",
		"reason":  "test WaitDelay on detached grandchild",
	})
	elapsed := time.Since(start)
	if !res.OK {
		t.Fatalf("bash WaitDelay test failed: %+v", res.Error)
	}
	if res.Data["status"] != "completed" || res.Data["exit_code"] != 0 {
		t.Fatalf("expected completed exit_code=0 after WaitDelay, got %+v", res.Data)
	}
	if !strings.Contains(res.Text, "before_detach") {
		t.Fatalf("expected stdout before detach, got:\n%s", res.Text)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("WaitDelay took too long (%v); likely hung waiting on detached pipe", elapsed)
	}

	// 2. Cancelling a running job that spawned a setsid grandchild holding stdout/stderr
	// must also unblock <-j.done promptly via WaitDelay.
	pidFile2 := filepath.Join(root, "detached2.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile2); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	execCancel, err := NewLocalExecutor(root, LocalExecutorOptions{
		JobManagerOptions: JobManagerOptions{
			DefaultWait:     120 * time.Millisecond,
			KillGracePeriod: 100 * time.Millisecond,
			WaitDelay:       150 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execCancel.Shutdown()

	promoted := mustExec(t, execCancel, protocol.ToolBash, map[string]any{
		"command": "setsid sleep 30 & echo $! > " + pidFile2 + "; sleep 30",
		"reason":  "test WaitDelay on cancel with detached grandchild",
	})
	if !promoted.OK || promoted.Data["status"] != "running" {
		t.Fatalf("expected running promoted job, got %+v", promoted)
	}
	jobID, _ := promoted.Data["job_id"].(string)

	cancelStart := time.Now()
	cancelled := mustExec(t, execCancel, protocol.ToolBashStatus, map[string]any{
		"job_id": jobID,
		"cancel": true,
	})
	cancelElapsed := time.Since(cancelStart)
	if !cancelled.OK || cancelled.Data["status"] != "cancelled" {
		t.Fatalf("expected cancelled job, got %+v", cancelled)
	}
	if cancelElapsed > 1500*time.Millisecond {
		t.Fatalf("cancel with detached grandchild took too long (%v)", cancelElapsed)
	}
}
