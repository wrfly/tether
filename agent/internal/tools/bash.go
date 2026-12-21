package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
)

const (
	defaultMaxConcurrentJobs = 16
	defaultMaxCompletedJobs  = 64
	defaultJobBufferBytes    = 512 * 1024 // 512 KiB per stream
	defaultCompletedTTL      = 10 * time.Minute
	defaultKillGracePeriod   = 2 * time.Second
	defaultWaitDelay         = 2 * time.Second
	maxBashStatusWaitSec     = 15
)

// JobManagerOptions configures the in-memory background bash JobManager.
type JobManagerOptions struct {
	// DefaultWait overrides the default 15s sync wait when wait_sec is omitted
	// (useful for fast deterministic unit tests).
	DefaultWait       time.Duration
	MaxConcurrentJobs int
	MaxCompletedJobs  int
	MaxBufferBytes    int
	CompletedTTL      time.Duration
	KillGracePeriod   time.Duration
	// WaitDelay bounds how long cmd.Wait waits for stdout/stderr I/O pipes to close
	// after the main process exits (prevents detached grandchildren from hanging <-j.done).
	WaitDelay time.Duration
	// Now overrides time.Now for TTL cleanup tests.
	Now func() time.Time
}

// JobManager manages local bash process groups, bounded output buffers, and TTL cleanup.
type JobManager struct {
	mu                sync.Mutex
	jobs              map[string]*bashJob
	defaultWait       time.Duration
	maxConcurrentJobs int
	maxCompletedJobs  int
	maxBufferBytes    int
	completedTTL      time.Duration
	killGrace         time.Duration
	waitDelay         time.Duration
	now               func() time.Time
	shell             string
}

// NewJobManager constructs a JobManager with safe defaults.
func NewJobManager(opts JobManagerOptions) *JobManager {
	if opts.DefaultWait <= 0 {
		opts.DefaultWait = time.Duration(protocol.DefaultBashWaitSec) * time.Second
	}
	if opts.MaxConcurrentJobs <= 0 {
		opts.MaxConcurrentJobs = defaultMaxConcurrentJobs
	}
	if opts.MaxCompletedJobs <= 0 {
		opts.MaxCompletedJobs = defaultMaxCompletedJobs
	}
	if opts.MaxBufferBytes <= 0 {
		opts.MaxBufferBytes = defaultJobBufferBytes
	}
	if opts.CompletedTTL <= 0 {
		opts.CompletedTTL = defaultCompletedTTL
	}
	if opts.KillGracePeriod <= 0 {
		opts.KillGracePeriod = defaultKillGracePeriod
	}
	if opts.WaitDelay <= 0 {
		opts.WaitDelay = defaultWaitDelay
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	shell := "/bin/sh"
	if bashPath, err := exec.LookPath("bash"); err == nil {
		shell = bashPath
	}

	return &JobManager{
		jobs:              make(map[string]*bashJob),
		defaultWait:       opts.DefaultWait,
		maxConcurrentJobs: opts.MaxConcurrentJobs,
		maxCompletedJobs:  opts.MaxCompletedJobs,
		maxBufferBytes:    opts.MaxBufferBytes,
		completedTTL:      opts.CompletedTTL,
		killGrace:         opts.KillGracePeriod,
		waitDelay:         opts.WaitDelay,
		now:               opts.Now,
		shell:             shell,
	}
}

// Shutdown terminates all running background process groups and waits for exit.
func (m *JobManager) Shutdown() {
	m.mu.Lock()
	running := make([]*bashJob, 0)
	for _, j := range m.jobs {
		j.mu.Lock()
		isRunning := j.status == protocol.JobStatusRunning
		j.mu.Unlock()
		if isRunning {
			running = append(running, j)
		}
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, j := range running {
		wg.Add(1)
		go func(job *bashJob) {
			defer wg.Done()
			job.terminate(protocol.JobStatusCancelled, m.killGrace)
		}(j)
	}
	wg.Wait()
}

// Count returns the current number of tracked jobs (running + retained completed).
func (m *JobManager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked()
	return len(m.jobs)
}

func (m *JobManager) pruneLocked() {
	now := m.now()
	type completedItem struct {
		id         string
		finishedAt time.Time
	}
	var completed []completedItem

	for id, j := range m.jobs {
		j.mu.Lock()
		status := j.status
		finishedAt := j.finishedAt
		j.mu.Unlock()

		if status == protocol.JobStatusRunning {
			continue
		}
		if !finishedAt.IsZero() && now.Sub(finishedAt) >= m.completedTTL {
			delete(m.jobs, id)
			continue
		}
		completed = append(completed, completedItem{id: id, finishedAt: finishedAt})
	}

	if len(completed) > m.maxCompletedJobs {
		sort.Slice(completed, func(i, j int) bool {
			return completed[i].finishedAt.Before(completed[j].finishedAt)
		})
		toDrop := len(completed) - m.maxCompletedJobs
		for i := 0; i < toDrop; i++ {
			delete(m.jobs, completed[i].id)
		}
	}
}

func (m *JobManager) startJob(command, cwd string, maxRuntime time.Duration) (*bashJob, error) {
	m.mu.Lock()
	m.pruneLocked()

	runningCount := 0
	for _, j := range m.jobs {
		j.mu.Lock()
		if j.status == protocol.JobStatusRunning {
			runningCount++
		}
		j.mu.Unlock()
	}
	if runningCount >= m.maxConcurrentJobs {
		m.mu.Unlock()
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrInternalError,
			Message: fmt.Sprintf("maximum concurrent background bash jobs (%d) reached; wait for or cancel an existing job", m.maxConcurrentJobs),
		}
	}

	id := newJobID()
	job := &bashJob{
		id:        id,
		startedAt: m.now(),
		status:    protocol.JobStatusRunning,
		done:      make(chan struct{}),
		changed:   make(chan struct{}),
		now:       m.now,
	}
	job.stdout = newRingBuffer(m.maxBufferBytes, job.signalChange)
	job.stderr = newRingBuffer(m.maxBufferBytes, job.signalChange)

	cmd := exec.Command(m.shell, "-c", command)
	cmd.Dir = cwd
	cmd.Stdout = job.stdout
	cmd.Stderr = job.stderr
	cmd.WaitDelay = m.waitDelay
	setProcGroup(cmd)

	if err := cmd.Start(); err != nil {
		m.mu.Unlock()
		return nil, mapOSError(err, command)
	}
	job.pid = cmd.Process.Pid
	m.jobs[id] = job
	m.mu.Unlock()

	maxTimer := time.AfterFunc(maxRuntime, func() {
		job.terminate(protocol.JobStatusTimedOut, m.killGrace)
	})

	go func() {
		waitErr := cmd.Wait()
		maxTimer.Stop()

		exitCode := 0
		if waitErr != nil {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				exitCode = ee.ExitCode()
			} else if errors.Is(waitErr, exec.ErrWaitDelay) {
				// Main process exited cleanly (0); pipes were closed after WaitDelay
				// because a detached grandchild still held stdout/stderr open.
				exitCode = 0
			} else {
				exitCode = -1
			}
		}

		job.mu.Lock()
		job.finishedAt = m.now()
		job.exitCode = exitCode
		if job.termReason != "" {
			job.status = job.termReason
		} else if waitErr == nil || errors.Is(waitErr, exec.ErrWaitDelay) {
			job.status = protocol.JobStatusCompleted
		} else {
			job.status = protocol.JobStatusFailed
		}
		job.mu.Unlock()

		close(job.done)
		job.signalChange()
	}()

	return job, nil
}

func (m *JobManager) getJob(id string) (*bashJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked()
	j, ok := m.jobs[id]
	return j, ok
}

type bashJob struct {
	id         string
	pid        int
	startedAt  time.Time
	now        func() time.Time
	stdout     *ringBuffer
	stderr     *ringBuffer
	done       chan struct{}

	mu         sync.Mutex
	status     protocol.BashJobStatus
	termReason protocol.BashJobStatus
	exitCode   int
	finishedAt time.Time

	changeMu sync.Mutex
	changed  chan struct{}
}

func (j *bashJob) signalChange() {
	j.changeMu.Lock()
	close(j.changed)
	j.changed = make(chan struct{})
	j.changeMu.Unlock()
}

func (j *bashJob) changeChan() <-chan struct{} {
	j.changeMu.Lock()
	ch := j.changed
	j.changeMu.Unlock()
	return ch
}

func (j *bashJob) snapshot() (status protocol.BashJobStatus, exitCode int, durationMs int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	end := j.finishedAt
	if end.IsZero() {
		end = j.now()
	}
	return j.status, j.exitCode, end.Sub(j.startedAt).Milliseconds()
}

// terminate sends SIGTERM to the entire process group (-pgid), escalating to SIGKILL
// after grace if the process group has not exited.
func (j *bashJob) terminate(reason protocol.BashJobStatus, grace time.Duration) {
	j.mu.Lock()
	if j.status != protocol.JobStatusRunning {
		j.mu.Unlock()
		return
	}
	if j.termReason == "" {
		j.termReason = reason
	}
	pid := j.pid
	j.mu.Unlock()

	if pid > 0 {
		_ = signalProcGroup(pid, syscall.SIGTERM)
	}

	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-j.done:
		return
	case <-timer.C:
	}

	if pid > 0 {
		_ = signalProcGroup(pid, syscall.SIGKILL)
	}
	<-j.done
}

// ringBuffer is a thread-safe bounded byte buffer that preserves absolute logical offsets.
type ringBuffer struct {
	mu         sync.Mutex
	cap        int
	baseOffset int
	buf        []byte
	onWrite    func()
}

func newRingBuffer(capacity int, onWrite func()) *ringBuffer {
	return &ringBuffer{
		cap:     capacity,
		onWrite: onWrite,
	}
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	n := len(p)
	if n >= r.cap {
		total := r.baseOffset + len(r.buf) + n
		r.buf = append(r.buf[:0], p[n-r.cap:]...)
		r.baseOffset = total - len(r.buf)
	} else {
		if len(r.buf)+n > r.cap {
			drop := len(r.buf) + n - r.cap
			copy(r.buf, r.buf[drop:])
			r.buf = r.buf[:len(r.buf)-drop]
			r.baseOffset += drop
		}
		r.buf = append(r.buf, p...)
	}
	r.mu.Unlock()

	if r.onWrite != nil {
		r.onWrite()
	}
	return n, nil
}

func (r *ringBuffer) ReadFrom(offset int) (data []byte, nextOffset int, dropped int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	total := r.baseOffset + len(r.buf)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return nil, total, 0
	}
	if offset < r.baseOffset {
		dropped = r.baseOffset - offset
		out := make([]byte, len(r.buf))
		copy(out, r.buf)
		return out, total, dropped
	}
	start := offset - r.baseOffset
	out := make([]byte, len(r.buf)-start)
	copy(out, r.buf[start:])
	return out, total, 0
}

func (r *ringBuffer) TotalBytes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.baseOffset + len(r.buf)
}

func (e *LocalExecutor) execBash(ctx context.Context, raw map[string]any) (toolOutput, error) {
	if err := ctx.Err(); err != nil {
		return toolOutput{}, err
	}

	var args protocol.BashArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolOutput{}, err
	}
	if strings.TrimSpace(args.Command) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "bash requires a non-empty 'command'",
		}
	}
	if strings.TrimSpace(args.Reason) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "bash requires a non-empty 'reason'",
		}
	}

	waitDur := e.jobs.defaultWait
	if hasArg(raw, "wait_sec") {
		if args.WaitSec < 1 || args.WaitSec > protocol.MaxBashWaitSec {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("wait_sec must be between 1 and %d", protocol.MaxBashWaitSec),
			}
		}
		waitDur = time.Duration(args.WaitSec) * time.Second
	}

	maxRuntime := time.Duration(protocol.DefaultBashMaxRuntimeSec) * time.Second
	if hasArg(raw, "max_runtime_sec") {
		if args.MaxRuntimeSec < 1 || args.MaxRuntimeSec > protocol.MaxBashMaxRuntimeSec {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("max_runtime_sec must be between 1 and %d", protocol.MaxBashMaxRuntimeSec),
			}
		}
		maxRuntime = time.Duration(args.MaxRuntimeSec) * time.Second
	}

	cwdPath := e.guard.Root()
	if strings.TrimSpace(args.Cwd) != "" || strings.TrimSpace(args.Workspace) != "" {
		resolved, _, err := e.guard.ResolveExisting(args.Workspace, args.Cwd)
		if err != nil {
			return toolOutput{}, err
		}
		cwdInfo, statErr := os.Stat(resolved)
		if statErr != nil {
			return toolOutput{}, mapOSError(statErr, args.Cwd)
		}
		if !cwdInfo.IsDir() {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("cwd %q is not a directory", args.Cwd),
			}
		}
		cwdPath = resolved
	}

	job, err := e.jobs.startJob(args.Command, cwdPath, maxRuntime)
	if err != nil {
		return toolOutput{}, err
	}

	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-job.done:
		status, exitCode, durationMs := job.snapshot()
		stdout, _, outDrop := job.stdout.ReadFrom(0)
		stderr, _, errDrop := job.stderr.ReadFrom(0)
		text := formatBashResult(status, "", exitCode, durationMs, stdout, stderr, outDrop, errDrop)
		return toolOutput{
			text: text,
			data: map[string]any{
				"status":      string(status),
				"exit_code":   exitCode,
				"duration_ms": durationMs,
				"truncated":   false,
			},
		}, nil

	case <-timer.C:
		status, exitCode, durationMs := job.snapshot()
		stdout, stdoutNext, outDrop := job.stdout.ReadFrom(0)
		stderr, stderrNext, errDrop := job.stderr.ReadFrom(0)
		if status != protocol.JobStatusRunning {
			text := formatBashResult(status, job.id, exitCode, durationMs, stdout, stderr, outDrop, errDrop)
			return toolOutput{
				text: text,
				data: map[string]any{
					"status":      string(status),
					"exit_code":   exitCode,
					"duration_ms": durationMs,
					"truncated":   false,
				},
			}, nil
		}
		text := formatBashResult(status, job.id, 0, durationMs, stdout, stderr, outDrop, errDrop)
		return toolOutput{
			text: text,
			data: map[string]any{
				"status":             string(protocol.JobStatusRunning),
				"job_id":             job.id,
				"duration_ms":        durationMs,
				"stdout_next_offset": stdoutNext,
				"stderr_next_offset": stderrNext,
				"truncated":          false,
			},
		}, nil

	case <-ctx.Done():
		// External tool_cancel arrived while waiting: terminate the process group cleanly.
		job.terminate(protocol.JobStatusCancelled, e.jobs.killGrace)
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrToolCancelled,
			Message: fmt.Sprintf("bash execution cancelled (job %s terminated)", job.id),
		}
	}
}

func (e *LocalExecutor) execBashStatus(ctx context.Context, raw map[string]any) (toolOutput, error) {
	if err := ctx.Err(); err != nil {
		return toolOutput{}, err
	}

	var args protocol.BashStatusArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolOutput{}, err
	}
	if strings.TrimSpace(args.JobID) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "bash_status requires a non-empty 'job_id'",
		}
	}
	if args.WaitSec < 0 || args.WaitSec > maxBashStatusWaitSec {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("wait_sec must be between 0 and %d", maxBashStatusWaitSec),
		}
	}
	if args.StdoutOffset < 0 || args.StderrOffset < 0 {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "stdout_offset and stderr_offset must be >= 0",
		}
	}

	job, ok := e.jobs.getJob(args.JobID)
	if !ok {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrJobNotFound,
			Message: fmt.Sprintf("job %q not found or expired", args.JobID),
		}
	}

	if args.Cancel {
		job.terminate(protocol.JobStatusCancelled, e.jobs.killGrace)
	} else if args.WaitSec > 0 {
		deadline := time.NewTimer(time.Duration(args.WaitSec) * time.Second)
		defer deadline.Stop()

	waitLoop:
		for {
			status, _, _ := job.snapshot()
			if status != protocol.JobStatusRunning {
				break
			}
			if job.stdout.TotalBytes() > args.StdoutOffset || job.stderr.TotalBytes() > args.StderrOffset {
				break
			}
			ch := job.changeChan()
			// Re-check after subscribing to avoid missed wakeup race.
			status, _, _ = job.snapshot()
			if status != protocol.JobStatusRunning ||
				job.stdout.TotalBytes() > args.StdoutOffset ||
				job.stderr.TotalBytes() > args.StderrOffset {
				break
			}
			select {
			case <-ch:
			case <-job.done:
				break waitLoop
			case <-deadline.C:
				break waitLoop
			case <-ctx.Done():
				return toolOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrToolCancelled,
					Message: "bash_status wait cancelled",
				}
			}
		}
	}

	status, exitCode, durationMs := job.snapshot()
	stdout, stdoutNext, outDrop := job.stdout.ReadFrom(args.StdoutOffset)
	stderr, stderrNext, errDrop := job.stderr.ReadFrom(args.StderrOffset)

	text := formatBashResult(status, job.id, exitCode, durationMs, stdout, stderr, outDrop, errDrop)
	data := map[string]any{
		"job_id":             job.id,
		"status":             string(status),
		"duration_ms":        durationMs,
		"stdout_next_offset": stdoutNext,
		"stderr_next_offset": stderrNext,
		"truncated":          false,
	}
	if status != protocol.JobStatusRunning {
		data["exit_code"] = exitCode
	}
	return toolOutput{text: text, data: data}, nil
}

func formatBashResult(
	status protocol.BashJobStatus,
	jobID string,
	exitCode int,
	durationMs int64,
	stdout, stderr []byte,
	stdoutDropped, stderrDropped int,
) string {
	var b strings.Builder
	switch status {
	case protocol.JobStatusRunning:
		fmt.Fprintf(&b, "[running] job_id=%s duration_ms=%d (command continues in background; use bash_status to read output or cancel)", jobID, durationMs)
	default:
		if jobID != "" {
			fmt.Fprintf(&b, "[%s] job_id=%s exit_code=%d duration_ms=%d", status, jobID, exitCode, durationMs)
		} else {
			fmt.Fprintf(&b, "[%s] exit_code=%d duration_ms=%d", status, exitCode, durationMs)
		}
	}

	if stdoutDropped > 0 {
		fmt.Fprintf(&b, "\n[note: %d earlier stdout bytes evicted from ring buffer]", stdoutDropped)
	}
	if len(stdout) > 0 {
		b.WriteByte('\n')
		b.Write(stdout)
	}
	if stderrDropped > 0 {
		fmt.Fprintf(&b, "\n[note: %d earlier stderr bytes evicted from ring buffer]", stderrDropped)
	}
	if len(stderr) > 0 {
		if len(stdout) > 0 && stdout[len(stdout)-1] != '\n' {
			b.WriteByte('\n')
		}
		b.WriteString("\n[stderr]\n")
		b.Write(stderr)
	}
	return b.String()
}

func newJobID() string {
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	return "job_" + hex.EncodeToString(raw[:])
}
