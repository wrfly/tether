// Package tools implements the local Agent tool executors and --dir confinement.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
)

const maxSymlinkHops = 40

// Executor handles a single ToolCallFrame and returns a ToolResultFrame.
type Executor interface {
	Execute(ctx context.Context, call protocol.ToolCallFrame) protocol.ToolResultFrame
}

// PathGuard enforces strict containment within the Agent's canonical --dir root.
type PathGuard struct {
	root string
}

// NewPathGuard canonicalizes root via filepath.Abs and filepath.EvalSymlinks.
func NewPathGuard(root string) (*PathGuard, error) {
	if root == "" {
		return nil, fmt.Errorf("root directory must not be empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve abs root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks on root %q: %w", abs, err)
	}
	info, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("stat root %q: %w", realRoot, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("root %q is not a directory", realRoot)
	}
	return &PathGuard{root: realRoot}, nil
}

// Root returns the canonicalized root directory path.
func (g *PathGuard) Root() string {
	return g.root
}

// RelPath returns target relative to Root using forward slashes.
func (g *PathGuard) RelPath(resolved string) string {
	rel, err := filepath.Rel(g.root, resolved)
	if err != nil || rel == "" {
		return filepath.ToSlash(resolved)
	}
	return filepath.ToSlash(rel)
}

// ResolveExisting resolves a path that must already exist and stay inside Root.
// Non-existent paths that resolve outside Root return PATH_OUTSIDE_ROOT rather
// than leaking existence via FILE_NOT_FOUND.
func (g *PathGuard) ResolveExisting(target string) (string, error) {
	candidate := g.join(target)
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Check whether the non-existent target (or dangling symlink) escapes root.
			if _, writeErr := g.resolveForWriteDepth(candidate, target, 0); writeErr != nil {
				var pe *protocol.ProtocolError
				if errors.As(writeErr, &pe) && pe.Code == protocol.ErrPathOutsideRoot {
					return "", pe
				}
			}
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrFileNotFound,
				Message: fmt.Sprintf("path %q not found", target),
			}
		}
		if errors.Is(err, os.ErrPermission) {
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrPermissionDenied,
				Message: fmt.Sprintf("permission denied resolving path %q: %v", target, err),
			}
		}
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrPermissionDenied,
			Message: fmt.Sprintf("cannot resolve path %q: %v", target, err),
		}
	}
	if !g.isWithinRoot(resolved) {
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrPathOutsideRoot,
			Message: fmt.Sprintf("path %q resolves outside agent root %q", target, g.root),
		}
	}
	return resolved, nil
}

// ResolveForWrite resolves a target path that may not exist yet by verifying its
// nearest existing ancestor (and any dangling symlinks along the path) via
// EvalSymlinks/Lstat stays inside Root.
func (g *PathGuard) ResolveForWrite(target string) (string, error) {
	candidate := g.join(target)
	return g.resolveForWriteDepth(candidate, target, 0)
}

func (g *PathGuard) resolveForWriteDepth(candidate, origTarget string, depth int) (string, error) {
	if depth > maxSymlinkHops {
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrPermissionDenied,
			Message: fmt.Sprintf("too many symlink levels resolving %q", origTarget),
		}
	}

	cur := candidate
	var missing []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			finalPath := resolved
			for i := len(missing) - 1; i >= 0; i-- {
				finalPath = filepath.Join(finalPath, missing[i])
			}
			finalPath = filepath.Clean(finalPath)
			if !g.isWithinRoot(finalPath) {
				return "", &protocol.ProtocolError{
					Code:    protocol.ErrPathOutsideRoot,
					Message: fmt.Sprintf("path %q resolves outside agent root %q", origTarget, g.root),
				}
			}
			return finalPath, nil
		}

		if errors.Is(err, os.ErrNotExist) {
			// Detect dangling symlink at cur: EvalSymlinks returns ErrNotExist when the
			// symlink target doesn't exist, even though the symlink entry itself exists.
			if linfo, lerr := os.Lstat(cur); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				linkTarget, rerr := os.Readlink(cur)
				if rerr != nil {
					return "", &protocol.ProtocolError{
						Code:    protocol.ErrPermissionDenied,
						Message: fmt.Sprintf("cannot read symlink %q: %v", origTarget, rerr),
					}
				}
				var next string
				if filepath.IsAbs(linkTarget) {
					next = filepath.Clean(linkTarget)
				} else {
					resolvedParent, perr := filepath.EvalSymlinks(filepath.Dir(cur))
					if perr != nil {
						return "", &protocol.ProtocolError{
							Code:    protocol.ErrPermissionDenied,
							Message: fmt.Sprintf("cannot resolve parent directory of symlink %q: %v", origTarget, perr),
						}
					}
					next = filepath.Clean(filepath.Join(resolvedParent, linkTarget))
				}
				for i := len(missing) - 1; i >= 0; i-- {
					next = filepath.Join(next, missing[i])
				}
				return g.resolveForWriteDepth(filepath.Clean(next), origTarget, depth+1)
			}

			parent := filepath.Dir(cur)
			if parent == cur {
				return "", &protocol.ProtocolError{
					Code:    protocol.ErrPathOutsideRoot,
					Message: fmt.Sprintf("path %q has no valid ancestor inside root %q", origTarget, g.root),
				}
			}
			missing = append(missing, filepath.Base(cur))
			cur = parent
			continue
		}

		return "", &protocol.ProtocolError{
			Code:    protocol.ErrPermissionDenied,
			Message: fmt.Sprintf("cannot resolve path %q: %v", origTarget, err),
		}
	}
}

// MkdirAll safely creates targetDir and any missing parent directories one level
// at a time inside Root, checking every existing or created component to prevent
// symlink escapes.
func (g *PathGuard) MkdirAll(targetDir string) (string, error) {
	resolved, err := g.ResolveForWrite(targetDir)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(g.root, resolved)
	if err != nil {
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrPathOutsideRoot,
			Message: fmt.Sprintf("directory %q outside agent root %q", targetDir, g.root),
		}
	}
	if rel == "." {
		return g.root, nil
	}

	parts := strings.Split(rel, string(filepath.Separator))
	cur := g.root
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrPathOutsideRoot,
				Message: fmt.Sprintf("directory %q escapes agent root %q", targetDir, g.root),
			}
		}
		next := filepath.Join(cur, part)
		linfo, lerr := os.Lstat(next)
		if lerr != nil {
			if !errors.Is(lerr, os.ErrNotExist) {
				return "", mapOSError(lerr, targetDir)
			}
			if mkErr := os.Mkdir(next, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return "", mapOSError(mkErr, targetDir)
			}
		} else if linfo.Mode()&os.ModeSymlink != 0 {
			realNext, evalErr := filepath.EvalSymlinks(next)
			if evalErr != nil {
				// Dangling symlink in parent path: check if it points outside root.
				if _, werr := g.resolveForWriteDepth(next, targetDir, 0); werr != nil {
					return "", werr
				}
				return "", &protocol.ProtocolError{
					Code:    protocol.ErrInvalidArgument,
					Message: fmt.Sprintf("parent component %q is a dangling symlink", part),
				}
			}
			if !g.isWithinRoot(realNext) {
				return "", &protocol.ProtocolError{
					Code:    protocol.ErrPathOutsideRoot,
					Message: fmt.Sprintf("directory %q traverses symlink outside agent root %q", targetDir, g.root),
				}
			}
			statInfo, statErr := os.Stat(realNext)
			if statErr != nil {
				return "", mapOSError(statErr, targetDir)
			}
			if !statInfo.IsDir() {
				return "", &protocol.ProtocolError{
					Code:    protocol.ErrInvalidArgument,
					Message: fmt.Sprintf("parent path %q is not a directory", targetDir),
				}
			}
			cur = realNext
			continue
		} else if !linfo.IsDir() {
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("parent path %q is not a directory", targetDir),
			}
		}

		realNext, evalErr := filepath.EvalSymlinks(next)
		if evalErr != nil {
			return "", mapOSError(evalErr, targetDir)
		}
		if !g.isWithinRoot(realNext) {
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrPathOutsideRoot,
				Message: fmt.Sprintf("directory %q resolves outside agent root %q", targetDir, g.root),
			}
		}
		cur = realNext
	}
	return cur, nil
}

func (g *PathGuard) join(target string) string {
	if filepath.IsAbs(target) {
		return filepath.Clean(target)
	}
	return filepath.Clean(filepath.Join(g.root, target))
}

func (g *PathGuard) isWithinRoot(resolved string) bool {
	rel, err := filepath.Rel(g.root, resolved)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// LocalExecutor executes all 7 local Tether tools confined to a MultiPathGuard.
type LocalExecutor struct {
	guard *MultiPathGuard
	jobs  *JobManager
}

// LocalExecutorOptions configures LocalExecutor behavior.
type LocalExecutorOptions struct {
	JobManagerOptions JobManagerOptions
}

// NewLocalExecutor constructs a LocalExecutor rooted at a single dir.
func NewLocalExecutor(dir string, opts ...LocalExecutorOptions) (*LocalExecutor, error) {
	return NewLocalExecutorWithWorkspaces([]WorkspaceSpec{{Path: dir}}, opts...)
}

// NewLocalExecutorWithWorkspaces constructs a LocalExecutor confined to one or more workspaces.
func NewLocalExecutorWithWorkspaces(specs []WorkspaceSpec, opts ...LocalExecutorOptions) (*LocalExecutor, error) {
	guard, err := NewMultiPathGuard(specs...)
	if err != nil {
		return nil, err
	}
	var jmOpts JobManagerOptions
	if len(opts) > 0 {
		jmOpts = opts[0].JobManagerOptions
	}
	return &LocalExecutor{
		guard: guard,
		jobs:  NewJobManager(jmOpts),
	}, nil
}

// Root returns the canonical primary (first) root directory enforced by this executor.
func (e *LocalExecutor) Root() string {
	return e.guard.Root()
}

// Workspaces returns all canonical authorized workspaces enforced by this executor.
func (e *LocalExecutor) Workspaces() []protocol.WorkspaceInfo {
	return e.guard.Workspaces()
}

// Jobs returns the underlying JobManager (useful for inspection and tests).
func (e *LocalExecutor) Jobs() *JobManager {
	return e.jobs
}

// Shutdown terminates all running background bash process groups cleanly.
func (e *LocalExecutor) Shutdown() {
	if e.jobs != nil {
		e.jobs.Shutdown()
	}
}

type toolOutput struct {
	text string
	data map[string]any
}

// Execute dispatches a ToolCallFrame to the matching local tool implementation
// and enforces 64 KiB UTF-8-safe output truncation.
func (e *LocalExecutor) Execute(ctx context.Context, call protocol.ToolCallFrame) protocol.ToolResultFrame {
	start := time.Now()
	args := call.Args
	if args == nil {
		args = map[string]any{}
	}

	var (
		out toolOutput
		err error
	)

	switch call.Tool {
	case protocol.ToolRead:
		out, err = e.execRead(ctx, args)
	case protocol.ToolGlob:
		out, err = e.execGlob(ctx, args)
	case protocol.ToolGrep:
		out, err = e.execGrep(ctx, args)
	case protocol.ToolWrite:
		out, err = e.execWrite(ctx, args)
	case protocol.ToolEdit:
		out, err = e.execEdit(ctx, args)
	case protocol.ToolBash:
		out, err = e.execBash(ctx, args)
	case protocol.ToolBashStatus:
		out, err = e.execBashStatus(ctx, args)
	default:
		err = &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("unknown tool %q", call.Tool),
		}
	}

	durationMs := time.Since(start).Milliseconds()

	if err != nil {
		var pe *protocol.ProtocolError
		if !errors.As(err, &pe) {
			if errors.Is(err, context.Canceled) {
				pe = &protocol.ProtocolError{
					Code:    protocol.ErrToolCancelled,
					Message: "tool execution cancelled",
				}
			} else if errors.Is(err, context.DeadlineExceeded) {
				pe = &protocol.ProtocolError{
					Code:    protocol.ErrToolTimeout,
					Message: "tool execution timed out",
				}
			} else {
				pe = &protocol.ProtocolError{
					Code:    protocol.ErrInternalError,
					Message: err.Error(),
				}
			}
		}
		return protocol.ToolResultFrame{
			Type:       protocol.FrameTypeToolResult,
			CallID:     call.CallID,
			OK:         false,
			Error:      pe,
			DurationMs: durationMs,
		}
	}

	text, truncated, origBytes := protocol.TruncateOutput(out.text, protocol.MaxToolOutputBytes)
	data := out.data
	if data != nil {
		if _, hasTrunc := data["truncated"]; hasTrunc || truncated {
			data["truncated"] = truncated
		}
	}

	res := protocol.ToolResultFrame{
		Type:       protocol.FrameTypeToolResult,
		CallID:     call.CallID,
		OK:         true,
		Text:       text,
		Data:       data,
		DurationMs: durationMs,
		Truncated:  truncated,
	}
	if truncated {
		res.OriginalBytes = origBytes
	}
	return res
}

func decodeArgs(raw map[string]any, dst any) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("invalid arguments: %v", err),
		}
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("invalid arguments: %v", err),
		}
	}
	return nil
}

func hasArg(raw map[string]any, key string) bool {
	v, ok := raw[key]
	return ok && v != nil
}

func mapOSError(err error, target string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return &protocol.ProtocolError{
			Code:    protocol.ErrFileNotFound,
			Message: fmt.Sprintf("path %q not found", target),
		}
	}
	if errors.Is(err, os.ErrPermission) {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPermissionDenied,
			Message: fmt.Sprintf("permission denied on %q: %v", target, err),
		}
	}
	return &protocol.ProtocolError{
		Code:    protocol.ErrInternalError,
		Message: fmt.Sprintf("filesystem error on %q: %v", target, err),
	}
}
