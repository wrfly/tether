// Package tools implements the local Agent tool executors and --dir confinement.
package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wrfly/tether/agent/internal/protocol"
)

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

// ResolveExisting resolves a path that must already exist and stay inside Root.
func (g *PathGuard) ResolveExisting(target string) (string, error) {
	candidate := g.join(target)
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if os.IsNotExist(err) {
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrFileNotFound,
				Message: fmt.Sprintf("path %q not found", target),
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
// nearest existing ancestor via EvalSymlinks stays inside Root.
func (g *PathGuard) ResolveForWrite(target string) (string, error) {
	candidate := g.join(target)

	// Walk upward until we hit an existing ancestor so symlinks cannot escape Root.
	cur := candidate
	var missing []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			finalPath := resolved
			for i := len(missing) - 1; i >= 0; i-- {
				finalPath = filepath.Join(finalPath, missing[i])
			}
			if !g.isWithinRoot(finalPath) {
				return "", &protocol.ProtocolError{
					Code:    protocol.ErrPathOutsideRoot,
					Message: fmt.Sprintf("path %q resolves outside agent root %q", target, g.root),
				}
			}
			return finalPath, nil
		}
		if !os.IsNotExist(err) {
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrPermissionDenied,
				Message: fmt.Sprintf("cannot resolve path %q: %v", target, err),
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", &protocol.ProtocolError{
				Code:    protocol.ErrPathOutsideRoot,
				Message: fmt.Sprintf("path %q has no valid ancestor inside root %q", target, g.root),
			}
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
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
