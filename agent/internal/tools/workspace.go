package tools

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wrfly/tether/agent/internal/protocol"
)

// WorkspaceSpec defines an input workspace root (optional explicit name + directory path).
type WorkspaceSpec struct {
	Name string
	Path string
}

// Workspace represents a canonicalized authorized root directory and its PathGuard.
type Workspace struct {
	Name  string
	Path  string
	Guard *PathGuard
}

// MultiPathGuard enforces strict containment across one or more canonicalized
// workspace roots. Single-workspace mode preserves 100% backward-compatible
// relative path formatting and error behavior.
type MultiPathGuard struct {
	workspaces []*Workspace
	byName     map[string]*Workspace
}

// ParseWorkspaceSpec parses a single --dir value.
// Supported forms:
//   - "/path/to/project" or "./project" (auto-named from directory basename)
//   - "alias=/path/to/project" or "alias=./project" (explicit workspace name)
//
// Values whose prefix before '=' contains a path separator ('/' or '\') are
// treated as plain filesystem paths rather than name=path aliases.
func ParseWorkspaceSpec(raw string) (WorkspaceSpec, error) {
	if strings.TrimSpace(raw) == "" {
		return WorkspaceSpec{}, fmt.Errorf("workspace directory must not be empty")
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return WorkspaceSpec{}, fmt.Errorf("workspace spec %q contains forbidden control characters", raw)
	}

	if eq := strings.IndexByte(raw, '='); eq >= 0 {
		prefix := raw[:eq]
		if !strings.ContainsAny(prefix, `/\`) {
			name := strings.TrimSpace(prefix)
			path := raw[eq+1:]
			if err := validateWorkspaceName(name); err != nil {
				return WorkspaceSpec{}, fmt.Errorf("invalid workspace name in %q: %w", raw, err)
			}
			if strings.TrimSpace(path) == "" {
				return WorkspaceSpec{}, fmt.Errorf("workspace %q requires a non-empty directory path", name)
			}
			return WorkspaceSpec{Name: name, Path: path}, nil
		}
	}

	return WorkspaceSpec{Path: raw}, nil
}

// ParseWorkspaceSpecs parses one or more --dir CLI values.
// If rawDirs is empty, defaults to a single "." workspace.
func ParseWorkspaceSpecs(rawDirs []string) ([]WorkspaceSpec, error) {
	if len(rawDirs) == 0 {
		rawDirs = []string{"."}
	}
	specs := make([]WorkspaceSpec, 0, len(rawDirs))
	for _, raw := range rawDirs {
		spec, err := ParseWorkspaceSpec(raw)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// ResolveAbsWorkspaceArg converts the path component of a --dir argument to an
// absolute path while preserving any explicit "name=" alias prefix.
func ResolveAbsWorkspaceArg(raw string) (string, error) {
	spec, err := ParseWorkspaceSpec(raw)
	if err != nil {
		return "", err
	}
	absPath, err := filepath.Abs(spec.Path)
	if err != nil {
		return "", fmt.Errorf("resolve --dir %q: %w", raw, err)
	}
	if spec.Name != "" {
		return spec.Name + "=" + absPath, nil
	}
	return absPath, nil
}

// ExtractDirPath returns the filesystem path portion of a --dir spec,
// stripping an optional "name=" prefix if present.
func ExtractDirPath(raw string) string {
	spec, err := ParseWorkspaceSpec(raw)
	if err != nil {
		return raw
	}
	return spec.Path
}

func validateWorkspaceName(name string) error {
	if name == "" {
		return fmt.Errorf("workspace name must not be empty")
	}
	if name == "." || name == ".." {
		return fmt.Errorf("workspace name %q is reserved", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("workspace name %q must not contain path separators", name)
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		return fmt.Errorf("workspace name %q contains forbidden control characters", name)
	}
	return nil
}

func defaultWorkspaceName(canonicalPath string) string {
	base := filepath.Base(canonicalPath)
	if base == "" || base == "." || base == string(filepath.Separator) || base == "/" {
		return "root"
	}
	return base
}

// NewMultiPathGuard canonicalizes and validates every workspace root via
// NewPathGuard (Abs + EvalSymlinks + IsDir), assigning deterministic unique
// workspace names while preserving input order.
func NewMultiPathGuard(specs ...WorkspaceSpec) (*MultiPathGuard, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("at least one workspace directory is required")
	}

	type resolvedSpec struct {
		explicitName string
		guard        *PathGuard
	}

	resolved := make([]resolvedSpec, 0, len(specs))
	explicitUsed := make(map[string]bool)
	unnamedPaths := make(map[string]bool)

	for _, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		if name != "" {
			if err := validateWorkspaceName(name); err != nil {
				return nil, err
			}
			if explicitUsed[name] {
				return nil, fmt.Errorf("duplicate workspace name %q", name)
			}
			explicitUsed[name] = true
		}

		guard, err := NewPathGuard(spec.Path)
		if err != nil {
			return nil, err
		}

		// Deduplicate repeated unnamed entries pointing to the exact same canonical path.
		if name == "" {
			if unnamedPaths[guard.Root()] {
				continue
			}
			unnamedPaths[guard.Root()] = true
		}

		resolved = append(resolved, resolvedSpec{
			explicitName: name,
			guard:        guard,
		})
	}

	if len(resolved) == 0 {
		return nil, fmt.Errorf("at least one workspace directory is required")
	}

	usedNames := make(map[string]bool, len(resolved))
	for name := range explicitUsed {
		usedNames[name] = true
	}

	workspaces := make([]*Workspace, 0, len(resolved))
	byName := make(map[string]*Workspace, len(resolved))

	for _, item := range resolved {
		name := item.explicitName
		if name == "" {
			base := defaultWorkspaceName(item.guard.Root())
			candidate := base
			for suffix := 2; usedNames[candidate]; suffix++ {
				candidate = fmt.Sprintf("%s-%d", base, suffix)
			}
			name = candidate
			usedNames[name] = true
		}
		ws := &Workspace{
			Name:  name,
			Path:  item.guard.Root(),
			Guard: item.guard,
		}
		workspaces = append(workspaces, ws)
		byName[name] = ws
	}

	return &MultiPathGuard{
		workspaces: workspaces,
		byName:     byName,
	}, nil
}

// Root returns the canonical primary (first) workspace root directory.
func (g *MultiPathGuard) Root() string {
	return g.workspaces[0].Path
}

// Workspaces returns the ordered list of authorized workspaces for hello / diagnostics.
func (g *MultiPathGuard) Workspaces() []protocol.WorkspaceInfo {
	out := make([]protocol.WorkspaceInfo, len(g.workspaces))
	for i, ws := range g.workspaces {
		out[i] = protocol.WorkspaceInfo{
			Name: ws.Name,
			Path: ws.Path,
		}
	}
	return out
}

// Count returns the number of authorized workspaces.
func (g *MultiPathGuard) Count() int {
	return len(g.workspaces)
}

// IsMulti reports whether more than one workspace is configured.
func (g *MultiPathGuard) IsMulti() bool {
	return len(g.workspaces) > 1
}

// Lookup finds an authorized workspace by exact name.
func (g *MultiPathGuard) Lookup(name string) (*Workspace, bool) {
	ws, ok := g.byName[strings.TrimSpace(name)]
	return ws, ok
}

// DefaultWorkspace returns the first/primary workspace.
func (g *MultiPathGuard) DefaultWorkspace() *Workspace {
	return g.workspaces[0]
}

// IsWithinAnyRoot reports whether resolved falls within at least one authorized root.
func (g *MultiPathGuard) IsWithinAnyRoot(resolved string) bool {
	return g.WorkspaceForResolved(resolved) != nil
}

// WorkspaceForResolved returns the most specific (deepest) authorized workspace
// containing canonical path resolved, or nil if resolved is outside all roots.
func (g *MultiPathGuard) WorkspaceForResolved(resolved string) *Workspace {
	var best *Workspace
	for _, ws := range g.workspaces {
		if !ws.Guard.isWithinRoot(resolved) {
			continue
		}
		if best == nil || len(ws.Path) > len(best.Path) {
			best = ws
		}
	}
	return best
}

// FormatPath formats a resolved path for tool output.
// Single-workspace mode returns the plain relative path (100% backward compatible).
// Multi-workspace mode prefixes the path with "<workspace>/" for unambiguous addressing.
func (g *MultiPathGuard) FormatPath(ws *Workspace, resolved string) string {
	if ws == nil {
		ws = g.WorkspaceForResolved(resolved)
	}
	if ws == nil {
		return filepath.ToSlash(resolved)
	}
	rel := ws.Guard.RelPath(resolved)
	if !g.IsMulti() {
		return rel
	}
	if rel == "." || rel == "" {
		return ws.Name
	}
	return ws.Name + "/" + rel
}

// DescribeWorkspaces formats available workspaces for model-guiding error messages.
func (g *MultiPathGuard) DescribeWorkspaces() string {
	parts := make([]string, len(g.workspaces))
	for i, ws := range g.workspaces {
		parts[i] = fmt.Sprintf("%s (%s)", ws.Name, ws.Path)
	}
	return strings.Join(parts, ", ")
}

// ResolveExisting resolves an existing target path within authorized workspaces.
// Addressing precedence:
//  1. Explicit workspace: resolve strictly inside that workspace's PathGuard.
//  2. Absolute path (without workspace): canonicalize and verify containment in an authorized workspace.
//  3. Relative path (without workspace):
//     - Single workspace: resolve inside the sole workspace.
//     - Multi workspace: match "<workspace>/<subpath>" (or "<workspace>"), rejecting ambiguity
//       if default workspace also contains the same relative path; otherwise fall back to the
//       primary/default workspace and include available workspaces on FILE_NOT_FOUND.
func (g *MultiPathGuard) ResolveExisting(workspace, target string) (string, *Workspace, error) {
	wsName := strings.TrimSpace(workspace)
	if wsName != "" {
		ws, ok := g.Lookup(wsName)
		if !ok {
			return "", nil, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("unknown workspace %q; available workspaces: %s", wsName, g.DescribeWorkspaces()),
			}
		}
		if strings.TrimSpace(target) == "" {
			target = "."
		}
		resolved, err := ws.Guard.ResolveExisting(target)
		if err != nil {
			return "", nil, err
		}
		return resolved, ws, nil
	}

	if strings.TrimSpace(target) == "" || target == "." {
		ws := g.DefaultWorkspace()
		return ws.Path, ws, nil
	}

	if filepath.IsAbs(target) {
		return g.resolveExistingAbsolute(target)
	}

	if !g.IsMulti() {
		ws := g.DefaultWorkspace()
		resolved, err := ws.Guard.ResolveExisting(target)
		if err != nil {
			return "", nil, err
		}
		return resolved, ws, nil
	}

	firstSeg, rest := splitFirstPathSegment(target)
	if ws, matched := g.Lookup(firstSeg); matched {
		subTarget := rest
		if subTarget == "" {
			subTarget = "."
		}
		wsPath, wsErr := ws.Guard.ResolveExisting(subTarget)
		if isProtocolErrorCode(wsErr, protocol.ErrPathOutsideRoot) {
			return "", nil, wsErr
		}

		defaultWS := g.DefaultWorkspace()
		defPath, defErr := defaultWS.Guard.ResolveExisting(target)

		if wsErr == nil && defErr == nil && wsPath != defPath {
			return "", nil, &protocol.ProtocolError{
				Code: protocol.ErrInvalidArgument,
				Message: fmt.Sprintf(
					"ambiguous relative path %q matches both workspace %q and default workspace %q; specify 'workspace' explicitly (available workspaces: %s)",
					target, ws.Name, defaultWS.Name, g.DescribeWorkspaces(),
				),
			}
		}
		if wsErr == nil {
			return wsPath, ws, nil
		}
		if defErr == nil {
			return defPath, defaultWS, nil
		}
		if isProtocolErrorCode(defErr, protocol.ErrPathOutsideRoot) {
			return "", nil, defErr
		}
		return "", nil, &protocol.ProtocolError{
			Code: protocol.ErrFileNotFound,
			Message: fmt.Sprintf(
				"path %q not found; available workspaces: %s",
				target, g.DescribeWorkspaces(),
			),
		}
	}

	defaultWS := g.DefaultWorkspace()
	resolved, err := defaultWS.Guard.ResolveExisting(target)
	if err != nil {
		if isProtocolErrorCode(err, protocol.ErrFileNotFound) {
			return "", nil, &protocol.ProtocolError{
				Code: protocol.ErrFileNotFound,
				Message: fmt.Sprintf(
					"path %q not found in default workspace %q; available workspaces: %s (specify 'workspace', '<workspace>/<path>', or an absolute path)",
					target, defaultWS.Name, g.DescribeWorkspaces(),
				),
			}
		}
		return "", nil, err
	}
	return resolved, defaultWS, nil
}

// ResolveForWrite resolves a target path (which may not exist yet) within authorized workspaces.
func (g *MultiPathGuard) ResolveForWrite(workspace, target string) (string, *Workspace, error) {
	wsName := strings.TrimSpace(workspace)
	if wsName != "" {
		ws, ok := g.Lookup(wsName)
		if !ok {
			return "", nil, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("unknown workspace %q; available workspaces: %s", wsName, g.DescribeWorkspaces()),
			}
		}
		resolved, err := ws.Guard.ResolveForWrite(target)
		if err != nil {
			return "", nil, err
		}
		return resolved, ws, nil
	}

	if filepath.IsAbs(target) {
		return g.resolveForWriteAbsolute(target)
	}

	if !g.IsMulti() {
		ws := g.DefaultWorkspace()
		resolved, err := ws.Guard.ResolveForWrite(target)
		if err != nil {
			return "", nil, err
		}
		return resolved, ws, nil
	}

	firstSeg, rest := splitFirstPathSegment(target)
	if ws, matched := g.Lookup(firstSeg); matched {
		subTarget := rest
		if subTarget == "" {
			subTarget = "."
		}
		wsPath, wsErr := ws.Guard.ResolveForWrite(subTarget)
		if wsErr != nil {
			return "", nil, wsErr
		}

		// Detect ambiguity if default workspace already has an entry named firstSeg.
		defaultWS := g.DefaultWorkspace()
		if _, lerr := os.Lstat(filepath.Join(defaultWS.Path, firstSeg)); lerr == nil {
			defPath, defErr := defaultWS.Guard.ResolveForWrite(target)
			if defErr == nil && defPath != wsPath {
				return "", nil, &protocol.ProtocolError{
					Code: protocol.ErrInvalidArgument,
					Message: fmt.Sprintf(
						"ambiguous relative path %q matches both workspace %q and existing entry in default workspace %q; specify 'workspace' explicitly (available workspaces: %s)",
						target, ws.Name, defaultWS.Name, g.DescribeWorkspaces(),
					),
				}
			}
		}

		return wsPath, ws, nil
	}

	defaultWS := g.DefaultWorkspace()
	resolved, err := defaultWS.Guard.ResolveForWrite(target)
	if err != nil {
		return "", nil, err
	}
	return resolved, defaultWS, nil
}

func (g *MultiPathGuard) resolveExistingAbsolute(target string) (string, *Workspace, error) {
	cleaned := filepath.Clean(target)
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			finalPath, walkErr := resolveCanonicalForWrite(cleaned, target, 0)
			if walkErr != nil {
				return "", nil, walkErr
			}
			if ws := g.WorkspaceForResolved(finalPath); ws == nil {
				return "", nil, g.outsideRootError(target)
			}
			msg := fmt.Sprintf("path %q not found", target)
			if g.IsMulti() {
				msg = fmt.Sprintf("path %q not found (available workspaces: %s)", target, g.DescribeWorkspaces())
			}
			return "", nil, &protocol.ProtocolError{
				Code:    protocol.ErrFileNotFound,
				Message: msg,
			}
		}
		if errors.Is(err, os.ErrPermission) {
			return "", nil, &protocol.ProtocolError{
				Code:    protocol.ErrPermissionDenied,
				Message: fmt.Sprintf("permission denied resolving path %q: %v", target, err),
			}
		}
		return "", nil, &protocol.ProtocolError{
			Code:    protocol.ErrPermissionDenied,
			Message: fmt.Sprintf("cannot resolve path %q: %v", target, err),
		}
	}

	ws := g.WorkspaceForResolved(resolved)
	if ws == nil {
		return "", nil, g.outsideRootError(target)
	}
	return resolved, ws, nil
}

func (g *MultiPathGuard) resolveForWriteAbsolute(target string) (string, *Workspace, error) {
	cleaned := filepath.Clean(target)
	finalPath, err := resolveCanonicalForWrite(cleaned, target, 0)
	if err != nil {
		return "", nil, err
	}
	ws := g.WorkspaceForResolved(finalPath)
	if ws == nil {
		return "", nil, g.outsideRootError(target)
	}
	return finalPath, ws, nil
}

func (g *MultiPathGuard) outsideRootError(target string) error {
	if !g.IsMulti() {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPathOutsideRoot,
			Message: fmt.Sprintf("path %q resolves outside agent root %q", target, g.Root()),
		}
	}
	return &protocol.ProtocolError{
		Code: protocol.ErrPathOutsideRoot,
		Message: fmt.Sprintf(
			"path %q resolves outside all authorized workspaces (%s)",
			target, g.DescribeWorkspaces(),
		),
	}
}

// resolveCanonicalForWrite walks up from candidate to its nearest existing ancestor
// (following dangling symlinks up to maxSymlinkHops) without assuming a single root.
func resolveCanonicalForWrite(candidate, origTarget string, depth int) (string, error) {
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
			return filepath.Clean(finalPath), nil
		}

		if errors.Is(err, os.ErrNotExist) {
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
				return resolveCanonicalForWrite(filepath.Clean(next), origTarget, depth+1)
			}

			parent := filepath.Dir(cur)
			if parent == cur {
				return "", &protocol.ProtocolError{
					Code:    protocol.ErrPathOutsideRoot,
					Message: fmt.Sprintf("path %q has no valid ancestor inside authorized workspaces", origTarget),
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

// splitFirstPathSegment strips leading "./" segments (never "../") and returns
// the first path segment and remaining subpath.
func splitFirstPathSegment(p string) (first string, rest string) {
	norm := filepath.ToSlash(p)
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	if norm == "" || norm == "." {
		return "", ""
	}
	if idx := strings.IndexByte(norm, '/'); idx >= 0 {
		return norm[:idx], norm[idx+1:]
	}
	return norm, ""
}

func isProtocolErrorCode(err error, code protocol.ErrorCode) bool {
	if err == nil {
		return false
	}
	var pe *protocol.ProtocolError
	return errors.As(err, &pe) && pe.Code == code
}
