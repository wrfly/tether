package tools

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
)

const (
	defaultGlobMaxResults = 200
	maxGlobMaxResults     = 1000
	maxBraceExpansions    = 64
)

var (
	// Configurable safety ceilings for directory walks (overridable in tests).
	maxGlobScannedEntries = 50000
	maxGlobCandidates     = 10000
)

func pathOrPatternMentionsDotGit(p string) bool {
	norm := filepath.ToSlash(strings.TrimSpace(p))
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".git" {
			return true
		}
	}
	return false
}

type globEntry struct {
	relPath string
	modTime time.Time
}

func (e *LocalExecutor) execGlob(ctx context.Context, raw map[string]any) (toolOutput, error) {
	if err := ctx.Err(); err != nil {
		return toolOutput{}, err
	}

	var args protocol.GlobArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolOutput{}, err
	}
	if strings.TrimSpace(args.Pattern) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "glob requires a non-empty 'pattern'",
		}
	}

	maxResults := defaultGlobMaxResults
	if hasArg(raw, "max_results") {
		if args.MaxResults < 1 || args.MaxResults > maxGlobMaxResults {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("max_results must be between 1 and %d", maxGlobMaxResults),
			}
		}
		maxResults = args.MaxResults
	}

	matcher, err := compileGlob(args.Pattern)
	if err != nil {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("invalid glob pattern %q: %v", args.Pattern, err),
		}
	}

	searchPath := "."
	if strings.TrimSpace(args.Path) != "" {
		searchPath = args.Path
	}
	baseDir, ws, err := e.guard.ResolveExisting(args.Workspace, searchPath)
	if err != nil {
		return toolOutput{}, err
	}
	baseInfo, err := os.Stat(baseDir)
	if err != nil {
		return toolOutput{}, mapOSError(err, searchPath)
	}
	if !baseInfo.IsDir() {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("path %q is not a directory", searchPath),
		}
	}

	skipDotGit := !pathOrPatternMentionsDotGit(args.Pattern) && !pathOrPatternMentionsDotGit(searchPath)

	var (
		matches        []globEntry
		scannedEntries int
		scanCapped     bool
	)
	visitedDirs := map[string]bool{baseDir: true}

	var walk func(dir string, relPrefix string) error
	walk = func(dir string, relPrefix string) error {
		if scanCapped {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			// Skip unreadable subdirectories gracefully rather than failing the whole walk.
			return nil
		}
		for _, entry := range entries {
			if scanCapped {
				return nil
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			if skipDotGit && name == ".git" {
				continue
			}
			if maxGlobScannedEntries > 0 && scannedEntries >= maxGlobScannedEntries {
				scanCapped = true
				return nil
			}
			scannedEntries++

			fullPath := filepath.Join(dir, name)
			relToBase := name
			if relPrefix != "" {
				relToBase = relPrefix + "/" + name
			}

			isSymlink := entry.Type()&os.ModeSymlink != 0
			targetPath := fullPath
			var info os.FileInfo

			if isSymlink {
				resolved, evalErr := filepath.EvalSymlinks(fullPath)
				if evalErr != nil || !ws.Guard.isWithinRoot(resolved) {
					continue
				}
				targetPath = resolved
				statInfo, statErr := os.Stat(targetPath)
				if statErr != nil {
					continue
				}
				info = statInfo
			} else {
				var infoErr error
				info, infoErr = entry.Info()
				if infoErr != nil {
					continue
				}
			}

			if info.IsDir() {
				realDir := targetPath
				if !isSymlink {
					if r, rerr := filepath.EvalSymlinks(fullPath); rerr == nil {
						realDir = r
					}
				}
				if !ws.Guard.isWithinRoot(realDir) || visitedDirs[realDir] {
					continue
				}
				visitedDirs[realDir] = true
				if err := walk(fullPath, relToBase); err != nil {
					return err
				}
				continue
			}

			if matcher.Match(relToBase) {
				relToRoot := e.guard.FormatPath(ws, fullPath)
				matches = append(matches, globEntry{
					relPath: relToRoot,
					modTime: info.ModTime(),
				})
				if maxGlobCandidates > 0 && len(matches) >= maxGlobCandidates {
					scanCapped = true
					return nil
				}
			}
		}
		return nil
	}

	if err := walk(baseDir, ""); err != nil {
		return toolOutput{}, err
	}

	// Sort by modification time descending, with deterministic path tie-breaker ascending.
	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].modTime.Equal(matches[j].modTime) {
			return matches[i].modTime.After(matches[j].modTime)
		}
		return matches[i].relPath < matches[j].relPath
	})

	total := len(matches)
	capped := scanCapped
	shown := matches
	if total > maxResults {
		shown = matches[:maxResults]
		capped = true
	}

	var b strings.Builder
	for i, m := range shown {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(m.relPath)
	}
	if scanCapped {
		fmt.Fprintf(&b, "\n... (showing %d of %d+ matches; scan limit reached)", len(shown), total)
	} else if capped {
		fmt.Fprintf(&b, "\n... (showing %d of %d matches)", len(shown), total)
	}

	data := map[string]any{
		"total_matches": total,
		"returned":      len(shown),
		"capped":        capped,
		"truncated":     false,
	}
	if scanCapped {
		data["scan_capped"] = true
	}

	return toolOutput{
		text: b.String(),
		data: data,
	}, nil
}

// globMatcher supports *, **, ?, [...], and {a,b} brace expansion.
type globMatcher struct {
	patterns [][]string
}

func compileGlob(pattern string) (*globMatcher, error) {
	norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pattern)), "./")
	norm = strings.TrimPrefix(norm, "/")
	if norm == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	expanded, err := expandBraces(norm)
	if err != nil {
		return nil, err
	}
	patterns := make([][]string, 0, len(expanded))
	for _, p := range expanded {
		segs := splitGlobSegments(p)
		// Validate each non-** segment against path.Match syntax.
		for _, seg := range segs {
			if seg == "**" {
				continue
			}
			if _, err := path.Match(seg, ""); err != nil {
				return nil, err
			}
		}
		patterns = append(patterns, segs)
	}
	return &globMatcher{patterns: patterns}, nil
}

func (m *globMatcher) Match(relPath string) bool {
	norm := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	pathSegs := splitGlobSegments(norm)
	for _, patSegs := range m.patterns {
		if matchSegments(patSegs, pathSegs) {
			return true
		}
	}
	return false
}

func splitGlobSegments(p string) []string {
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s == "" || s == "." {
			continue
		}
		// Collapse consecutive "**" segments to avoid redundant DP work.
		if s == "**" && len(out) > 0 && out[len(out)-1] == "**" {
			continue
		}
		out = append(out, s)
	}
	return out
}

// matchSegments matches glob segments (supporting ** across 0+ directories)
// against path segments using iterative DP.
func matchSegments(pat, segs []string) bool {
	pLen, sLen := len(pat), len(segs)
	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, sLen+1)
	}
	dp[0][0] = true
	for i := 1; i <= pLen; i++ {
		if pat[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}

	for i := 1; i <= pLen; i++ {
		for j := 1; j <= sLen; j++ {
			if pat[i-1] == "**" {
				// ** matches zero segments (dp[i-1][j]) or consumes one segment (dp[i][j-1]).
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if dp[i-1][j-1] {
				ok, err := path.Match(pat[i-1], segs[j-1])
				if err == nil && ok {
					dp[i][j] = true
				}
			}
		}
	}
	return dp[pLen][sLen]
}

// expandBraces expands top-level and nested {a,b} expressions up to maxBraceExpansions.
func expandBraces(pattern string) ([]string, error) {
	openIdx := -1
	depth := 0
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '{':
			if depth == 0 {
				openIdx = i
			}
			depth++
		case '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("unmatched '}'")
			}
			if depth == 0 && openIdx >= 0 {
				prefix := pattern[:openIdx]
				inner := pattern[openIdx+1 : i]
				suffix := pattern[i+1:]

				alts := splitTopLevelCommas(inner)
				if len(alts) == 1 {
					// Single element {foo} — keep expanding suffix.
					rest, err := expandBraces(suffix)
					if err != nil {
						return nil, err
					}
					out := make([]string, 0, len(rest))
					for _, r := range rest {
						out = append(out, prefix+alts[0]+r)
					}
					return out, nil
				}

				suffixExp, err := expandBraces(suffix)
				if err != nil {
					return nil, err
				}
				var out []string
				for _, alt := range alts {
					altExp, err := expandBraces(alt)
					if err != nil {
						return nil, err
					}
					for _, a := range altExp {
						for _, s := range suffixExp {
							out = append(out, prefix+a+s)
							if len(out) > maxBraceExpansions {
								return nil, fmt.Errorf("brace expansion exceeds limit of %d alternatives", maxBraceExpansions)
							}
						}
					}
				}
				return out, nil
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unclosed '{'")
	}
	return []string{pattern}, nil
}

func splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}
