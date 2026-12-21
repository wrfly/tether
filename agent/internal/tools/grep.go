package tools

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/wrfly/tether/agent/internal/protocol"
)

const (
	defaultGrepMaxMatches   = 100
	maxGrepMaxMatches       = 500
	maxGrepContextLines     = 10
	maxGrepFileBytes        = int64(16 * 1024 * 1024) // 16 MiB per-file safety cap
	maxGrepLineBytes        = 1 * 1024 * 1024         // 1 MiB per-line safety cap
	grepOutputEarlyStopSize = protocol.MaxToolOutputBytes + 8192
)

type grepLine struct {
	num  int
	text string
}

func (e *LocalExecutor) execGrep(ctx context.Context, raw map[string]any) (toolOutput, error) {
	if err := ctx.Err(); err != nil {
		return toolOutput{}, err
	}

	var args protocol.GrepArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolOutput{}, err
	}
	if args.Pattern == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "grep requires a non-empty 'pattern'",
		}
	}

	contextLines := 0
	if hasArg(raw, "context_lines") {
		if args.ContextLines < 0 || args.ContextLines > maxGrepContextLines {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("context_lines must be between 0 and %d", maxGrepContextLines),
			}
		}
		contextLines = args.ContextLines
	}

	maxMatches := defaultGrepMaxMatches
	if hasArg(raw, "max_matches") {
		if args.MaxMatches < 1 || args.MaxMatches > maxGrepMaxMatches {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("max_matches must be between 1 and %d", maxGrepMaxMatches),
			}
		}
		maxMatches = args.MaxMatches
	}

	expr := args.Pattern
	if args.Literal {
		expr = regexp.QuoteMeta(expr)
	}
	if args.CaseInsensitive {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("invalid regex pattern %q: %v", args.Pattern, err),
		}
	}

	var filter *globMatcher
	if strings.TrimSpace(args.Glob) != "" {
		filter, err = compileGlob(args.Glob)
		if err != nil {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("invalid glob filter %q: %v", args.Glob, err),
			}
		}
	}

	searchPath := "."
	if strings.TrimSpace(args.Path) != "" {
		searchPath = args.Path
	}
	resolved, ws, err := e.guard.ResolveExisting(args.Workspace, searchPath)
	if err != nil {
		return toolOutput{}, err
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return toolOutput{}, mapOSError(err, searchPath)
	}

	var (
		out           strings.Builder
		totalMatches  int
		filesSearched int
		capped        bool
		stopEarly     bool
	)

	searchFile := func(filePath, relInWorkspace, displayPath string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if filter != nil {
			base := filepath.Base(filePath)
			if !filter.Match(base) && !filter.Match(relInWorkspace) && !filter.Match(displayPath) {
				return nil
			}
		}

		st, stErr := os.Lstat(filePath)
		if stErr != nil || !st.Mode().IsRegular() || st.Size() > maxGrepFileBytes {
			return nil
		}

		f, err := openFileReadOnlyNoFollow(filePath)
		if err != nil {
			return nil
		}
		defer f.Close()

		finfo, fiErr := f.Stat()
		if fiErr != nil || !finfo.Mode().IsRegular() || finfo.Size() > maxGrepFileBytes {
			return nil
		}

		// Sniff first 512 bytes for binary detection without reopening.
		sniff := make([]byte, binarySniffBytes)
		n, sniffErr := io.ReadFull(f, sniff)
		if sniffErr != nil && sniffErr != io.EOF && sniffErr != io.ErrUnexpectedEOF {
			return nil
		}
		sniff = sniff[:n]
		if isBinaryData(sniff, n == binarySniffBytes) {
			return nil
		}

		filesSearched++
		remLimit := maxGrepFileBytes - int64(n)
		if remLimit < 0 {
			remLimit = 0
		}
		reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(sniff), io.LimitReader(f, remLimit)), 32*1024)

		beforeBuf := make([]grepLine, 0, contextLines)
		afterRem := 0
		lastEmittedLine := 0
		lineNum := 0

		writeLine := func(sep byte, num int, text string) {
			if out.Len() > 0 {
				out.WriteByte('\n')
			}
			fmt.Fprintf(&out, "%s%c%d%c%s", displayPath, sep, num, sep, text)
		}

		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			line, nBytes, _, eof, readErr := readBoundedLine(ctx, reader, maxGrepLineBytes, 0)
			if readErr != nil {
				if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
					return readErr
				}
				return nil
			}
			if nBytes == 0 && eof {
				break
			}
			lineNum++

			if re.MatchString(line) {
				if totalMatches >= maxMatches {
					capped = true
					stopEarly = true
					break
				}
				if contextLines > 0 {
					// Insert block separator when starting a new non-contiguous context block in this file.
					firstToEmit := lineNum
					for _, prev := range beforeBuf {
						if prev.num > lastEmittedLine {
							firstToEmit = prev.num
							break
						}
					}
					if lastEmittedLine > 0 && firstToEmit > lastEmittedLine+1 {
						if out.Len() > 0 {
							out.WriteByte('\n')
						}
						out.WriteString("--")
					}
					for _, prev := range beforeBuf {
						if prev.num > lastEmittedLine {
							writeLine('-', prev.num, prev.text)
							lastEmittedLine = prev.num
						}
					}
				}

				writeLine(':', lineNum, line)
				lastEmittedLine = lineNum
				totalMatches++
				afterRem = contextLines

				if out.Len() >= grepOutputEarlyStopSize {
					stopEarly = true
					break
				}
				if totalMatches >= maxMatches && afterRem == 0 {
					capped = true
					stopEarly = true
					break
				}
			} else if afterRem > 0 {
				writeLine('-', lineNum, line)
				lastEmittedLine = lineNum
				afterRem--
				if out.Len() >= grepOutputEarlyStopSize {
					stopEarly = true
					break
				}
				if totalMatches >= maxMatches && afterRem == 0 {
					capped = true
					stopEarly = true
					break
				}
			}

			if contextLines > 0 {
				if len(beforeBuf) == contextLines {
					copy(beforeBuf, beforeBuf[1:])
					beforeBuf[len(beforeBuf)-1] = grepLine{num: lineNum, text: line}
				} else {
					beforeBuf = append(beforeBuf, grepLine{num: lineNum, text: line})
				}
			}

			if eof {
				break
			}
		}
		return nil
	}

	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return toolOutput{
				text: "",
				data: map[string]any{
					"matches":        0,
					"files_searched": 0,
					"capped":         false,
					"truncated":      false,
				},
			}, nil
		}
		if err := searchFile(resolved, ws.Guard.RelPath(resolved), e.guard.FormatPath(ws, resolved)); err != nil {
			return toolOutput{}, err
		}
	} else {
		visitedDirs := map[string]bool{resolved: true}
		var walk func(dir string) error
		walk = func(dir string) error {
			if stopEarly {
				return nil
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				return nil
			}
			sort.Slice(entries, func(i, j int) bool {
				return entries[i].Name() < entries[j].Name()
			})
			for _, entry := range entries {
				if stopEarly {
					return nil
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				name := entry.Name()
				if name == ".git" {
					continue
				}
				fullPath := filepath.Join(dir, name)

				isSymlink := entry.Type()&os.ModeSymlink != 0
				targetPath := fullPath
				var entryInfo os.FileInfo
				if isSymlink {
					realPath, evalErr := filepath.EvalSymlinks(fullPath)
					if evalErr != nil || !ws.Guard.isWithinRoot(realPath) {
						continue
					}
					targetPath = realPath
					st, stErr := os.Stat(targetPath)
					if stErr != nil {
						continue
					}
					entryInfo = st
				} else {
					var ierr error
					entryInfo, ierr = entry.Info()
					if ierr != nil {
						continue
					}
				}

				if entryInfo.IsDir() {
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
					if err := walk(fullPath); err != nil {
						return err
					}
					continue
				}

				if !entryInfo.Mode().IsRegular() || entryInfo.Size() > maxGrepFileBytes {
					continue
				}
				if err := searchFile(targetPath, ws.Guard.RelPath(fullPath), e.guard.FormatPath(ws, fullPath)); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk(resolved); err != nil {
			return toolOutput{}, err
		}
	}

	if capped && out.Len() < protocol.MaxToolOutputBytes {
		fmt.Fprintf(&out, "\n... (stopped at max_matches=%d)", maxMatches)
	}

	return toolOutput{
		text: out.String(),
		data: map[string]any{
			"matches":        totalMatches,
			"files_searched": filesSearched,
			"capped":         capped,
			"truncated":      false,
		},
	}, nil
}
