package tools

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/wrfly/tether/agent/internal/protocol"
)

const (
	defaultReadOffset = 1
	defaultReadLimit  = 200
	maxReadLimit      = 2000
	binarySniffBytes  = 512
)

func (e *LocalExecutor) execRead(ctx context.Context, raw map[string]any) (toolOutput, error) {
	if err := ctx.Err(); err != nil {
		return toolOutput{}, err
	}

	var args protocol.ReadArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolOutput{}, err
	}
	if strings.TrimSpace(args.Path) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "read requires a non-empty 'path'",
		}
	}

	offset := defaultReadOffset
	if hasArg(raw, "offset") {
		if args.Offset < 1 {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: "offset must be >= 1",
			}
		}
		offset = args.Offset
	}

	limit := defaultReadLimit
	if hasArg(raw, "limit") {
		if args.Limit < 1 || args.Limit > maxReadLimit {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("limit must be between 1 and %d", maxReadLimit),
			}
		}
		limit = args.Limit
	}

	resolved, err := e.guard.ResolveExisting(args.Path)
	if err != nil {
		return toolOutput{}, err
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}
	if info.IsDir() {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("path %q is a directory, not a file", args.Path),
		}
	}

	f, err := os.Open(resolved)
	if err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}
	defer f.Close()

	// Sniff first 512 bytes for binary detection before reading full file.
	sniff := make([]byte, binarySniffBytes)
	n, readErr := io.ReadFull(f, sniff)
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		return toolOutput{}, mapOSError(readErr, args.Path)
	}
	sniff = sniff[:n]
	if isBinaryData(sniff, n == binarySniffBytes) {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrBinaryFile,
			Message: fmt.Sprintf("file %q appears to be binary and cannot be read as UTF-8 text", args.Path),
		}
	}

	rest, err := io.ReadAll(f)
	if err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}
	content := make([]byte, 0, len(sniff)+len(rest))
	content = append(content, sniff...)
	content = append(content, rest...)

	relPath := e.guard.RelPath(resolved)
	lines := splitTextLines(string(content))
	totalLines := len(lines)

	if totalLines == 0 {
		header := fmt.Sprintf("# %s (lines 0-0 of 0)", relPath)
		return toolOutput{
			text: header,
			data: map[string]any{
				"path":        relPath,
				"start_line":  0,
				"end_line":    0,
				"total_lines": 0,
				"truncated":   false,
			},
		}, nil
	}

	if offset > totalLines {
		header := fmt.Sprintf("# %s (lines 0-0 of %d; offset %d past EOF)", relPath, totalLines, offset)
		return toolOutput{
			text: header,
			data: map[string]any{
				"path":        relPath,
				"start_line":  0,
				"end_line":    0,
				"total_lines": totalLines,
				"truncated":   false,
			},
		}, nil
	}

	startIdx := offset - 1
	endIdx := startIdx + limit
	if endIdx > totalLines {
		endIdx = totalLines
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# %s (lines %d-%d of %d)", relPath, offset, endIdx, totalLines)
	for i := startIdx; i < endIdx; i++ {
		b.WriteByte('\n')
		fmt.Fprintf(&b, "%d: %s", i+1, lines[i])
	}

	return toolOutput{
		text: b.String(),
		data: map[string]any{
			"path":        relPath,
			"start_line":  offset,
			"end_line":    endIdx,
			"total_lines": totalLines,
			"truncated":   false,
		},
	}, nil
}

// isBinaryData detects binary payloads by checking for NUL bytes or a high ratio
// of invalid UTF-8 / non-text control bytes in the sniffed prefix.
// truncatedPrefix should be true if sample was cut at a fixed byte boundary so an
// incomplete trailing UTF-8 sequence is not falsely counted as invalid.
func isBinaryData(sample []byte, truncatedPrefix bool) bool {
	if len(sample) == 0 {
		return false
	}
	if bytes.IndexByte(sample, 0x00) >= 0 {
		return true
	}

	data := sample
	if truncatedPrefix {
		// Strip up to 3 trailing bytes if they are the start of an incomplete UTF-8 rune.
		for trim := 1; trim <= 3 && len(data) > 0; trim++ {
			idx := len(data) - trim
			if utf8.RuneStart(data[idx]) {
				if !utf8.FullRune(data[idx:]) {
					data = data[:idx]
				}
				break
			}
		}
	}
	if len(data) == 0 {
		return false
	}

	badBytes := 0
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			badBytes++
		} else if r < 0x09 || (r >= 0x0e && r <= 0x1f) {
			badBytes += size
		}
		i += size
	}
	return badBytes*100 > len(data)*30
}

// isBinaryFile opens path and sniffs up to 512 bytes for binary content.
func isBinaryFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	buf := make([]byte, binarySniffBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, err
	}
	return isBinaryData(buf[:n], n == binarySniffBytes), nil
}

func splitTextLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}
