package tools

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/wrfly/tether/agent/internal/protocol"
)

const (
	defaultReadOffset       = 1
	defaultReadLimit        = 200
	maxReadLimit            = 2000
	binarySniffBytes        = 512
	readStreamBufBytes      = 32 * 1024
	maxReadLineBytes        = 1 * 1024 * 1024  // 1 MiB max buffered bytes for a single line
	maxReadScanBytes        = 16 * 1024 * 1024 // 16 MiB max streaming scan budget
	readOutputEarlyStopSize = protocol.MaxToolOutputBytes + 8192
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

	resolved, ws, err := e.guard.ResolveExisting(args.Workspace, args.Path)
	if err != nil {
		return toolOutput{}, err
	}

	info, err := os.Lstat(resolved)
	if err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}
	if info.IsDir() {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("path %q is a directory, not a file", args.Path),
		}
	}
	if !info.Mode().IsRegular() {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("path %q is not a regular file", args.Path),
		}
	}

	f, err := openFileReadOnlyNoFollow(resolved)
	if err != nil {
		if isNoFollowError(err) {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("path %q is a symlink, not a regular file", args.Path),
			}
		}
		return toolOutput{}, mapOSError(err, args.Path)
	}
	defer f.Close()

	// Re-verify opened descriptor is still a regular file (TOCTOU defense).
	finfo, err := f.Stat()
	if err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}
	if !finfo.Mode().IsRegular() {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: fmt.Sprintf("path %q is not a regular file", args.Path),
		}
	}

	// Sniff first 512 bytes for binary detection before streaming content.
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

	relPath := e.guard.FormatPath(ws, resolved)
	if len(sniff) == 0 {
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

	reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(sniff), f), readStreamBufBytes)

	var (
		linesBuf     strings.Builder
		lineNum      int
		startLine    int
		endLine      int
		collected    int
		scannedBytes int64
		reachedEOF   bool
		stoppedEarly bool
	)

	targetEnd := offset + limit - 1
	maxLineKeep := maxReadLineBytes
	if maxLineKeep > readOutputEarlyStopSize+1024 {
		maxLineKeep = readOutputEarlyStopSize + 1024
	}

	for {
		if err := ctx.Err(); err != nil {
			return toolOutput{}, err
		}

		keepLimit := 0
		if lineNum+1 >= offset {
			keepLimit = maxLineKeep
		}
		remainingBudget := int64(maxReadScanBytes) - scannedBytes
		if remainingBudget <= 0 {
			if collected == 0 {
				return toolOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrPayloadTooLarge,
					Message: fmt.Sprintf("file %q exceeds maximum streaming scan limit (%d bytes) before reaching offset %d", args.Path, maxReadScanBytes, offset),
				}
			}
			stoppedEarly = true
			break
		}

		line, nBytes, hitBudget, eof, err := readBoundedLine(ctx, reader, keepLimit, remainingBudget)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return toolOutput{}, err
			}
			return toolOutput{}, mapOSError(err, args.Path)
		}
		scannedBytes += nBytes

		if nBytes == 0 && eof {
			reachedEOF = true
			break
		}

		lineNum++
		if lineNum >= offset {
			if startLine == 0 {
				startLine = lineNum
			}
			endLine = lineNum
			collected++
			linesBuf.WriteByte('\n')
			fmt.Fprintf(&linesBuf, "%d: %s", lineNum, line)

			if linesBuf.Len() >= readOutputEarlyStopSize {
				if eof {
					reachedEOF = true
				} else {
					stoppedEarly = true
				}
				break
			}
		}

		if eof {
			reachedEOF = true
			break
		}
		if hitBudget {
			if collected == 0 {
				return toolOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrPayloadTooLarge,
					Message: fmt.Sprintf("file %q exceeds maximum streaming scan limit (%d bytes) before reaching offset %d", args.Path, maxReadScanBytes, offset),
				}
			}
			stoppedEarly = true
			break
		}
		if lineNum >= targetEnd {
			break
		}
	}

	// If we reached EOF before offset, report past-EOF cleanly.
	if collected == 0 {
		header := fmt.Sprintf("# %s (lines 0-0 of %d; offset %d past EOF)", relPath, lineNum, offset)
		return toolOutput{
			text: header,
			data: map[string]any{
				"path":        relPath,
				"start_line":  0,
				"end_line":    0,
				"total_lines": lineNum,
				"truncated":   false,
			},
		}, nil
	}

	// For bounded-size files that weren't stopped early, stream-count remaining lines in O(1) RAM
	// so callers get exact total_lines in the header.
	totalLines := lineNum
	exactTotal := reachedEOF
	if !reachedEOF && !stoppedEarly && finfo.Size() <= maxReadScanBytes {
		remBudget := int64(maxReadScanBytes) - scannedBytes
		if remBudget > 0 {
			remLines, countEOF, countErr := countRemainingLines(ctx, reader, remBudget)
			if countErr != nil {
				if errors.Is(countErr, context.Canceled) || errors.Is(countErr, context.DeadlineExceeded) {
					return toolOutput{}, countErr
				}
				return toolOutput{}, mapOSError(countErr, args.Path)
			}
			totalLines += remLines
			exactTotal = countEOF
		}
	}

	var b strings.Builder
	data := map[string]any{
		"path":       relPath,
		"start_line": startLine,
		"end_line":   endLine,
		"truncated":  false,
	}
	if exactTotal {
		fmt.Fprintf(&b, "# %s (lines %d-%d of %d)", relPath, startLine, endLine, totalLines)
		data["total_lines"] = totalLines
	} else {
		fmt.Fprintf(&b, "# %s (lines %d-%d; more lines follow)", relPath, startLine, endLine)
		data["more_lines"] = true
	}
	b.WriteString(linesBuf.String())

	return toolOutput{
		text: b.String(),
		data: data,
	}, nil
}

// readBoundedLine reads a single '\n'-terminated (or EOF-terminated) line from r
// using ReadSlice so memory usage is strictly bounded to maxKeep bytes regardless
// of line length. When maxDrain > 0, scanning stops once maxDrain bytes have been
// consumed from r (setting hitBudget=true).
func readBoundedLine(
	ctx context.Context,
	r *bufio.Reader,
	maxKeep int,
	maxDrain int64,
) (line string, bytesRead int64, hitBudget bool, reachedEOF bool, err error) {
	var kept []byte
	truncated := false

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", bytesRead, false, false, ctxErr
		}
		frag, sliceErr := r.ReadSlice('\n')
		if len(frag) > 0 {
			bytesRead += int64(len(frag))
			if maxKeep > 0 && len(kept) < maxKeep {
				rem := maxKeep - len(kept)
				if len(frag) <= rem {
					kept = append(kept, frag...)
				} else {
					kept = append(kept, frag[:rem]...)
					truncated = true
				}
			} else if maxKeep > 0 {
				truncated = true
			}
		}

		if sliceErr == nil {
			break
		}
		if errors.Is(sliceErr, bufio.ErrBufferFull) {
			if maxDrain > 0 && bytesRead >= maxDrain {
				hitBudget = true
				break
			}
			continue
		}
		if errors.Is(sliceErr, io.EOF) {
			reachedEOF = true
			break
		}
		return "", bytesRead, false, false, sliceErr
	}

	if bytesRead == 0 {
		return "", 0, false, reachedEOF, nil
	}

	if len(kept) > 0 {
		if truncated {
			kept = trimIncompleteTrailingUTF8(kept)
		} else {
			if len(kept) > 0 && kept[len(kept)-1] == '\n' {
				kept = kept[:len(kept)-1]
			}
			if len(kept) > 0 && kept[len(kept)-1] == '\r' {
				kept = kept[:len(kept)-1]
			}
		}
	}
	return string(kept), bytesRead, hitBudget, reachedEOF, nil
}

func trimIncompleteTrailingUTF8(data []byte) []byte {
	for trim := 1; trim <= 3 && len(data) > 0; trim++ {
		idx := len(data) - trim
		if utf8.RuneStart(data[idx]) {
			if !utf8.FullRune(data[idx:]) {
				data = data[:idx]
			}
			break
		}
	}
	return data
}

// countRemainingLines counts remaining lines from r in O(1) memory up to maxBytes.
func countRemainingLines(ctx context.Context, r io.Reader, maxBytes int64) (lines int, reachedEOF bool, err error) {
	if maxBytes <= 0 {
		return 0, false, nil
	}
	buf := make([]byte, readStreamBufBytes)
	var totalRead int64
	var lastByte byte
	hasData := false

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return lines, false, ctxErr
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			hasData = true
			chunk := buf[:n]
			totalRead += int64(n)
			lines += bytes.Count(chunk, []byte{'\n'})
			lastByte = chunk[n-1]
			if maxBytes > 0 && totalRead > maxBytes {
				return lines, false, nil
			}
		}
		if readErr == io.EOF {
			if hasData && lastByte != '\n' {
				lines++
			}
			return lines, true, nil
		}
		if readErr != nil {
			return lines, false, readErr
		}
	}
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
		data = trimIncompleteTrailingUTF8(data)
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

// isBinaryFile verifies path is a regular file and sniffs up to 512 bytes for binary content.
func isBinaryFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("path %q is not a regular file", path)
	}
	f, err := openFileReadOnlyNoFollow(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !finfo.Mode().IsRegular() {
		return false, fmt.Errorf("path %q is not a regular file", path)
	}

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
