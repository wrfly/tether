package tools

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wrfly/tether/agent/internal/protocol"
)

const maxEditFileBytes int64 = 16 * 1024 * 1024 // 16 MiB safety cap for in-memory edit

func (e *LocalExecutor) execEdit(ctx context.Context, raw map[string]any) (toolOutput, error) {
	if err := ctx.Err(); err != nil {
		return toolOutput{}, err
	}

	var args protocol.EditArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolOutput{}, err
	}
	if strings.TrimSpace(args.Path) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "edit requires a non-empty 'path'",
		}
	}
	if args.OldString == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "edit requires a non-empty 'old_string'",
		}
	}
	if !hasArg(raw, "new_string") {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "edit requires 'new_string'",
		}
	}
	if strings.TrimSpace(args.Reason) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "edit requires a non-empty 'reason'",
		}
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
	if info.Size() > maxEditFileBytes {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrPayloadTooLarge,
			Message: fmt.Sprintf("file %q size %d exceeds maximum edit limit %d bytes", args.Path, info.Size(), maxEditFileBytes),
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
	if finfo.Size() > maxEditFileBytes {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrPayloadTooLarge,
			Message: fmt.Sprintf("file %q size %d exceeds maximum edit limit %d bytes", args.Path, finfo.Size(), maxEditFileBytes),
		}
	}

	rawBytes, err := io.ReadAll(io.LimitReader(f, maxEditFileBytes+1))
	if err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}
	if int64(len(rawBytes)) > maxEditFileBytes {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrPayloadTooLarge,
			Message: fmt.Sprintf("file %q exceeds maximum edit limit %d bytes", args.Path, maxEditFileBytes),
		}
	}
	sniffLen := len(rawBytes)
	truncatedPrefix := false
	if sniffLen > binarySniffBytes {
		sniffLen = binarySniffBytes
		truncatedPrefix = true
	}
	if isBinaryData(rawBytes[:sniffLen], truncatedPrefix) {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrBinaryFile,
			Message: fmt.Sprintf("file %q appears to be binary and cannot be edited", args.Path),
		}
	}

	original := string(rawBytes)
	count := strings.Count(original, args.OldString)
	if count == 0 {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrEditNotFound,
			Message: fmt.Sprintf("old_string not found in %q", args.Path),
		}
	}
	if count > 1 && !args.ReplaceAll {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrEditAmbiguous,
			Message: fmt.Sprintf("old_string matched %d times in %q; provide more context or set replace_all=true", count, args.Path),
		}
	}

	var updated string
	var replacements int
	if args.ReplaceAll {
		updated = strings.ReplaceAll(original, args.OldString, args.NewString)
		replacements = count
	} else {
		updated = strings.Replace(original, args.OldString, args.NewString, 1)
		replacements = 1
	}

	if err := atomicWriteFile(resolved, []byte(updated), info.Mode().Perm()); err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}

	relPath := e.guard.FormatPath(ws, resolved)
	diffText := unifiedDiff(relPath, original, updated, 3)

	var b strings.Builder
	fmt.Fprintf(&b, "Replaced %d occurrence(s) in %s", replacements, relPath)
	if diffText != "" {
		b.WriteByte('\n')
		b.WriteString(diffText)
	}

	return toolOutput{
		text: b.String(),
		data: map[string]any{
			"path":         relPath,
			"replacements": replacements,
			"truncated":    false,
		},
	}, nil
}
