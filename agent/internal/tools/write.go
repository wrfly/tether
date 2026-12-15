package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wrfly/tether/agent/internal/protocol"
)

func (e *LocalExecutor) execWrite(ctx context.Context, raw map[string]any) (toolOutput, error) {
	if err := ctx.Err(); err != nil {
		return toolOutput{}, err
	}

	var args protocol.WriteArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolOutput{}, err
	}
	if strings.TrimSpace(args.Path) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "write requires a non-empty 'path'",
		}
	}
	if !hasArg(raw, "content") {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "write requires 'content'",
		}
	}
	if strings.TrimSpace(args.Reason) == "" {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "write requires a non-empty 'reason'",
		}
	}
	if len(args.Content) > protocol.MaxWriteContentBytes {
		return toolOutput{}, &protocol.ProtocolError{
			Code: protocol.ErrPayloadTooLarge,
			Message: fmt.Sprintf("write content size %d exceeds maximum %d bytes",
				len(args.Content), protocol.MaxWriteContentBytes),
		}
	}

	createDirs := true
	if args.CreateDirs != nil {
		createDirs = *args.CreateDirs
	}

	resolved, ws, err := e.guard.ResolveForWrite(args.Workspace, args.Path)
	if err != nil {
		return toolOutput{}, err
	}
	if resolved == ws.Path {
		return toolOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidArgument,
			Message: "cannot write to root directory itself",
		}
	}

	parentDir := filepath.Dir(resolved)
	if createDirs {
		parentDir, err = ws.Guard.MkdirAll(parentDir)
		if err != nil {
			return toolOutput{}, err
		}
	} else {
		parentDir, err = ws.Guard.ResolveExisting(parentDir)
		if err != nil {
			return toolOutput{}, err
		}
		pInfo, statErr := os.Stat(parentDir)
		if statErr != nil {
			return toolOutput{}, mapOSError(statErr, args.Path)
		}
		if !pInfo.IsDir() {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("parent of %q is not a directory", args.Path),
			}
		}
	}

	targetPath := filepath.Join(parentDir, filepath.Base(resolved))
	// Re-verify final target after parent creation (guards against symlinks at target itself).
	if _, err := ws.Guard.ResolveForWrite(targetPath); err != nil {
		return toolOutput{}, err
	}

	mode := os.FileMode(0o644)
	created := true
	if info, statErr := os.Lstat(targetPath); statErr == nil {
		if info.IsDir() {
			return toolOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidArgument,
				Message: fmt.Sprintf("path %q is an existing directory", args.Path),
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Ensure existing symlink target stays inside workspace root.
			realTarget, evalErr := ws.Guard.ResolveForWrite(targetPath)
			if evalErr != nil {
				return toolOutput{}, evalErr
			}
			targetPath = realTarget
			if st, err := os.Stat(targetPath); err == nil {
				if st.IsDir() {
					return toolOutput{}, &protocol.ProtocolError{
						Code:    protocol.ErrInvalidArgument,
						Message: fmt.Sprintf("path %q points to a directory", args.Path),
					}
				}
				mode = st.Mode().Perm()
				created = false
			}
		} else {
			mode = info.Mode().Perm()
			created = false
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return toolOutput{}, mapOSError(statErr, args.Path)
	}

	if err := atomicWriteFile(targetPath, []byte(args.Content), mode); err != nil {
		return toolOutput{}, mapOSError(err, args.Path)
	}

	relPath := e.guard.FormatPath(ws, targetPath)
	action := "Wrote"
	if created {
		action = "Created"
	}
	return toolOutput{
		text: fmt.Sprintf("%s %s (%d bytes)", action, relPath, len(args.Content)),
		data: map[string]any{
			"path":          relPath,
			"bytes_written": len(args.Content),
			"created":       created,
		},
	}, nil
}

// atomicWriteFile writes data to a sibling temporary file in the same directory
// and atomically renames it over targetPath.
func atomicWriteFile(targetPath string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".tether-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
