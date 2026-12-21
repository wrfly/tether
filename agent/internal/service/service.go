// Package service manages user-level background service installation
// (launchd on macOS, systemd --user on Linux).
package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	LaunchdLabel       = "io.tether.agent"
	SystemdServiceName = "tether.service"
	// FatalExitCode (EX_CONFIG) signals an unrecoverable auth/revocation/superseded/protocol
	// termination so service managers do not enter a restart/supersede loop.
	FatalExitCode = 78
)

// Spec defines the parameters embedded in a launchd plist or systemd unit.
type Spec struct {
	BinaryPath string
	Name       string
	Dir        string
	Dirs       []string
	GatewayURL string
	ConfigPath string
	LogDir     string
}

// StatusInfo summarizes the installed and runtime state of the background service.
type StatusInfo struct {
	Platform    string
	ServicePath string
	Installed   bool
	Running     bool
	Detail      string
}

// CommandRunner executes an external service-control command (systemctl / launchctl).
type CommandRunner func(ctx context.Context, name string, args ...string) (string, error)

// Manager manages service unit/plist rendering, file installation, and lifecycle commands.
type Manager struct {
	GOOS          string
	HomeDir       string
	XDGConfigHome string
	RunCmd        CommandRunner
}

// DefaultManager returns a Manager configured for the current OS and user environment.
func DefaultManager() (*Manager, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve home directory: %w", err)
	}
	return &Manager{
		GOOS:          runtime.GOOS,
		HomeDir:       home,
		XDGConfigHome: os.Getenv("XDG_CONFIG_HOME"),
		RunCmd:        defaultCommandRunner,
	}, nil
}

func defaultCommandRunner(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Install registers and starts Tether as a user-level background daemon.
func Install(spec Spec) error {
	m, err := DefaultManager()
	if err != nil {
		return err
	}
	_, err = m.Install(context.Background(), spec)
	return err
}

// Uninstall stops and removes the Tether user-level background daemon.
func Uninstall() error {
	m, err := DefaultManager()
	if err != nil {
		return err
	}
	return m.Uninstall(context.Background())
}

// Status reports whether the Tether user-level background daemon is installed and running.
func Status() (StatusInfo, error) {
	m, err := DefaultManager()
	if err != nil {
		return StatusInfo{}, err
	}
	return m.Status(context.Background())
}

// ServicePath returns the platform-specific unit/plist destination path.
func (m *Manager) ServicePath() (string, error) {
	if strings.TrimSpace(m.HomeDir) == "" {
		return "", errors.New("home directory is empty")
	}
	switch m.GOOS {
	case "linux":
		cfgHome := strings.TrimSpace(m.XDGConfigHome)
		if cfgHome == "" {
			cfgHome = filepath.Join(m.HomeDir, ".config")
		}
		return filepath.Join(cfgHome, "systemd", "user", SystemdServiceName), nil
	case "darwin":
		return filepath.Join(m.HomeDir, "Library", "LaunchAgents", LaunchdLabel+".plist"), nil
	default:
		return "", fmt.Errorf("unsupported operating system %q (supported: linux, darwin)", m.GOOS)
	}
}

// Render generates the service definition content for m.GOOS.
func (m *Manager) Render(spec Spec) (string, error) {
	switch m.GOOS {
	case "linux":
		return RenderSystemdUnit(spec)
	case "darwin":
		if strings.TrimSpace(spec.LogDir) == "" && strings.TrimSpace(m.HomeDir) != "" {
			spec.LogDir = filepath.Join(m.HomeDir, "Library", "Logs", "tether")
		}
		return RenderLaunchdPlist(spec)
	default:
		return "", fmt.Errorf("unsupported operating system %q (supported: linux, darwin)", m.GOOS)
	}
}

// Install renders, writes, and activates the user-level background service.
func (m *Manager) Install(ctx context.Context, spec Spec) (string, error) {
	if err := validateSpec(spec); err != nil {
		return "", err
	}
	svcPath, err := m.ServicePath()
	if err != nil {
		return "", err
	}
	content, err := m.Render(spec)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(svcPath), 0o755); err != nil {
		return "", fmt.Errorf("create service directory: %w", err)
	}
	if m.GOOS == "darwin" {
		logDir := strings.TrimSpace(spec.LogDir)
		if logDir == "" {
			logDir = filepath.Join(m.HomeDir, "Library", "Logs", "tether")
		}
		if err := os.MkdirAll(logDir, 0o755); err != nil {
			return "", fmt.Errorf("create launchd log directory: %w", err)
		}
	}

	if err := atomicWriteServiceFile(svcPath, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write service file %s: %w", svcPath, err)
	}

	if m.RunCmd == nil {
		return svcPath, nil
	}

	switch m.GOOS {
	case "linux":
		if out, err := m.RunCmd(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
			return svcPath, fmt.Errorf("systemctl daemon-reload failed: %w (%s)", err, out)
		}
		if out, err := m.RunCmd(ctx, "systemctl", "--user", "enable", "--now", SystemdServiceName); err != nil {
			return svcPath, fmt.Errorf("systemctl enable --now failed: %w (%s)", err, out)
		}
	case "darwin":
		// Unload first if previously loaded (ignore error if not currently loaded).
		_, _ = m.RunCmd(ctx, "launchctl", "unload", "-w", svcPath)
		if out, err := m.RunCmd(ctx, "launchctl", "load", "-w", svcPath); err != nil {
			return svcPath, fmt.Errorf("launchctl load failed: %w (%s)", err, out)
		}
	}
	return svcPath, nil
}

// Uninstall stops, disables, and removes the user-level background service file.
func (m *Manager) Uninstall(ctx context.Context) error {
	svcPath, err := m.ServicePath()
	if err != nil {
		return err
	}

	if m.RunCmd != nil {
		switch m.GOOS {
		case "linux":
			_, _ = m.RunCmd(ctx, "systemctl", "--user", "disable", "--now", SystemdServiceName)
		case "darwin":
			_, _ = m.RunCmd(ctx, "launchctl", "unload", "-w", svcPath)
		}
	}

	if err := os.Remove(svcPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove service file %s: %w", svcPath, err)
	}

	if m.RunCmd != nil && m.GOOS == "linux" {
		_, _ = m.RunCmd(ctx, "systemctl", "--user", "daemon-reload")
	}
	return nil
}

// Status checks whether the service file exists and whether the daemon is currently active.
func (m *Manager) Status(ctx context.Context) (StatusInfo, error) {
	svcPath, err := m.ServicePath()
	if err != nil {
		return StatusInfo{}, err
	}
	info := StatusInfo{
		Platform:    m.GOOS,
		ServicePath: svcPath,
	}
	if _, statErr := os.Stat(svcPath); statErr == nil {
		info.Installed = true
	}

	if m.RunCmd == nil {
		return info, nil
	}

	switch m.GOOS {
	case "linux":
		out, cmdErr := m.RunCmd(ctx, "systemctl", "--user", "is-active", SystemdServiceName)
		info.Detail = out
		if cmdErr == nil && strings.TrimSpace(out) == "active" {
			info.Running = true
		}
	case "darwin":
		out, cmdErr := m.RunCmd(ctx, "launchctl", "list", LaunchdLabel)
		info.Detail = out
		if cmdErr == nil {
			info.Running = true
		}
	}
	return info, nil
}

// effectiveDirs returns the ordered list of --dir arguments from Spec,
// preferring Dirs when provided and falling back to legacy single Dir.
func effectiveDirs(spec Spec) []string {
	if len(spec.Dirs) > 0 {
		out := make([]string, 0, len(spec.Dirs))
		for _, d := range spec.Dirs {
			if strings.TrimSpace(d) != "" {
				out = append(out, d)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if strings.TrimSpace(spec.Dir) != "" {
		return []string{spec.Dir}
	}
	return nil
}

// workingDirectory returns the filesystem path of the primary directory,
// stripping any optional "name=" workspace alias prefix.
func workingDirectory(spec Spec) string {
	dirs := effectiveDirs(spec)
	if len(dirs) == 0 {
		return ""
	}
	first := dirs[0]
	if eq := strings.IndexByte(first, '='); eq > 0 && !strings.ContainsAny(first[:eq], `/\`) {
		if pathPart := first[eq+1:]; strings.TrimSpace(pathPart) != "" {
			return pathPart
		}
	}
	return first
}

// buildUpArgs constructs the canonical `tether up` argument list from Spec.
func buildUpArgs(spec Spec) []string {
	args := []string{spec.BinaryPath, "up"}
	for _, d := range effectiveDirs(spec) {
		args = append(args, "--dir", d)
	}
	if strings.TrimSpace(spec.Name) != "" {
		args = append(args, "--name", spec.Name)
	}
	if strings.TrimSpace(spec.GatewayURL) != "" {
		args = append(args, "--gateway", spec.GatewayURL)
	}
	if strings.TrimSpace(spec.ConfigPath) != "" {
		args = append(args, "--config", spec.ConfigPath)
	}
	return args
}

// RenderSystemdUnit generates a safe systemd --user unit file with properly quoted ExecStart arguments.
func RenderSystemdUnit(spec Spec) (string, error) {
	if err := validateSpec(spec); err != nil {
		return "", err
	}
	args := buildUpArgs(spec)
	quotedArgs := make([]string, len(args))
	for i, a := range args {
		quotedArgs[i] = escapeSystemdArg(a)
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Tether Local Agent\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quotedArgs, " "))
	if workDir := workingDirectory(spec); workDir != "" {
		fmt.Fprintf(&b, "WorkingDirectory=%s\n", escapeSystemdValue(workDir))
	}
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5\n")
	fmt.Fprintf(&b, "RestartPreventExitStatus=%d\n\n", FatalExitCode)
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

// RenderLaunchdPlist generates a safe macOS launchd XML property list with XML-escaped values.
func RenderLaunchdPlist(spec Spec) (string, error) {
	if err := validateSpec(spec); err != nil {
		return "", err
	}
	args := buildUpArgs(spec)

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString("<dict>\n")
	b.WriteString("  <key>Label</key>\n")
	fmt.Fprintf(&b, "  <string>%s</string>\n", escapeXML(LaunchdLabel))
	b.WriteString("  <key>ProgramArguments</key>\n")
	b.WriteString("  <array>\n")
	for _, a := range args {
		fmt.Fprintf(&b, "    <string>%s</string>\n", escapeXML(a))
	}
	b.WriteString("  </array>\n")
	if workDir := workingDirectory(spec); workDir != "" {
		b.WriteString("  <key>WorkingDirectory</key>\n")
		fmt.Fprintf(&b, "  <string>%s</string>\n", escapeXML(workDir))
	}
	b.WriteString("  <key>RunAtLoad</key>\n")
	b.WriteString("  <true/>\n")
	// Use KeepAlive.Crashed instead of SuccessfulExit=false: `tether up` handles all transient
	// network reconnects internally, and macOS launchd has no RestartPreventExitStatus equivalent.
	// Crashed=true restarts on abnormal signals/crashes while preventing infinite 401/4001/4002 loops.
	b.WriteString("  <key>KeepAlive</key>\n")
	b.WriteString("  <dict>\n")
	b.WriteString("    <key>Crashed</key>\n")
	b.WriteString("    <true/>\n")
	b.WriteString("  </dict>\n")
	if logDir := strings.TrimSpace(spec.LogDir); logDir != "" {
		b.WriteString("  <key>StandardOutPath</key>\n")
		fmt.Fprintf(&b, "  <string>%s</string>\n", escapeXML(filepath.Join(logDir, "agent.out.log")))
		b.WriteString("  <key>StandardErrorPath</key>\n")
		fmt.Fprintf(&b, "  <string>%s</string>\n", escapeXML(filepath.Join(logDir, "agent.err.log")))
	}
	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return b.String(), nil
}

func validateSpec(spec Spec) error {
	if strings.TrimSpace(spec.BinaryPath) == "" {
		return errors.New("service spec requires BinaryPath")
	}
	fields := map[string]string{
		"BinaryPath": spec.BinaryPath,
		"Name":       spec.Name,
		"Dir":        spec.Dir,
		"GatewayURL": spec.GatewayURL,
		"ConfigPath": spec.ConfigPath,
		"LogDir":     spec.LogDir,
	}
	for k, v := range fields {
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("service spec field %s contains forbidden control characters", k)
		}
	}
	for i, d := range spec.Dirs {
		if strings.ContainsAny(d, "\r\n\x00") {
			return fmt.Errorf("service spec field Dirs[%d] contains forbidden control characters", i)
		}
	}
	return nil
}

// escapeSystemdArg quotes and escapes an ExecStart argument per systemd.syntax(7).
func escapeSystemdArg(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '%':
			b.WriteString(`%%`)
		case '$':
			b.WriteString(`$$`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// escapeSystemdValue escapes systemd specifiers (%) in directive values like WorkingDirectory=
// and appends a trailing '/' if the value would otherwise end in a backslash (ignoring trailing
// whitespace), preventing systemd.syntax(7) from treating the line as a continuation into the
// following unit directive.
func escapeSystemdValue(s string) string {
	escaped := strings.ReplaceAll(s, "%", "%%")
	if strings.HasSuffix(strings.TrimRight(escaped, " \t"), `\`) {
		escaped += "/"
	}
	return escaped
}

func escapeXML(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func atomicWriteServiceFile(target string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".tether-svc-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
