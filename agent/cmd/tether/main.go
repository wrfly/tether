package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/wrfly/tether/agent/internal/client"
	"github.com/wrfly/tether/agent/internal/config"
	"github.com/wrfly/tether/agent/internal/protocol"
	"github.com/wrfly/tether/agent/internal/service"
	"github.com/wrfly/tether/agent/internal/tools"
)

// Version and Commit are overridden at release build time via -ldflags
// "-X main.Version=... -X main.Commit=...".
var (
	Version = "0.1.0-dev"
	Commit  = ""
)

func exitCodeForError(err error) int {
	if err == nil {
		return 0
	}
	if client.IsFatal(err) {
		return service.FatalExitCode
	}
	return 1
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "tether: %v\n", err)
		os.Exit(exitCodeForError(err))
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stdout)
		return nil
	}

	switch args[0] {
	case "version":
		if Commit != "" {
			fmt.Fprintf(stdout, "tether %s (commit %s, protocol v%d, %s/%s, %s)\n",
				Version, Commit, protocol.ProtocolVersion, runtime.GOOS, runtime.GOARCH, runtime.Version())
		} else {
			fmt.Fprintf(stdout, "tether %s (protocol v%d, %s/%s, %s)\n",
				Version, protocol.ProtocolVersion, runtime.GOOS, runtime.GOARCH, runtime.Version())
		}
		return nil
	case "login":
		return runLogin(args[1:], stdout, stderr)
	case "up":
		return runUp(args[1:], stdout, stderr)
	case "service":
		return runService(args[1:], stdout, stderr)
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runLogin(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		serverURL  string
		gatewayURL string
		name       string
		cfgFlag    string
	)
	fs.StringVar(&serverURL, "server", "", "Tether Gateway URL (alias for --gateway)")
	fs.StringVar(&gatewayURL, "gateway", "", fmt.Sprintf("Tether Gateway URL (overrides %s; default %s)", config.EnvGatewayURL, config.DefaultGatewayURL))
	fs.StringVar(&name, "name", "", "Machine display name (defaults to hostname)")
	fs.StringVar(&cfgFlag, "config", "", "Path to config file (overrides TETHER_CONFIG)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cfgPath, err := config.ResolvePath(cfgFlag)
	if err != nil {
		return err
	}

	existingGateway := ""
	if existing, loadErr := config.Load(cfgPath); loadErr == nil && existing.GatewayURL != "" {
		existingGateway = existing.GatewayURL
	}
	targetURL := resolveLoginGatewayURL(serverURL, gatewayURL, os.Getenv(config.EnvGatewayURL), existingGateway)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.DeviceLogin(ctx, config.LoginOptions{
		GatewayURL:   targetURL,
		DeviceName:   name,
		AgentVersion: Version,
		Output:       stdout,
	})
	if err != nil {
		return err
	}

	if err := config.Save(cfgPath, cfg); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Authorized machine %q (device_id=%s)\n", cfg.DeviceName, cfg.DeviceID)
	if cfg.UserEmail != "" {
		fmt.Fprintf(stdout, "Account: %s\n", cfg.UserEmail)
	}
	fmt.Fprintf(stdout, "Credentials saved to %s (mode 0600)\n", cfgPath)
	return nil
}

// dirListFlag supports repeating --dir (optionally with name=path aliases).
type dirListFlag []string

func (d *dirListFlag) String() string {
	if len(*d) == 0 {
		return "."
	}
	return strings.Join(*d, ", ")
}

func (d *dirListFlag) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("--dir value must not be empty")
	}
	*d = append(*d, value)
	return nil
}

func formatWorkspaceSummary(workspaces []protocol.WorkspaceInfo) string {
	parts := make([]string, len(workspaces))
	for i, ws := range workspaces {
		parts[i] = fmt.Sprintf("%s=%s", ws.Name, ws.Path)
	}
	return strings.Join(parts, ", ")
}

func runUp(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dirs       dirListFlag
		name       string
		serverURL  string
		gatewayURL string
		cfgFlag    string
	)
	fs.Var(&dirs, "dir", "Allowed workspace directory (repeatable; optional name=path alias; defaults to '.', use / for full filesystem)")
	fs.StringVar(&name, "name", "", "Override machine display name")
	fs.StringVar(&serverURL, "server", "", "Override Tether Gateway URL (alias for --gateway)")
	fs.StringVar(&gatewayURL, "gateway", "", "Override Tether Gateway URL")
	fs.StringVar(&cfgFlag, "config", "", "Path to config file (overrides TETHER_CONFIG)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cfgPath, err := config.ResolvePath(cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config %s: %w", cfgPath, err)
	}

	targetGateway := firstNonEmpty(serverURL, gatewayURL, os.Getenv(config.EnvGatewayURL), cfg.GatewayURL)
	targetName := firstNonEmpty(name, cfg.DeviceName)

	specs, err := tools.ParseWorkspaceSpecs(dirs)
	if err != nil {
		return fmt.Errorf("parse --dir: %w", err)
	}
	exec, err := tools.NewLocalExecutorWithWorkspaces(specs)
	if err != nil {
		return fmt.Errorf("initialize workspace roots: %w", err)
	}

	workspaces := exec.Workspaces()
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(workspaces) == 1 {
		fmt.Fprintf(stdout, "tether %s starting: machine=%q root=%q gateway=%s\n",
			Version, targetName, exec.Root(), targetGateway)
	} else {
		fmt.Fprintf(stdout, "tether %s starting: machine=%q workspaces=[%s] gateway=%s\n",
			Version, targetName, formatWorkspaceSummary(workspaces), targetGateway)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	c := client.New(client.Options{
		GatewayURL:   targetGateway,
		DeviceID:     cfg.DeviceID,
		DeviceToken:  cfg.DeviceToken,
		DeviceName:   targetName,
		RootDir:      exec.Root(),
		Workspaces:   workspaces,
		AgentVersion: Version,
		Logger:       logger,
		Executor:     exec,
	})
	return c.Run(ctx)
}

func runService(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, `Usage:
  tether service install [--dir [NAME=]PATH]... [--name NAME] [--gateway URL] [--config PATH]
  tether service uninstall
  tether service status`)
		return nil
	}

	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("service install", flag.ContinueOnError)
		fs.SetOutput(stderr)

		var (
			dirs       dirListFlag
			name       string
			serverURL  string
			gatewayURL string
			cfgFlag    string
		)
		fs.Var(&dirs, "dir", "Allowed workspace directory for the background agent (repeatable; optional name=path alias; defaults to '.')")
		fs.StringVar(&name, "name", "", "Override machine display name")
		fs.StringVar(&serverURL, "server", "", "Override Tether Gateway URL (alias for --gateway)")
		fs.StringVar(&gatewayURL, "gateway", "", "Override Tether Gateway URL")
		fs.StringVar(&cfgFlag, "config", "", "Explicit config path to pass to background agent")

		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}

		exePath, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable path: %w", err)
		}
		if resolved, evalErr := filepath.EvalSymlinks(exePath); evalErr == nil {
			exePath = resolved
		}

		rawDirs := []string(dirs)
		if len(rawDirs) == 0 {
			rawDirs = []string{"."}
		}
		absDirs := make([]string, 0, len(rawDirs))
		for _, raw := range rawDirs {
			absArg, err := tools.ResolveAbsWorkspaceArg(raw)
			if err != nil {
				return err
			}
			absDirs = append(absDirs, absArg)
		}

		spec := service.Spec{
			BinaryPath: exePath,
			Name:       name,
			Dir:        tools.ExtractDirPath(absDirs[0]),
			Dirs:       absDirs,
			GatewayURL: firstNonEmpty(serverURL, gatewayURL),
			ConfigPath: cfgFlag,
		}
		mgr, err := service.DefaultManager()
		if err != nil {
			return err
		}
		svcPath, err := mgr.Install(context.Background(), spec)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Installed and started tether service at %s\n", svcPath)
		return nil

	case "uninstall":
		if err := service.Uninstall(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Uninstalled tether background service")
		return nil

	case "status":
		info, err := service.Status()
		if err != nil {
			return err
		}
		state := "stopped"
		if info.Running {
			state = "running"
		}
		installed := "no"
		if info.Installed {
			installed = "yes"
		}
		fmt.Fprintf(stdout, "platform:  %s\ninstalled: %s\nstatus:    %s\npath:      %s\n",
			info.Platform, installed, state, info.ServicePath)
		if info.Detail != "" {
			fmt.Fprintf(stdout, "detail:    %s\n", info.Detail)
		}
		return nil

	default:
		return fmt.Errorf("unknown service subcommand %q (expected install, uninstall, or status)", args[0])
	}
}

func resolveLoginGatewayURL(serverURL, gatewayURL, envGateway, existingGateway string) string {
	return firstNonEmpty(serverURL, gatewayURL, envGateway, existingGateway, config.DefaultGatewayURL)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `Tether Agent CLI — connect your local machine to Gemini via Tether MCP Gateway.

Usage:
  tether <command> [flags]

Commands:
  login     Authenticate via browser Device Flow and save per-machine token (default %s)
  up        Connect outbound WSS to Tether Gateway and serve local MCP tools
  service   Install, uninstall, or check background user service (launchd / systemd --user)
  version   Print tether version and protocol info
`, config.DefaultGatewayURL)
}
