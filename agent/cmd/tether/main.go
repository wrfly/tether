package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/wrfly/tether/agent/internal/protocol"
)

// Version is overridden at release build time via -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "tether: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}

	switch args[0] {
	case "version":
		fmt.Printf("tether %s (protocol v%d, %s/%s, %s)\n",
			Version, protocol.ProtocolVersion, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return nil
	case "login":
		return fmt.Errorf("`tether login` scaffold ready; Device Flow implementation lands in Phase 2")
	case "up":
		return fmt.Errorf("`tether up` scaffold ready; WSS agent runner lands in Phase 2")
	case "service":
		return fmt.Errorf("`tether service` scaffold ready; launchd/systemd installer lands in Phase 2")
	default:
		printUsage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage() {
	fmt.Println(`Tether Agent CLI — connect your local machine to Gemini via Tether MCP Gateway.

Usage:
  tether <command> [flags]

Commands:
  login     Authenticate via browser Device Flow and save per-machine token
  up        Connect outbound WSS to Tether Gateway and serve local MCP tools
  service   Install or uninstall background user service (launchd / systemd --user)
  version   Print tether version and protocol info`)
}
