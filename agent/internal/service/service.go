// Package service manages user-level background service installation
// (launchd on macOS, systemd --user on Linux).
package service

import (
	"fmt"
	"runtime"
)

// Spec defines the parameters embedded in a launchd plist or systemd unit.
type Spec struct {
	BinaryPath string
	Name       string
	Dir        string
	GatewayURL string
}

// Install registers and starts Tether as a user-level background daemon.
func Install(_ Spec) error {
	return fmt.Errorf("service.Install not yet implemented (Phase 2) for %s", runtime.GOOS)
}

// Uninstall stops and removes the Tether user-level background daemon.
func Uninstall() error {
	return fmt.Errorf("service.Uninstall not yet implemented (Phase 2) for %s", runtime.GOOS)
}
