// Package config manages local Tether CLI credentials, paths, and Device Flow login.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultGatewayURL is the default Tether Gateway endpoint used by `tether login`
// when no --gateway/--server flag, TETHER_GATEWAY env var, or saved gateway_url is set.
const DefaultGatewayURL = "https://tether.kfd.me"

// EnvGatewayURL overrides the default gateway URL when set.
const EnvGatewayURL = "TETHER_GATEWAY"

// EnvConfigPath overrides the default config file path when set.
const EnvConfigPath = "TETHER_CONFIG"

// Config holds the per-machine credentials minted by `tether login`.
type Config struct {
	GatewayURL  string `json:"gateway_url"`
	DeviceID    string `json:"device_id"`
	DeviceName  string `json:"device_name"`
	DeviceToken string `json:"device_token"`
	UserEmail   string `json:"user_email,omitempty"`
}

// Validate checks that required credentials are present.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}
	if strings.TrimSpace(c.GatewayURL) == "" {
		return errors.New("config missing gateway_url")
	}
	if strings.TrimSpace(c.DeviceToken) == "" {
		return errors.New("config missing device_token")
	}
	if strings.TrimSpace(c.DeviceName) == "" {
		return errors.New("config missing device_name")
	}
	return nil
}

// ResolvePath resolves the config file path with precedence:
// 1) explicit flag override, 2) TETHER_CONFIG env var, 3) DefaultPath().
func ResolvePath(override string) (string, error) {
	if p := strings.TrimSpace(override); p != "" {
		return p, nil
	}
	if env := strings.TrimSpace(os.Getenv(EnvConfigPath)); env != "" {
		return env, nil
	}
	return DefaultPath()
}

// DefaultPath returns ~/.config/tether/config.json (respecting XDG_CONFIG_HOME).
func DefaultPath() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "tether", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "tether", "config.json"), nil
}

// Load reads Config from path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("config not found at %s (run `tether login` first): %w", path, err)
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &cfg, nil
}

// Save atomically writes Config with 0700 directory (when created or named "tether")
// and 0600 file permissions.
func Save(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("config must not be nil")
	}
	dir := filepath.Dir(path)
	_, statErr := os.Stat(dir)
	dirExisted := statErr == nil

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}
	if !dirExisted || filepath.Base(dir) == "tether" {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod config dir: %w", err)
		}
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmpFile, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename config: %w", err)
	}
	cleanup = false
	return nil
}
