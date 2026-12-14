package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
)

func TestSaveLoadAndPermissions(t *testing.T) {
	base := t.TempDir()
	cfgPath := filepath.Join(base, "tether", "config.json")

	want := &Config{
		GatewayURL:  "https://tether.example.com",
		DeviceID:    "550e8400-e29b-41d4-a716-446655440000",
		DeviceName:  "devbox",
		DeviceToken: "tth_0123456789abcdef",
		UserEmail:   "alice@example.com",
	}

	if err := Save(cfgPath, want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	dirInfo, err := os.Stat(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected dir perm 0700, got %04o", perm)
	}

	fileInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected file perm 0600, got %04o", perm)
	}

	got, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if *got != *want {
		t.Fatalf("config mismatch: got %+v, want %+v", got, want)
	}
}

func TestResolvePathPrecedence(t *testing.T) {
	t.Setenv(EnvConfigPath, "/env/tether.json")
	t.Setenv("XDG_CONFIG_HOME", "/xdg")

	got, err := ResolvePath("/flag/tether.json")
	if err != nil || got != "/flag/tether.json" {
		t.Fatalf("flag override failed: got=%q err=%v", got, err)
	}

	got, err = ResolvePath("")
	if err != nil || got != "/env/tether.json" {
		t.Fatalf("env override failed: got=%q err=%v", got, err)
	}

	t.Setenv(EnvConfigPath, "")
	got, err = ResolvePath("")
	if err != nil || got != "/xdg/tether/config.json" {
		t.Fatalf("xdg default failed: got=%q err=%v", got, err)
	}
}

func TestDeviceLoginFullFlow(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/device/code":
			var req protocol.DeviceCodeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode code req: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.DeviceName != "macbook" {
				t.Errorf("expected device_name=macbook, got %q", req.DeviceName)
			}
			_ = json.NewEncoder(w).Encode(protocol.DeviceCodeResponse{
				DeviceCode:              "dev-code-xyz",
				UserCode:                "ABCD-EFGH",
				VerificationURI:         "https://gw.test/device",
				VerificationURIComplete: "https://gw.test/device?code=ABCD-EFGH",
				ExpiresIn:               600,
				Interval:                2,
			})
		case "/api/device/token":
			var req protocol.DeviceTokenRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode token req: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.DeviceCode != "dev-code-xyz" {
				t.Errorf("unexpected device_code %q", req.DeviceCode)
			}
			n := polls.Add(1)
			switch n {
			case 1:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(protocol.DeviceTokenErrorResponse{
					Error:    "authorization_pending",
					Interval: 2,
				})
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(protocol.DeviceTokenErrorResponse{
					Error:    "slow_down",
					Interval: 7,
				})
			default:
				_ = json.NewEncoder(w).Encode(protocol.DeviceTokenResponse{
					DeviceID:    "dev-id-1",
					DeviceName:  "macbook-pro",
					DeviceToken: "tth_abcdef0123456789",
					GatewayURL:  "https://gw.test/",
					UserEmail:   "alice@example.com",
				})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var sleeps []time.Duration
	var out bytes.Buffer
	cfg, err := DeviceLogin(context.Background(), LoginOptions{
		GatewayURL:   srv.URL + "/",
		DeviceName:   "macbook",
		AgentVersion: "0.1.0-test",
		HTTPClient:   srv.Client(),
		Output:       &out,
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("DeviceLogin: %v", err)
	}

	if cfg.DeviceID != "dev-id-1" || cfg.DeviceName != "macbook-pro" || cfg.DeviceToken != "tth_abcdef0123456789" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.GatewayURL != "https://gw.test" {
		t.Fatalf("expected normalized gateway_url, got %q", cfg.GatewayURL)
	}
	if !strings.Contains(out.String(), "ABCD-EFGH") || !strings.Contains(out.String(), "https://gw.test/device?code=ABCD-EFGH") {
		t.Fatalf("expected verification URL and user_code in output, got:\n%s", out.String())
	}
	if len(sleeps) != 3 || sleeps[0] != 2*time.Second || sleeps[1] != 2*time.Second || sleeps[2] != 7*time.Second {
		t.Fatalf("unexpected sleep intervals (slow_down handling): %v", sleeps)
	}
}

func TestDeviceLoginErrorModes(t *testing.T) {
	tests := []struct {
		name      string
		errCode   string
		wantErrIs error
	}{
		{"expired", "expired_token", ErrDeviceCodeExpired},
		{"denied", "access_denied", ErrAccessDenied},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/device/code" {
					_ = json.NewEncoder(w).Encode(protocol.DeviceCodeResponse{
						DeviceCode:              "code",
						UserCode:                "WXYZ-1234",
						VerificationURIComplete: "https://gw.test/device?code=WXYZ-1234",
						ExpiresIn:               60,
						Interval:                1,
					})
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(protocol.DeviceTokenErrorResponse{Error: tc.errCode})
			}))
			defer srv.Close()

			var out bytes.Buffer
			_, err := DeviceLogin(context.Background(), LoginOptions{
				GatewayURL: srv.URL,
				DeviceName: "box",
				HTTPClient: srv.Client(),
				Output:     &out,
				Sleep:      func(context.Context, time.Duration) error { return nil },
			})
			if !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("expected error %v, got %v", tc.wantErrIs, err)
			}
		})
	}
}

func TestNormalizeGatewayURLTransportSecurity(t *testing.T) {
	allowed := map[string]string{
		"https://tether.example.com":  "https://tether.example.com",
		"https://tether.example.com/": "https://tether.example.com",
		"http://localhost:8787":       "http://localhost:8787",
		"http://127.0.0.1:8787/":      "http://127.0.0.1:8787",
		"http://[::1]:8787":           "http://[::1]:8787",
	}
	for raw, want := range allowed {
		got, err := NormalizeGatewayURL(raw)
		if err != nil {
			t.Fatalf("NormalizeGatewayURL(%q) unexpected error: %v", raw, err)
		}
		if got != want {
			t.Fatalf("NormalizeGatewayURL(%q) = %q, want %q", raw, got, want)
		}
	}

	rejected := []string{
		"http://tether.example.com",
		"http://10.0.0.5:8787",
		"http://192.168.1.10:8787",
		"http://127.0.0.2:8787",
		"ws://tether.example.com",
	}
	for _, raw := range rejected {
		if got, err := NormalizeGatewayURL(raw); err == nil {
			t.Fatalf("expected NormalizeGatewayURL(%q) to reject non-loopback plaintext URL, got %q", raw, got)
		}
	}
}

func TestDeviceLoginRejectsProtocolDowngrade(t *testing.T) {
	tests := []struct {
		name              string
		returnedGateway   string
		wantErrorContains string
	}{
		{
			name:              "downgrade_https_to_loopback_http",
			returnedGateway:   "http://127.0.0.1:8787",
			wantErrorContains: "downgrade",
		},
		{
			name:              "downgrade_https_to_remote_http",
			returnedGateway:   "http://evil.example.com",
			wantErrorContains: "non-loopback",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/device/code" {
					_ = json.NewEncoder(w).Encode(protocol.DeviceCodeResponse{
						DeviceCode:              "code-tls",
						UserCode:                "ABCD-EFGH",
						VerificationURIComplete: "https://127.0.0.1/device?code=ABCD-EFGH",
						ExpiresIn:               60,
						Interval:                1,
					})
					return
				}
				_ = json.NewEncoder(w).Encode(protocol.DeviceTokenResponse{
					DeviceID:    "dev-1",
					DeviceName:  "box",
					DeviceToken: "tth_0123456789abcdef",
					GatewayURL:  tc.returnedGateway,
				})
			}))
			defer srv.Close()

			var out bytes.Buffer
			_, err := DeviceLogin(context.Background(), LoginOptions{
				GatewayURL: srv.URL,
				DeviceName: "box",
				HTTPClient: srv.Client(),
				Output:     &out,
				Sleep:      func(context.Context, time.Duration) error { return nil },
			})
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErrorContains) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrorContains, err)
			}
		})
	}
}
