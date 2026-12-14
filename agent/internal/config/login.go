package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
)

var (
	// ErrDeviceCodeExpired is returned when the Device Flow code expires before approval.
	ErrDeviceCodeExpired = errors.New("device authorization expired")
	// ErrAccessDenied is returned when the user denies the Device Flow request.
	ErrAccessDenied = errors.New("device authorization denied by user")
)

// LoginOptions configures the CLI Device Flow login transaction.
type LoginOptions struct {
	GatewayURL   string
	DeviceName   string
	AgentVersion string
	HTTPClient   *http.Client
	Output       io.Writer
	// Sleep allows tests to override polling delays without waiting real seconds.
	Sleep func(ctx context.Context, d time.Duration) error
	// Now allows tests to override wall clock time for expiry checks.
	Now func() time.Time
}

// IsLoopbackHost reports whether hostname is a local loopback address (localhost, 127.0.0.1, ::1).
func IsLoopbackHost(hostname string) bool {
	h := strings.ToLower(strings.TrimSpace(hostname))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// NormalizeGatewayURL validates and normalizes a Gateway HTTP(S) base URL.
// Plaintext http:// is strictly restricted to loopback hosts (localhost, 127.0.0.1, [::1]).
func NormalizeGatewayURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("gateway URL is required (use --server or --gateway)")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid gateway URL %q: %w", raw, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("gateway URL %q missing host", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Always allowed.
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("refusing insecure plaintext http:// gateway URL %q for non-loopback host %q; use https://", raw, u.Hostname())
		}
	default:
		return "", fmt.Errorf("gateway URL %q must use https:// (or http:// for loopback only)", raw)
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// DefaultDeviceName returns the machine hostname or a fallback label.
func DefaultDeviceName() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "machine"
	}
	return strings.TrimSpace(host)
}

// DeviceLogin runs the RFC 8628-style Device Flow against the Tether Gateway
// and returns the newly minted Config without writing it to disk.
func DeviceLogin(ctx context.Context, opts LoginOptions) (*Config, error) {
	baseURL, err := NormalizeGatewayURL(opts.GatewayURL)
	if err != nil {
		return nil, err
	}

	deviceName := strings.TrimSpace(opts.DeviceName)
	if deviceName == "" {
		deviceName = DefaultDeviceName()
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	out := opts.Output
	if out == nil {
		out = os.Stdout
	}
	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = defaultSleep
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	codeReq := protocol.DeviceCodeRequest{
		DeviceName:   deviceName,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		AgentVersion: opts.AgentVersion,
	}
	codeResp, err := requestDeviceCode(ctx, httpClient, baseURL, codeReq)
	if err != nil {
		return nil, err
	}

	verifyURL := codeResp.VerificationURIComplete
	if verifyURL == "" {
		verifyURL = codeResp.VerificationURI
	}

	fmt.Fprintf(out, "\nTo authorize machine %q, open this URL in your browser:\n", deviceName)
	fmt.Fprintf(out, "  %s\n\n", verifyURL)
	if codeResp.VerificationURI != "" && codeResp.VerificationURI != verifyURL {
		fmt.Fprintf(out, "Or visit %s and enter code:\n", codeResp.VerificationURI)
	}
	fmt.Fprintf(out, "  Verification code: %s\n\n", codeResp.UserCode)
	fmt.Fprintf(out, "Waiting for browser approval...\n")

	interval := time.Duration(codeResp.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	expiresIn := time.Duration(codeResp.ExpiresIn) * time.Second
	if expiresIn <= 0 {
		expiresIn = 10 * time.Minute
	}
	deadline := nowFn().Add(expiresIn)

	for {
		remaining := deadline.Sub(nowFn())
		if remaining <= 0 {
			return nil, fmt.Errorf("%w: please run `tether login` again", ErrDeviceCodeExpired)
		}
		wait := interval
		if remaining < wait {
			wait = remaining
		}
		if err := sleepFn(ctx, wait); err != nil {
			return nil, err
		}

		tokenResp, errResp, err := pollDeviceToken(ctx, httpClient, baseURL, codeResp.DeviceCode)
		if err != nil {
			return nil, err
		}
		if tokenResp != nil {
			resolvedGateway := baseURL
			if strings.TrimSpace(tokenResp.GatewayURL) != "" {
				norm, normErr := NormalizeGatewayURL(tokenResp.GatewayURL)
				if normErr != nil {
					return nil, fmt.Errorf("gateway returned invalid gateway_url %q: %w", tokenResp.GatewayURL, normErr)
				}
				baseParsed, _ := url.Parse(baseURL)
				normParsed, _ := url.Parse(norm)
				if baseParsed != nil && normParsed != nil && baseParsed.Scheme == "https" && normParsed.Scheme != "https" {
					return nil, fmt.Errorf("refusing gateway_url protocol downgrade from %s to %s", baseURL, norm)
				}
				resolvedGateway = norm
			}
			resolvedName := strings.TrimSpace(tokenResp.DeviceName)
			if resolvedName == "" {
				resolvedName = deviceName
			}
			cfg := &Config{
				GatewayURL:  resolvedGateway,
				DeviceID:    tokenResp.DeviceID,
				DeviceName:  resolvedName,
				DeviceToken: tokenResp.DeviceToken,
				UserEmail:   tokenResp.UserEmail,
			}
			if err := cfg.Validate(); err != nil {
				return nil, fmt.Errorf("incomplete token response from gateway: %w", err)
			}
			return cfg, nil
		}

		switch errResp.Error {
		case "authorization_pending":
			if errResp.Interval > 0 {
				interval = time.Duration(errResp.Interval) * time.Second
			}
		case "slow_down":
			next := interval + 5*time.Second
			if errResp.Interval > 0 {
				if srvInterval := time.Duration(errResp.Interval) * time.Second; srvInterval > interval {
					next = srvInterval
				}
			}
			interval = next
		case "expired_token":
			return nil, fmt.Errorf("%w: please run `tether login` again", ErrDeviceCodeExpired)
		case "access_denied":
			return nil, ErrAccessDenied
		default:
			return nil, fmt.Errorf("device login failed: %s", errResp.Error)
		}
	}
}

func requestDeviceCode(
	ctx context.Context,
	httpClient *http.Client,
	baseURL string,
	payload protocol.DeviceCodeRequest,
) (*protocol.DeviceCodeResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal device code request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/device/code", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build device code request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request device code: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("read device code response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gateway rejected device code request (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out protocol.DeviceCodeResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode device code response: %w", err)
	}
	if out.DeviceCode == "" || out.UserCode == "" {
		return nil, errors.New("gateway returned empty device_code or user_code")
	}
	return &out, nil
}

func pollDeviceToken(
	ctx context.Context,
	httpClient *http.Client,
	baseURL string,
	deviceCode string,
) (*protocol.DeviceTokenResponse, *protocol.DeviceTokenErrorResponse, error) {
	body, err := json.Marshal(protocol.DeviceTokenRequest{DeviceCode: deviceCode})
	if err != nil {
		return nil, nil, fmt.Errorf("marshal device token request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/device/token", bytes.NewReader(body))
	if err != nil {
		return nil, nil, fmt.Errorf("build device token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("poll device token: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, nil, fmt.Errorf("read device token response: %w", err)
	}

	if resp.StatusCode == http.StatusOK {
		var okResp protocol.DeviceTokenResponse
		if err := json.Unmarshal(raw, &okResp); err != nil {
			return nil, nil, fmt.Errorf("decode device token response: %w", err)
		}
		return &okResp, nil, nil
	}

	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusTooManyRequests {
		var errResp protocol.DeviceTokenErrorResponse
		if err := json.Unmarshal(raw, &errResp); err == nil && errResp.Error != "" {
			return nil, &errResp, nil
		}
	}

	return nil, nil, fmt.Errorf("unexpected response polling device token (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
