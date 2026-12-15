// Package client manages the outbound WSS session, ping/pong heartbeats,
// concurrent tool dispatch, and exponential-backoff reconnection to the Tether Gateway.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/wrfly/tether/agent/internal/protocol"
	"github.com/wrfly/tether/agent/internal/tools"
)

const (
	defaultReadLimit          = 2 * 1024 * 1024 // 2 MiB (above 1 MiB write payload + JSON overhead)
	defaultHandshakeTimeout   = 15 * time.Second
	defaultWriteTimeout       = 15 * time.Second
	defaultPingTimeout        = 10 * time.Second
	defaultInitialBackoff     = 1 * time.Second
	defaultMaxBackoff         = 60 * time.Second
	maxConsecutiveMissed      = 2
	defaultMaxConcurrentCalls = 16
)

var (
	// ErrUnauthorized indicates the Gateway rejected the device token with HTTP 401.
	ErrUnauthorized = errors.New("gateway rejected device token (HTTP 401 Unauthorized); run `tether login` again")
	// ErrDeviceRevoked indicates the device was revoked (close code 4001 or error frame).
	ErrDeviceRevoked = errors.New("device token has been revoked (close 4001); run `tether login` to re-register")
	// ErrSessionSuperseded indicates another Agent instance took over this device (close code 4002).
	ErrSessionSuperseded = errors.New("session superseded by another agent connection (close 4002)")
	// ErrProtocolFatal indicates an unrecoverable protocol mismatch (close code 4003).
	ErrProtocolFatal = errors.New("fatal protocol error (close 4003)")
)

// fatalError wraps errors that must stop reconnection immediately.
type fatalError struct {
	err error
}

func (f *fatalError) Error() string { return f.err.Error() }
func (f *fatalError) Unwrap() error { return f.err }

// IsFatal reports whether err represents an unrecoverable auth/revocation/protocol/session error
// (HTTP 401, close 4001/4002/4003, or gateway fatal error frame) that must not be restarted.
func IsFatal(err error) bool {
	if err == nil {
		return false
	}
	var fe *fatalError
	if errors.As(err, &fe) {
		return true
	}
	return errors.Is(err, ErrUnauthorized) ||
		errors.Is(err, ErrDeviceRevoked) ||
		errors.Is(err, ErrSessionSuperseded) ||
		errors.Is(err, ErrProtocolFatal)
}

// Shutdowner is optionally implemented by an Executor to clean up background jobs on exit.
type Shutdowner interface {
	Shutdown()
}

// Options configures the outbound Agent WebSocket client.
type Options struct {
	GatewayURL         string
	DeviceID           string
	DeviceToken        string
	DeviceName         string
	RootDir            string
	Workspaces         []protocol.WorkspaceInfo
	AgentVersion       string
	HeartbeatInterval  time.Duration
	PingTimeout        time.Duration
	HandshakeTimeout   time.Duration
	InitialBackoff     time.Duration
	MaxBackoff         time.Duration
	MaxConcurrentCalls int
	HTTPClient         *http.Client
	Logger             *slog.Logger
	Executor           tools.Executor
	// OnConnected is an optional test/observability hook invoked after hello_ack.
	OnConnected func(ack protocol.HelloAckFrame)
}

// Client maintains a persistent WebSocket session to /agent/connect.
type Client struct {
	opts              Options
	explicitHeartbeat bool
	logger            *slog.Logger
}

// New constructs a Client with protocol defaults applied.
func New(opts Options) *Client {
	explicitHB := opts.HeartbeatInterval > 0
	if !explicitHB {
		opts.HeartbeatInterval = time.Duration(protocol.HeartbeatIntervalSec) * time.Second
	}
	if opts.PingTimeout <= 0 {
		opts.PingTimeout = defaultPingTimeout
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = defaultHandshakeTimeout
	}
	if opts.InitialBackoff <= 0 {
		opts.InitialBackoff = defaultInitialBackoff
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = defaultMaxBackoff
	}
	if opts.MaxConcurrentCalls <= 0 {
		opts.MaxConcurrentCalls = defaultMaxConcurrentCalls
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Client{
		opts:              opts,
		explicitHeartbeat: explicitHB,
		logger:            logger,
	}
}

func isLoopbackHost(hostname string) bool {
	h := strings.ToLower(strings.TrimSpace(hostname))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// BuildConnectURL transforms the Gateway HTTP(S) or WS(S) base URL into the /agent/connect WebSocket URL.
// Plaintext http:// and ws:// are strictly restricted to loopback hosts (localhost, 127.0.0.1, [::1])
// to prevent leaking long-lived device tokens over unencrypted networks.
func BuildConnectURL(gatewayURL string) (string, error) {
	trimmed := strings.TrimSpace(gatewayURL)
	if trimmed == "" {
		return "", errors.New("gateway URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse gateway URL %q: %w", gatewayURL, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("gateway URL %q missing host", gatewayURL)
	}
	origScheme := strings.ToLower(u.Scheme)
	switch origScheme {
	case "https":
		u.Scheme = "wss"
	case "wss":
		u.Scheme = "wss"
	case "http", "ws":
		if !isLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("refusing insecure plaintext %s:// connection to non-loopback host %q; use https:// or wss://", origScheme, u.Hostname())
		}
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("unsupported gateway URL scheme %q", u.Scheme)
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, "/agent/connect") {
		p += "/agent/connect"
	}
	u.Path = p
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// Run maintains the outbound WSS connection until ctx is cancelled or a fatal
// close/auth condition occurs (HTTP 401, close 4001/4002/4003).
func (c *Client) Run(ctx context.Context) error {
	if c.opts.Executor == nil {
		return errors.New("client executor is required")
	}
	if strings.TrimSpace(c.opts.DeviceToken) == "" {
		return errors.New("device token is required")
	}
	wsURL, err := BuildConnectURL(c.opts.GatewayURL)
	if err != nil {
		return err
	}

	// Ensure background bash jobs are cleaned up whenever Run exits.
	defer func() {
		if sd, ok := c.opts.Executor.(Shutdowner); ok {
			sd.Shutdown()
		}
	}()

	backoff := c.opts.InitialBackoff
	attempt := 0

	for {
		if ctx.Err() != nil {
			return nil
		}
		attempt++
		connected, sessionErr := c.runSession(ctx, wsURL)
		if ctx.Err() != nil {
			return nil
		}

		var fe *fatalError
		if errors.As(sessionErr, &fe) {
			c.logger.Error("stopping agent reconnect due to fatal condition", "err", fe.err)
			return fe
		}

		if connected {
			// Reset backoff after a successful handshake.
			backoff = c.opts.InitialBackoff
		}

		wait := jitteredBackoff(backoff)
		c.logger.Warn("connection ended; scheduling reconnect",
			"attempt", attempt,
			"backoff", wait.Round(time.Millisecond),
			"err", sessionErr,
		)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > c.opts.MaxBackoff {
			backoff = c.opts.MaxBackoff
		}
	}
}

func (c *Client) runSession(ctx context.Context, wsURL string) (connected bool, err error) {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.opts.DeviceToken)
	headers.Set("X-Tether-Protocol", strconv.Itoa(protocol.ProtocolVersion))

	dialCtx, dialCancel := context.WithTimeout(ctx, c.opts.HandshakeTimeout)
	defer dialCancel()

	conn, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient: c.opts.HTTPClient,
		HTTPHeader: headers,
	})
	if err != nil {
		if resp != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			if resp.StatusCode == http.StatusUnauthorized {
				return false, &fatalError{err: ErrUnauthorized}
			}
		}
		return false, fmt.Errorf("dial %s: %w", wsURL, err)
	}
	conn.SetReadLimit(defaultReadLimit)

	maxInFlight := c.opts.MaxConcurrentCalls * 4
	if maxInFlight < 64 {
		maxInFlight = 64
	}
	sess := &session{
		client:      c,
		conn:        conn,
		inFlight:    make(map[string]context.CancelFunc),
		sem:         make(chan struct{}, c.opts.MaxConcurrentCalls),
		maxInFlight: maxInFlight,
		activity:    make(chan struct{}, 1),
	}

	defer func() {
		sess.cancelAll()
		sess.wg.Wait()
		if ctx.Err() != nil {
			_ = conn.Close(websocket.StatusNormalClosure, "agent shutting down")
		} else {
			_ = conn.CloseNow()
		}
	}()

	// 1. Send hello frame immediately after upgrade.
	rootDir := c.opts.RootDir
	if rootDir == "" && len(c.opts.Workspaces) > 0 {
		rootDir = c.opts.Workspaces[0].Path
	}
	hello := protocol.HelloFrame{
		Type:            protocol.FrameTypeHello,
		ProtocolVersion: protocol.ProtocolVersion,
		DeviceID:        c.opts.DeviceID,
		Name:            c.opts.DeviceName,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		RootDir:         rootDir,
		Workspaces:      c.opts.Workspaces,
		AgentVersion:    c.opts.AgentVersion,
		Capabilities:    protocol.AgentCapabilities,
	}
	if err := sess.writeJSON(dialCtx, hello); err != nil {
		return false, fmt.Errorf("send hello: %w", err)
	}

	// 2. Read and validate hello_ack.
	ack, err := sess.readHelloAck(dialCtx)
	if err != nil {
		return false, err
	}
	connected = true

	hbInterval := c.opts.HeartbeatInterval
	if !c.explicitHeartbeat && ack.HeartbeatIntervalSec > 0 {
		hbInterval = time.Duration(ack.HeartbeatIntervalSec) * time.Second
	}

	c.logger.Info("connected to tether gateway",
		"device_id", ack.DeviceID,
		"name", ack.Name,
		"is_default", ack.IsDefault,
		"heartbeat_interval", hbInterval,
	)
	if c.opts.OnConnected != nil {
		c.opts.OnConnected(ack)
	}

	// 3. Start session context, heartbeat loop, and read loop.
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	hbErrCh := make(chan error, 1)
	go func() {
		hbErrCh <- sess.heartbeatLoop(sessionCtx, hbInterval, c.opts.PingTimeout)
	}()

	readErr := sess.readLoop(sessionCtx)
	sessionCancel()

	// Drain heartbeat goroutine so no goroutine leaks after session ends.
	hbErr := <-hbErrCh

	if ctx.Err() != nil {
		return true, nil
	}
	if readErr != nil {
		return true, classifyCloseError(readErr)
	}
	if hbErr != nil {
		return true, hbErr
	}
	return true, errors.New("session closed")
}

type session struct {
	client *Client
	conn   *websocket.Conn

	writeMu sync.Mutex

	inFlightMu  sync.Mutex
	inFlight    map[string]context.CancelFunc
	sem         chan struct{}
	maxInFlight int
	wg          sync.WaitGroup

	activity chan struct{}
}

func (s *session) writeText(ctx context.Context, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	writeCtx, cancel := context.WithTimeout(ctx, defaultWriteTimeout)
	defer cancel()
	return s.conn.Write(writeCtx, websocket.MessageText, payload)
}

func (s *session) writeJSON(ctx context.Context, frame any) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("marshal frame: %w", err)
	}
	return s.writeText(ctx, raw)
}

func (s *session) noteActivity() {
	select {
	case s.activity <- struct{}{}:
	default:
	}
}

func (s *session) readHelloAck(ctx context.Context) (protocol.HelloAckFrame, error) {
	for {
		msgType, data, err := s.conn.Read(ctx)
		if err != nil {
			return protocol.HelloAckFrame{}, classifyCloseError(err)
		}
		if msgType != websocket.MessageText {
			continue
		}
		if string(data) == protocol.HeartbeatPongText {
			continue
		}

		var env protocol.FrameEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			return protocol.HelloAckFrame{}, &fatalError{
				err: fmt.Errorf("%w: invalid JSON during handshake: %v", ErrProtocolFatal, err),
			}
		}

		switch env.Type {
		case protocol.FrameTypeHelloAck:
			var ack protocol.HelloAckFrame
			if err := json.Unmarshal(data, &ack); err != nil {
				return protocol.HelloAckFrame{}, &fatalError{
					err: fmt.Errorf("%w: decode hello_ack: %v", ErrProtocolFatal, err),
				}
			}
			if ack.ProtocolVersion != protocol.ProtocolVersion {
				return protocol.HelloAckFrame{}, &fatalError{
					err: fmt.Errorf("%w: unsupported server protocol_version=%d (expected %d)",
						ErrProtocolFatal, ack.ProtocolVersion, protocol.ProtocolVersion),
				}
			}
			return ack, nil

		case protocol.FrameTypeError:
			var ef protocol.ErrorFrame
			_ = json.Unmarshal(data, &ef)
			return protocol.HelloAckFrame{}, classifyErrorFrame(ef)

		default:
			return protocol.HelloAckFrame{}, &fatalError{
				err: fmt.Errorf("%w: expected hello_ack, received %q", ErrProtocolFatal, env.Type),
			}
		}
	}
}

func (s *session) heartbeatLoop(ctx context.Context, interval, pingTimeout time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	missed := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.activity:
			missed = 0
		case <-ticker.C:
			// Drain any stale activity signal before sending ping.
			select {
			case <-s.activity:
			default:
			}

			if err := s.writeText(ctx, []byte(protocol.HeartbeatPingText)); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				_ = s.conn.CloseNow()
				return fmt.Errorf("send heartbeat ping: %w", err)
			}

			waitTimer := time.NewTimer(pingTimeout)
			select {
			case <-ctx.Done():
				waitTimer.Stop()
				return nil
			case <-s.activity:
				waitTimer.Stop()
				missed = 0
			case <-waitTimer.C:
				missed++
				s.client.logger.Warn("missed heartbeat pong", "consecutive_missed", missed)
				if missed >= maxConsecutiveMissed {
					_ = s.conn.CloseNow()
					return fmt.Errorf("heartbeat timed out after %d consecutive missed pongs", missed)
				}
			}
		}
	}
}

func (s *session) readLoop(ctx context.Context) error {
	for {
		msgType, data, err := s.conn.Read(ctx)
		if err != nil {
			return err
		}
		s.noteActivity()

		if msgType != websocket.MessageText {
			continue
		}
		if string(data) == protocol.HeartbeatPongText {
			continue
		}

		var env protocol.FrameEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			s.client.logger.Warn("ignoring malformed JSON frame", "err", err)
			continue
		}

		switch env.Type {
		case protocol.FrameTypeToolCall:
			var call protocol.ToolCallFrame
			if err := json.Unmarshal(data, &call); err != nil {
				s.client.logger.Warn("invalid tool_call frame", "err", err)
				continue
			}
			s.dispatchToolCall(ctx, call)

		case protocol.FrameTypeToolCancel:
			var cancelFrame protocol.ToolCancelFrame
			if err := json.Unmarshal(data, &cancelFrame); err != nil {
				s.client.logger.Warn("invalid tool_cancel frame", "err", err)
				continue
			}
			s.cancelCall(cancelFrame.CallID)

		case protocol.FrameTypeError:
			var ef protocol.ErrorFrame
			if err := json.Unmarshal(data, &ef); err != nil {
				s.client.logger.Warn("invalid error frame", "err", err)
				continue
			}
			if err := classifyErrorFrame(ef); err != nil {
				return err
			}

		default:
			s.client.logger.Warn("ignoring unknown frame type", "type", env.Type)
		}
	}
}

func (s *session) dispatchToolCall(sessionCtx context.Context, call protocol.ToolCallFrame) {
	if call.CallID == "" {
		s.client.logger.Warn("ignoring tool_call with empty call_id")
		return
	}

	var (
		callCtx context.Context
		cancel  context.CancelFunc
	)
	if call.TimeoutMs > 0 {
		callCtx, cancel = context.WithTimeout(sessionCtx, time.Duration(call.TimeoutMs)*time.Millisecond)
	} else {
		callCtx, cancel = context.WithCancel(sessionCtx)
	}

	s.inFlightMu.Lock()
	if prev, exists := s.inFlight[call.CallID]; exists {
		prev()
	} else if len(s.inFlight) >= s.maxInFlight {
		s.inFlightMu.Unlock()
		cancel()
		res := protocol.ToolResultFrame{
			Type:   protocol.FrameTypeToolResult,
			CallID: call.CallID,
			OK:     false,
			Error: &protocol.ProtocolError{
				Code:    protocol.ErrInternalError,
				Message: fmt.Sprintf("agent busy: too many concurrent tool calls (limit %d)", s.maxInFlight),
			},
		}
		if sessionCtx.Err() == nil {
			if err := s.writeJSON(sessionCtx, res); err != nil && sessionCtx.Err() == nil {
				s.client.logger.Warn("failed to send busy tool_result", "call_id", call.CallID, "err", err)
			}
		}
		return
	}
	s.inFlight[call.CallID] = cancel
	s.inFlightMu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.inFlightMu.Lock()
			delete(s.inFlight, call.CallID)
			s.inFlightMu.Unlock()
			cancel()
		}()

		// Bound concurrent tool execution via semaphore without blocking readLoop.
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-callCtx.Done():
			if sessionCtx.Err() != nil {
				return
			}
			code := protocol.ErrToolCancelled
			msg := "tool call cancelled while waiting for concurrency slot"
			if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
				code = protocol.ErrToolTimeout
				msg = "tool call timed out waiting for concurrency slot"
			}
			res := protocol.ToolResultFrame{
				Type:   protocol.FrameTypeToolResult,
				CallID: call.CallID,
				OK:     false,
				Error: &protocol.ProtocolError{
					Code:    code,
					Message: msg,
				},
			}
			if err := s.writeJSON(sessionCtx, res); err != nil && sessionCtx.Err() == nil {
				s.client.logger.Warn("failed to send cancelled tool_result", "call_id", call.CallID, "err", err)
			}
			return
		}

		var res protocol.ToolResultFrame
		func() {
			defer func() {
				if r := recover(); r != nil {
					res = protocol.ToolResultFrame{
						Type:   protocol.FrameTypeToolResult,
						CallID: call.CallID,
						OK:     false,
						Error: &protocol.ProtocolError{
							Code:    protocol.ErrInternalError,
							Message: fmt.Sprintf("tool panic: %v", r),
						},
					}
				}
			}()
			res = s.client.opts.Executor.Execute(callCtx, call)
		}()

		res.Type = protocol.FrameTypeToolResult
		res.CallID = call.CallID

		if sessionCtx.Err() != nil {
			return
		}
		if err := s.writeJSON(sessionCtx, res); err != nil && sessionCtx.Err() == nil {
			s.client.logger.Warn("failed to send tool_result", "call_id", call.CallID, "err", err)
		}
	}()
}

func (s *session) cancelCall(callID string) {
	s.inFlightMu.Lock()
	cancel, ok := s.inFlight[callID]
	s.inFlightMu.Unlock()
	if ok {
		cancel()
	}
}

func (s *session) cancelAll() {
	s.inFlightMu.Lock()
	for id, cancel := range s.inFlight {
		cancel()
		delete(s.inFlight, id)
	}
	s.inFlightMu.Unlock()
}

func classifyCloseError(err error) error {
	if err == nil {
		return nil
	}
	var fe *fatalError
	if errors.As(err, &fe) {
		return err
	}
	code := websocket.CloseStatus(err)
	switch int(code) {
	case protocol.WSCloseDeviceRevoked:
		return &fatalError{err: ErrDeviceRevoked}
	case protocol.WSCloseSessionSuperseded:
		return &fatalError{err: ErrSessionSuperseded}
	case protocol.WSCloseProtocolError:
		return &fatalError{err: fmt.Errorf("%w: %v", ErrProtocolFatal, err)}
	default:
		return err
	}
}

func classifyErrorFrame(ef protocol.ErrorFrame) error {
	switch ef.Code {
	case protocol.ErrDeviceRevoked:
		return &fatalError{err: fmt.Errorf("%w: %s", ErrDeviceRevoked, ef.Message)}
	case protocol.ErrSessionSuperseded:
		return &fatalError{err: fmt.Errorf("%w: %s", ErrSessionSuperseded, ef.Message)}
	case protocol.ErrProtocolError:
		return &fatalError{err: fmt.Errorf("%w: %s", ErrProtocolFatal, ef.Message)}
	default:
		if ef.Fatal {
			return &fatalError{err: fmt.Errorf("gateway fatal error [%s]: %s", ef.Code, ef.Message)}
		}
		return nil
	}
}

// jitteredBackoff applies ±20% jitter to base duration.
func jitteredBackoff(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	factor := 0.8 + rand.Float64()*0.4 // [0.8, 1.2)
	return time.Duration(float64(base) * factor)
}
