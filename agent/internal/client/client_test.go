package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/wrfly/tether/agent/internal/protocol"
	"github.com/wrfly/tether/agent/internal/tools"
)

func TestBuildConnectURL(t *testing.T) {
	cases := map[string]string{
		"https://gw.example.com":             "wss://gw.example.com/agent/connect",
		"https://gw.example.com/":            "wss://gw.example.com/agent/connect",
		"http://127.0.0.1:8787":              "ws://127.0.0.1:8787/agent/connect",
		"http://localhost:8787":              "ws://localhost:8787/agent/connect",
		"http://[::1]:8787":                  "ws://[::1]:8787/agent/connect",
		"ws://127.0.0.1:8787":                "ws://127.0.0.1:8787/agent/connect",
		"ws://localhost:8787":                "ws://localhost:8787/agent/connect",
		"ws://[::1]:8787":                    "ws://[::1]:8787/agent/connect",
		"https://gw.example.com/v1":          "wss://gw.example.com/v1/agent/connect",
		"wss://gw.example.com/agent/connect": "wss://gw.example.com/agent/connect",
	}
	for in, want := range cases {
		got, err := BuildConnectURL(in)
		if err != nil {
			t.Fatalf("BuildConnectURL(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("BuildConnectURL(%q) = %q, want %q", in, got, want)
		}
	}

	// [M6] Plaintext http:// and ws:// MUST be rejected for non-loopback hosts.
	rejected := []string{
		"http://gw.example.com",
		"ws://gw.example.com/agent/connect",
		"http://10.0.0.5:8787",
		"ws://192.168.1.20:8787",
		"http://127.0.0.2:8787",
	}
	for _, bad := range rejected {
		if got, err := BuildConnectURL(bad); err == nil {
			t.Fatalf("expected BuildConnectURL(%q) to reject non-loopback plaintext URL, got %q", bad, got)
		}
	}
}

func TestClientHelloPingConcurrentToolsAndCancel(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "alpha.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exec, err := tools.NewLocalExecutor(root, tools.LocalExecutorOptions{
		JobManagerOptions: tools.JobManagerOptions{
			DefaultWait:     3 * time.Second,
			KillGracePeriod: 100 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		gotPing   atomic.Int32
		resultsMu sync.Mutex
		results   = make(map[string]protocol.ToolResultFrame)
		allDone   = make(chan struct{})
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/connect" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tth_test_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		ctx := r.Context()

		// 1. Expect hello frame.
		_, raw, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var hello protocol.HelloFrame
		if err := json.Unmarshal(raw, &hello); err != nil || hello.Type != protocol.FrameTypeHello {
			t.Errorf("expected hello frame, got %s err=%v", string(raw), err)
			return
		}
		if hello.ProtocolVersion != protocol.ProtocolVersion || len(hello.Capabilities) != 7 {
			t.Errorf("unexpected hello contents: %+v", hello)
			return
		}

		// 2. Reply hello_ack.
		ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
			Type:                 protocol.FrameTypeHelloAck,
			ProtocolVersion:      protocol.ProtocolVersion,
			DeviceID:             "dev-1",
			UserID:               "user-1",
			Name:                 hello.Name,
			IsDefault:            true,
			ServerTime:           time.Now().UTC().Format(time.RFC3339),
			HeartbeatIntervalSec: 30,
		})
		_ = conn.Write(ctx, websocket.MessageText, ackBytes)

		// 3. Dispatch 3 concurrent tool calls: read, write, and a long bash that we will cancel!
		sendFrame := func(v any) {
			b, _ := json.Marshal(v)
			_ = conn.Write(ctx, websocket.MessageText, b)
		}
		sendFrame(protocol.ToolCallFrame{
			Type:      protocol.FrameTypeToolCall,
			CallID:    "call-read",
			Tool:      protocol.ToolRead,
			Args:      map[string]any{"path": "alpha.txt"},
			TimeoutMs: 5000,
		})
		sendFrame(protocol.ToolCallFrame{
			Type:      protocol.FrameTypeToolCall,
			CallID:    "call-write",
			Tool:      protocol.ToolWrite,
			Args:      map[string]any{"path": "beta.txt", "content": "created", "reason": "test"},
			TimeoutMs: 5000,
		})
		sendFrame(protocol.ToolCallFrame{
			Type:      protocol.FrameTypeToolCall,
			CallID:    "call-bash-cancel",
			Tool:      protocol.ToolBash,
			Args:      map[string]any{"command": "sleep 30", "reason": "cancel test"},
			TimeoutMs: 10000,
		})

		// Cancel the long bash shortly after dispatching.
		go func() {
			time.Sleep(80 * time.Millisecond)
			sendFrame(protocol.ToolCancelFrame{
				Type:   protocol.FrameTypeToolCancel,
				CallID: "call-bash-cancel",
				Reason: "gateway_timeout",
			})
		}()

		// Read tool_results and plain-text "ping" -> auto-reply "pong".
		for {
			_, msg, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if string(msg) == protocol.HeartbeatPingText {
				gotPing.Add(1)
				_ = conn.Write(ctx, websocket.MessageText, []byte(protocol.HeartbeatPongText))
				resultsMu.Lock()
				done := len(results) == 3 && gotPing.Load() >= 1
				resultsMu.Unlock()
				if done {
					select {
					case <-allDone:
					default:
						close(allDone)
					}
				}
				continue
			}

			var res protocol.ToolResultFrame
			if err := json.Unmarshal(msg, &res); err == nil && res.Type == protocol.FrameTypeToolResult {
				resultsMu.Lock()
				results[res.CallID] = res
				done := len(results) == 3 && gotPing.Load() >= 1
				resultsMu.Unlock()
				if done {
					select {
					case <-allDone:
					default:
						close(allDone)
					}
				}
			}
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := New(Options{
		GatewayURL:        srv.URL,
		DeviceID:          "dev-1",
		DeviceToken:       "tth_test_token",
		DeviceName:        "testbox",
		RootDir:           root,
		AgentVersion:      "0.1.0-test",
		HeartbeatInterval: 60 * time.Millisecond,
		PingTimeout:       500 * time.Millisecond,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
		HTTPClient:        srv.Client(),
		Executor:          exec,
	})

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- c.Run(ctx)
	}()

	select {
	case <-allDone:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for concurrent tool results and ping/pong (gotPing=%d)", gotPing.Load())
	}

	cancel()
	if err := <-runErrCh; err != nil {
		t.Fatalf("expected nil on graceful shutdown, got %v", err)
	}

	resultsMu.Lock()
	defer resultsMu.Unlock()
	if !results["call-read"].OK || results["call-read"].Data["total_lines"] != float64(1) {
		t.Fatalf("unexpected call-read result: %+v", results["call-read"])
	}
	if !results["call-write"].OK {
		t.Fatalf("unexpected call-write result: %+v", results["call-write"])
	}
	cancelRes := results["call-bash-cancel"]
	if cancelRes.OK || cancelRes.Error == nil || cancelRes.Error.Code != protocol.ErrToolCancelled {
		t.Fatalf("expected TOOL_CANCELLED for call-bash-cancel, got %+v", cancelRes)
	}
}

func TestClientReconnectsAfterDrop(t *testing.T) {
	root := t.TempDir()
	exec, err := tools.NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}

	var connections atomic.Int32
	reconnected := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		ctx := r.Context()
		_, _, err = conn.Read(ctx) // hello
		if err != nil {
			return
		}
		ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
			Type:                 protocol.FrameTypeHelloAck,
			ProtocolVersion:      protocol.ProtocolVersion,
			DeviceID:             "dev-1",
			UserID:               "u-1",
			Name:                 "box",
			HeartbeatIntervalSec: 30,
		})
		_ = conn.Write(ctx, websocket.MessageText, ackBytes)

		n := connections.Add(1)
		if n == 1 {
			// Abruptly drop first connection to trigger exponential backoff reconnect.
			_ = conn.Close(websocket.StatusGoingAway, "simulated restart")
			return
		}
		if n == 2 {
			close(reconnected)
		}
		// Keep open until test cancels.
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := New(Options{
		GatewayURL:        srv.URL,
		DeviceToken:       "tth_ok",
		DeviceName:        "box",
		RootDir:           root,
		HeartbeatInterval: 1 * time.Second,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        80 * time.Millisecond,
		HTTPClient:        srv.Client(),
		Executor:          exec,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- c.Run(ctx) }()

	select {
	case <-reconnected:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatalf("expected reconnect within 3s, connections=%d", connections.Load())
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected Run error: %v", err)
	}
}

func TestClientReconnectsOnMissedHeartbeatPongs(t *testing.T) {
	root := t.TempDir()
	exec, err := tools.NewLocalExecutor(root)
	if err != nil {
		t.Fatal(err)
	}

	var connections atomic.Int32
	reconnected := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		ctx := r.Context()
		_, _, err = conn.Read(ctx) // hello
		if err != nil {
			return
		}
		ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
			Type:                 protocol.FrameTypeHelloAck,
			ProtocolVersion:      protocol.ProtocolVersion,
			DeviceID:             "dev-1",
			UserID:               "u-1",
			Name:                 "box",
			HeartbeatIntervalSec: 30,
		})
		_ = conn.Write(ctx, websocket.MessageText, ackBytes)

		n := connections.Add(1)
		if n == 2 {
			close(reconnected)
		}
		// Never reply "pong" on connection 1 so heartbeat times out after 2 missed pongs.
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := New(Options{
		GatewayURL:        srv.URL,
		DeviceToken:       "tth_ok",
		DeviceName:        "box",
		RootDir:           root,
		HeartbeatInterval: 40 * time.Millisecond,
		PingTimeout:       40 * time.Millisecond,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        40 * time.Millisecond,
		HTTPClient:        srv.Client(),
		Executor:          exec,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- c.Run(ctx) }()

	select {
	case <-reconnected:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatalf("expected reconnect after missed pongs, connections=%d", connections.Load())
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected Run error: %v", err)
	}
}

func TestClientStopsReconnectingOnFatalStatuses(t *testing.T) {
	tests := []struct {
		name      string
		handler   func(w http.ResponseWriter, r *http.Request, hits *atomic.Int32)
		wantErrIs error
	}{
		{
			name: "http_401_unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request, hits *atomic.Int32) {
				hits.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantErrIs: ErrUnauthorized,
		},
		{
			name: "close_4001_device_revoked",
			handler: func(w http.ResponseWriter, r *http.Request, hits *atomic.Int32) {
				hits.Add(1)
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				_, _, _ = conn.Read(r.Context()) // hello
				ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
					Type:            protocol.FrameTypeHelloAck,
					ProtocolVersion: protocol.ProtocolVersion,
					DeviceID:        "dev-1",
					Name:            "box",
				})
				_ = conn.Write(r.Context(), websocket.MessageText, ackBytes)
				_ = conn.Close(websocket.StatusCode(protocol.WSCloseDeviceRevoked), "DEVICE_REVOKED")
			},
			wantErrIs: ErrDeviceRevoked,
		},
		{
			name: "close_4002_session_superseded",
			handler: func(w http.ResponseWriter, r *http.Request, hits *atomic.Int32) {
				hits.Add(1)
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				_, _, _ = conn.Read(r.Context()) // hello
				ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
					Type:            protocol.FrameTypeHelloAck,
					ProtocolVersion: protocol.ProtocolVersion,
					DeviceID:        "dev-1",
					Name:            "box",
				})
				_ = conn.Write(r.Context(), websocket.MessageText, ackBytes)
				_ = conn.Close(websocket.StatusCode(protocol.WSCloseSessionSuperseded), "SESSION_SUPERSEDED")
			},
			wantErrIs: ErrSessionSuperseded,
		},
		{
			name: "close_4003_protocol_error",
			handler: func(w http.ResponseWriter, r *http.Request, hits *atomic.Int32) {
				hits.Add(1)
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				_, _, _ = conn.Read(r.Context()) // hello
				ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
					Type:            protocol.FrameTypeHelloAck,
					ProtocolVersion: protocol.ProtocolVersion,
					DeviceID:        "dev-1",
					Name:            "box",
				})
				_ = conn.Write(r.Context(), websocket.MessageText, ackBytes)
				_ = conn.Close(websocket.StatusCode(protocol.WSCloseProtocolError), "PROTOCOL_ERROR")
			},
			wantErrIs: ErrProtocolFatal,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			exec, err := tools.NewLocalExecutor(root)
			if err != nil {
				t.Fatal(err)
			}

			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.handler(w, r, &hits)
			}))
			defer srv.Close()

			c := New(Options{
				GatewayURL:        srv.URL,
				DeviceToken:       "tth_bad",
				DeviceName:        "box",
				RootDir:           root,
				HeartbeatInterval: 1 * time.Second,
				InitialBackoff:    10 * time.Millisecond,
				MaxBackoff:        50 * time.Millisecond,
				HTTPClient:        srv.Client(),
				Executor:          exec,
			})

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			err = c.Run(ctx)
			if !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("expected error %v, got %v", tc.wantErrIs, err)
			}
			if !IsFatal(err) {
				t.Fatalf("expected IsFatal(%v) == true", err)
			}
			if got := hits.Load(); got != 1 {
				t.Fatalf("expected exactly 1 connection attempt (no reconnect), got %d", got)
			}
		})
	}
}

type concurrencyTrackingExecutor struct {
	delay     time.Duration
	active    atomic.Int32
	maxActive atomic.Int32
}

func (e *concurrencyTrackingExecutor) Execute(ctx context.Context, call protocol.ToolCallFrame) protocol.ToolResultFrame {
	cur := e.active.Add(1)
	defer e.active.Add(-1)
	for {
		prev := e.maxActive.Load()
		if cur <= prev || e.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	timer := time.NewTimer(e.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return protocol.ToolResultFrame{
			Type:   protocol.FrameTypeToolResult,
			CallID: call.CallID,
			OK:     false,
			Error:  &protocol.ProtocolError{Code: protocol.ErrToolCancelled, Message: "cancelled"},
		}
	case <-timer.C:
		return protocol.ToolResultFrame{
			Type:   protocol.FrameTypeToolResult,
			CallID: call.CallID,
			OK:     true,
			Text:   "done:" + call.CallID,
		}
	}
}

func TestClientBoundedConcurrentToolDispatch(t *testing.T) {
	exec := &concurrencyTrackingExecutor{delay: 50 * time.Millisecond}

	const maxConc = 2
	const totalCalls = 6

	var (
		mu      sync.Mutex
		results = make(map[string]protocol.ToolResultFrame)
		doneCh  = make(chan struct{})
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		ctx := r.Context()
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
			Type:                 protocol.FrameTypeHelloAck,
			ProtocolVersion:      protocol.ProtocolVersion,
			DeviceID:             "dev-conc",
			Name:                 "conc-box",
			HeartbeatIntervalSec: 30,
		})
		_ = conn.Write(ctx, websocket.MessageText, ackBytes)

		for i := 0; i < totalCalls; i++ {
			b, _ := json.Marshal(protocol.ToolCallFrame{
				Type:      protocol.FrameTypeToolCall,
				CallID:    "call-" + string(rune('a'+i)),
				Tool:      protocol.ToolRead,
				Args:      map[string]any{"path": "x"},
				TimeoutMs: 5000,
			})
			_ = conn.Write(ctx, websocket.MessageText, b)
		}

		for {
			_, msg, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var res protocol.ToolResultFrame
			if err := json.Unmarshal(msg, &res); err == nil && res.Type == protocol.FrameTypeToolResult {
				mu.Lock()
				results[res.CallID] = res
				complete := len(results) == totalCalls
				mu.Unlock()
				if complete {
					close(doneCh)
					return
				}
			}
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := New(Options{
		GatewayURL:         srv.URL,
		DeviceToken:        "tth_conc",
		DeviceName:         "conc-box",
		RootDir:            t.TempDir(),
		MaxConcurrentCalls: maxConc,
		HeartbeatInterval:  5 * time.Second,
		HTTPClient:         srv.Client(),
		Executor:           exec,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- c.Run(ctx) }()

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for %d bounded tool calls", totalCalls)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected Run error: %v", err)
	}

	if gotMax := exec.maxActive.Load(); gotMax > maxConc {
		t.Fatalf("max concurrent executions %d exceeded semaphore limit %d", gotMax, maxConc)
	}
	if gotMax := exec.maxActive.Load(); gotMax == 0 {
		t.Fatalf("expected executor to run at least once")
	}
	mu.Lock()
	defer mu.Unlock()
	for id, res := range results {
		if !res.OK {
			t.Fatalf("call %s failed unexpectedly: %+v", id, res)
		}
	}
}

func TestClientHelloReportsMultiWorkspaces(t *testing.T) {
	base := t.TempDir()
	apiDir := filepath.Join(base, "api")
	webDir := filepath.Join(base, "web")
	if err := os.MkdirAll(apiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(webDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exec, err := tools.NewLocalExecutorWithWorkspaces([]tools.WorkspaceSpec{
		{Name: "api", Path: apiDir},
		{Name: "web", Path: webDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Shutdown()

	gotHelloCh := make(chan protocol.HelloFrame, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		_, raw, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var hello protocol.HelloFrame
		if err := json.Unmarshal(raw, &hello); err != nil {
			t.Errorf("unmarshal hello: %v", err)
			return
		}
		gotHelloCh <- hello

		ackBytes, _ := json.Marshal(protocol.HelloAckFrame{
			Type:                 protocol.FrameTypeHelloAck,
			ProtocolVersion:      protocol.ProtocolVersion,
			DeviceID:             "dev-multi",
			UserID:               "user-multi",
			Name:                 hello.Name,
			IsDefault:            true,
			HeartbeatIntervalSec: 30,
		})
		_ = conn.Write(r.Context(), websocket.MessageText, ackBytes)
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c := New(Options{
		GatewayURL:  srv.URL,
		DeviceToken: "tth_multi",
		DeviceName:  "multi-box",
		RootDir:     exec.Root(),
		Workspaces:  exec.Workspaces(),
		HTTPClient:  srv.Client(),
		Executor:    exec,
		OnConnected: func(_ protocol.HelloAckFrame) {
			cancel()
		},
	})

	if err := c.Run(ctx); err != nil {
		t.Fatalf("client.Run: %v", err)
	}

	select {
	case hello := <-gotHelloCh:
		if hello.RootDir != exec.Root() {
			t.Fatalf("expected root_dir %q, got %q", exec.Root(), hello.RootDir)
		}
		if len(hello.Workspaces) != 2 || hello.Workspaces[0].Name != "api" || hello.Workspaces[1].Name != "web" {
			t.Fatalf("unexpected hello workspaces: %+v", hello.Workspaces)
		}
	default:
		t.Fatalf("did not receive hello frame")
	}
}
