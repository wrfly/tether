// Package client manages the outbound WSS session, ping/pong heartbeats,
// and exponential-backoff reconnection to the Tether Cloudflare Gateway.
package client

import (
	"context"
	"fmt"
	"time"

	"github.com/wrfly/tether/agent/internal/protocol"
	"github.com/wrfly/tether/agent/internal/tools"
)

// Options configures the outbound Agent WebSocket client.
type Options struct {
	GatewayURL        string
	DeviceToken       string
	DeviceName        string
	RootDir           string
	AgentVersion      string
	HeartbeatInterval time.Duration
	Executor          tools.Executor
}

// Client maintains a persistent WebSocket session to /agent/connect.
type Client struct {
	opts Options
}

// New constructs a Client with protocol defaults applied.
func New(opts Options) *Client {
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = time.Duration(protocol.HeartbeatIntervalSec) * time.Second
	}
	return &Client{opts: opts}
}

// Run starts the connection loop until ctx is cancelled or the device is revoked.
func (c *Client) Run(_ context.Context) error {
	return fmt.Errorf("client.Run not yet implemented (Phase 2): gateway=%s", c.opts.GatewayURL)
}
