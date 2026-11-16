package secretrelease

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
)

type SocketClientConfig struct {
	Path              string
	ExpectedDaemonUID uint32
	Timeout           time.Duration
}
type SocketClient struct{ cfg SocketClientConfig }

func NewSocketClient(cfg SocketClientConfig) (*SocketClient, error) {
	if !filepath.IsAbs(cfg.Path) || filepath.Clean(cfg.Path) != cfg.Path || len(cfg.Path) > 100 {
		return nil, fmt.Errorf("short absolute native socket required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Timeout < 10*time.Millisecond || cfg.Timeout > 10*time.Second {
		return nil, fmt.Errorf("bounded native request timeout required")
	}
	return &SocketClient{cfg: cfg}, nil
}

// Fetch opens one credential-checked connection and never retries an ambiguous
// release. The returned plaintext belongs to the caller and is never logged.
func (c *SocketClient) Fetch(ctx context.Context, approval SignedGrant) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := dialSecretSocket(ctx, c.cfg.Path, c.cfg.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline := time.Now().Add(c.cfg.Timeout)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	_ = conn.SetDeadline(deadline)
	peer, err := runtimecontext.PeerCredentials(conn)
	if err != nil || peer.UID != c.cfg.ExpectedDaemonUID {
		return nil, fmt.Errorf("native daemon identity mismatch")
	}
	open, _ := json.Marshal(socketOpen{Version: 1})
	if _, err := conn.Write(open); err != nil {
		return nil, err
	}
	hello, cred, err := runtimecontext.ReceivePacketBounded(conn, requestPacketLimit)
	if err != nil || cred != peer {
		return nil, fmt.Errorf("native challenge unavailable or sender changed")
	}
	var challenge socketChallenge
	if strictSocketJSON(hello, &challenge) != nil || challenge.Version != 1 || !hexValue(challenge.Challenge, 32) || challenge.MaxSecretBytes != MaxPlaintext {
		return nil, fmt.Errorf("invalid native challenge")
	}
	raw, err := json.Marshal(socketRequest{Version: 1, Challenge: challenge.Challenge, Approval: approval})
	if err != nil || len(raw) > requestPacketLimit {
		return nil, fmt.Errorf("native approval exceeds request budget")
	}
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	reply, sender, err := runtimecontext.ReceivePacketBounded(conn, MaxPlaintext+1)
	if err != nil {
		clear(reply)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("native release response unavailable")
	}
	if err := ctx.Err(); err != nil {
		clear(reply)
		return nil, err
	}
	if sender != peer || len(reply) == 0 || reply[0] != 1 {
		clear(reply)
		return nil, fmt.Errorf("native secret release denied")
	}
	return reply[1:], nil
}

// FetchReplicaV3 is an explicit protocol version. It never downgrades a V3
// grant to the legacy approval envelope and never retries an ambiguous release.
func (c *SocketClient) FetchReplicaV3(ctx context.Context, approval SignedNativeGrantV3) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := dialSecretSocket(ctx, c.cfg.Path, c.cfg.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline := time.Now().Add(c.cfg.Timeout)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	_ = conn.SetDeadline(deadline)
	peer, err := runtimecontext.PeerCredentials(conn)
	if err != nil || peer.UID != c.cfg.ExpectedDaemonUID {
		return nil, fmt.Errorf("native daemon identity mismatch")
	}
	open, _ := json.Marshal(socketOpen{Version: 3})
	if _, err = conn.Write(open); err != nil {
		return nil, err
	}
	hello, cred, err := runtimecontext.ReceivePacketBounded(conn, replicaRequestPacketLimit)
	if err != nil || cred != peer {
		return nil, fmt.Errorf("native V3 challenge unavailable")
	}
	var challenge socketChallenge
	if strictReplicaSocketJSON(hello, &challenge) != nil || challenge.Version != 3 || !hexValue(challenge.Challenge, 32) || challenge.MaxSecretBytes != MaxPlaintext {
		return nil, fmt.Errorf("invalid V3 challenge")
	}
	raw, err := json.Marshal(socketReplicaRequest{Version: 3, Challenge: challenge.Challenge, Approval: approval})
	if err != nil || len(raw) > replicaRequestPacketLimit {
		return nil, fmt.Errorf("V3 approval exceeds request budget")
	}
	if _, err = conn.Write(raw); err != nil {
		return nil, err
	}
	reply, sender, err := runtimecontext.ReceivePacketBounded(conn, MaxPlaintext+1)
	if err != nil {
		clear(reply)
		return nil, fmt.Errorf("V3 release response unavailable")
	}
	if ctx.Err() != nil {
		clear(reply)
		return nil, ctx.Err()
	}
	if sender != peer || len(reply) == 0 || reply[0] != 1 {
		clear(reply)
		return nil, fmt.Errorf("V3 secret release denied")
	}
	return reply[1:], nil
}
