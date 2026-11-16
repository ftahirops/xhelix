package identity

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// PAMBridge listens on a Unix datagram socket for JSON lines emitted
// by the bundled pam_exec helper. Operators install
// `session optional pam_exec.so /usr/local/lib/xhelix/pam-bridge.sh`
// in target services (sshd, sudo, login) — the helper script
// pipe-writes one JSON line per PAM event to the socket xhelix is
// listening on.
type PAMBridge struct {
	SocketPath string
	Host       string

	mu      sync.Mutex
	out     chan<- model.Event
	life    lifecycle
	dropped atomic.Uint64
}

const (
	maxPAMConnections = 64
	maxPAMRecordBytes = 4096
	pamReaderBytes    = 1024
	pamRecordTimeout  = 30 * time.Second
)

// NewPAMBridge constructs a bridge bound to socketPath.
func NewPAMBridge(socketPath, host string) *PAMBridge {
	return &PAMBridge{SocketPath: socketPath, Host: host}
}

// Name implements sensors.Sensor.
func (b *PAMBridge) Name() string { return "identity.pam" }

// Start creates the socket directory and starts the accept loop.
func (b *PAMBridge) Start(parent context.Context, out chan<- model.Event) error {
	return b.life.start(parent, "pam", func(ctx context.Context) (func(), error) {
		path := b.SocketPath
		if path == "" {
			path = "/run/xhelix/pam.sock"
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, err
		}
		// Refuse existing paths rather than unlinking another live listener.
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			return nil, err
		}
		ln.SetUnlinkOnClose(false)
		owned, err := os.Lstat(path)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		remove := func() {
			if current, err := os.Lstat(path); err == nil && os.SameFile(current, owned) {
				_ = os.Remove(path)
			}
		}
		if err := os.Chmod(path, 0o660); err != nil {
			_ = ln.Close()
			remove()
			return nil, err
		}
		b.mu.Lock()
		b.out = out
		b.mu.Unlock()
		return func() { defer remove(); b.accept(ctx, ln) }, nil
	})
}

// Stop closes the listener and accepted clients, joins all readers, and
// removes the owned socket path. A context error means cleanup is still pending.
func (b *PAMBridge) Stop(ctx context.Context) error {
	return b.life.stop(ctx)
}

// Health implements sensors.Sensor.
func (b *PAMBridge) Health() sensors.Health {
	dropped := b.dropped.Load()
	health := sensors.Health{Healthy: b.life.running.Load(), DropCount: dropped}
	if dropped > 0 {
		health.Reason = "PAM input exceeded connection or record limits"
	}
	return health
}

func (b *PAMBridge) accept(ctx context.Context, ln net.Listener) {
	var mu sync.Mutex
	var readers sync.WaitGroup
	conns := make(map[net.Conn]struct{})
	closeAll := func() {
		mu.Lock()
		defer mu.Unlock()
		_ = ln.Close()
		for c := range conns {
			_ = c.Close()
		}
	}
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { closeAll(); close(closed) })
	defer func() {
		closeAll()
		if !stop() {
			<-closed
		}
		readers.Wait()
	}()
	for ctx.Err() == nil {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		mu.Lock()
		if ctx.Err() != nil {
			mu.Unlock()
			_ = c.Close()
			return
		}
		if len(conns) >= maxPAMConnections {
			mu.Unlock()
			b.dropped.Add(1)
			_ = c.Close()
			continue
		}
		conns[c] = struct{}{}
		readers.Add(1)
		mu.Unlock()
		go func() {
			defer readers.Done()
			defer func() { mu.Lock(); delete(conns, c); mu.Unlock() }()
			b.handle(ctx, c)
		}()
	}
}

func (b *PAMBridge) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	r := bufio.NewReaderSize(c, pamReaderBytes)
	for ctx.Err() == nil {
		// Bound both idle peers and slow streams that never finish a record.
		if err := c.SetReadDeadline(time.Now().Add(pamRecordTimeout)); err != nil {
			b.dropped.Add(1)
			return
		}
		line, oversized, complete, err := readPAMRecord(r, maxPAMRecordBytes)
		if oversized {
			b.dropped.Add(1)
		}
		if complete && !oversized {
			b.deliver(ctx, line)
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && ctx.Err() == nil {
				b.dropped.Add(1)
			}
			return
		}
	}
}

// readPAMRecord retains at most maxBytes while draining an oversized record
// through its delimiter. Partial records at EOF are discarded so truncated
// JSON cannot be interpreted as a complete identity observation.
func readPAMRecord(r *bufio.Reader, maxBytes int) (line []byte, oversized, complete bool, err error) {
	if maxBytes <= 0 {
		return nil, false, false, os.ErrInvalid
	}
	line = make([]byte, 0, min(maxBytes, r.Size()))
	for {
		part, readErr := r.ReadSlice('\n')
		if !oversized {
			if len(part) > maxBytes-len(line) {
				oversized = true
				line = nil
			} else {
				line = append(line, part...)
			}
		}
		if readErr == bufio.ErrBufferFull {
			continue
		}
		if readErr != nil {
			return nil, oversized, false, readErr
		}
		return line, oversized, true, nil
	}
}

// pamMessage is the JSON shape emitted by pam-bridge.sh.
type pamMessage struct {
	Type    string `json:"type"`
	Service string `json:"service"`
	User    string `json:"user"`
	RHost   string `json:"rhost"`
	TTY     string `json:"tty"`
	// PID is the pam_exec caller's PID (its $PPID = the session leader that
	// will exec the job, e.g. the cron child). Carrying it lets the pipeline
	// attribute the minted anchor to that process via proctree so the job's
	// descendants inherit the lineage root and their workflows become
	// learnable. 0 = unknown (anchor still mints, just not proctree-attributed).
	PID int `json:"pid"`
}

func (b *PAMBridge) deliver(ctx context.Context, line []byte) {
	var msg pamMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		b.dropped.Add(1)
		return
	}
	ev := model.NewEvent("identity.pam", model.SeverityInfo)
	ev.Host = b.Host
	if msg.PID > 0 {
		// Lets pipeline.go AttributeSource the minted anchor onto this PID so
		// the session's job processes inherit the lineage root (proctree).
		ev.PID = uint32(msg.PID)
	}
	ev.Tags["pam_type"] = msg.Type
	ev.Tags["service"] = msg.Service
	ev.Tags["user"] = msg.User
	ev.Tags["src_ip"] = msg.RHost
	ev.Tags["tty"] = msg.TTY

	b.mu.Lock()
	out := b.out
	b.mu.Unlock()
	if out == nil {
		b.dropped.Add(1)
		return
	}
	select {
	case out <- ev:
	case <-ctx.Done():
	default:
		b.dropped.Add(1)
	}
}
