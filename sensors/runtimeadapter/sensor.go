// Package runtimeadapter receives signed, credential-checked runtime reports
// on a dedicated socket exposing no management or enforcement methods.
package runtimeadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"github.com/xhelix/xhelix/sensors"
)

type Config struct {
	Path      string
	Policy    runtimecontext.Policy
	Inventory *budget.Inventory
}
type Sensor struct {
	mu                                  sync.Mutex
	cfg                                 Config
	receiver                            *runtimecontext.Receiver
	listener                            *net.UnixListener
	owned                               os.FileInfo
	conns                               map[*net.UnixConn]uint32
	perUID                              map[uint32]int
	seen                                map[string]time.Time
	seenBytes                           uint64
	authed                              map[*net.UnixConn]string
	ctx                                 context.Context
	cancel                              context.CancelFunc
	wg                                  sync.WaitGroup
	done                                chan struct{}
	stopped                             bool
	received, rejected, delivered, lost atomic.Uint64
}

func New(cfg Config, registry *workloadidentity.Registry) (*Sensor, error) {
	if cfg.Path == "" {
		return nil, fmt.Errorf("runtime socket path required")
	}
	if err := initInventory(cfg.Inventory); err != nil {
		return nil, err
	}
	r, err := runtimecontext.NewReceiverWithInventory(cfg.Policy, registry, cfg.Inventory)
	if err != nil {
		return nil, err
	}
	return &Sensor{cfg: cfg, receiver: r, conns: map[*net.UnixConn]uint32{}, perUID: map[uint32]int{}, seen: map[string]time.Time{}, authed: map[*net.UnixConn]string{}, done: make(chan struct{})}, nil
}
func (s *Sensor) Name() string { return "runtime.adapter" }
func (s *Sensor) Start(parent context.Context, out chan<- model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil || s.stopped {
		return fmt.Errorf("runtime adapter sensor is single-use")
	}
	if err := parent.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.Path), 0755); err != nil {
		return err
	}
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: s.cfg.Path, Net: "unixpacket"})
	if err != nil {
		return err
	}
	ln.SetUnlinkOnClose(false)
	owned, err := os.Lstat(s.cfg.Path)
	if err != nil {
		ln.Close()
		return err
	}
	// Every message also requires allowed kernel UID/PID and an exact scoped
	// signature. This socket carries only telemetry, never daemon control.
	if err := os.Chmod(s.cfg.Path, 0666); err != nil {
		ln.Close()
		os.Remove(s.cfg.Path)
		return err
	}
	s.listener, s.owned = ln, owned
	s.ctx, s.cancel = context.WithCancel(parent)
	s.wg.Add(1)
	go s.accept(out)
	go func() { <-s.ctx.Done(); s.shutdown() }()
	go func() { s.wg.Wait(); close(s.done) }()
	return nil
}
func (s *Sensor) accept(out chan<- model.Event) {
	defer s.wg.Done()
	defer s.shutdown()
	for {
		c, err := s.listener.AcceptUnix()
		if err != nil {
			return
		}
		cred, err := runtimecontext.PeerCredentials(c)
		if err != nil || !s.receiver.AllowsUID(cred.UID) {
			s.rejected.Add(1)
			c.Close()
			continue
		}
		s.mu.Lock()
		if s.stopped || s.ctx.Err() != nil || len(s.conns) >= 64 || s.perUID[cred.UID] >= 8 {
			s.mu.Unlock()
			s.rejected.Add(1)
			c.Close()
			continue
		}
		if err := reserveInventory(s.cfg.Inventory, adapterConnectionBytes, 1); err != nil {
			s.mu.Unlock()
			s.rejected.Add(1)
			c.Close()
			continue
		}
		s.conns[c] = cred.UID
		s.perUID[cred.UID]++
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serve(c, out)
	}
}
func (s *Sensor) serve(c *net.UnixConn, out chan<- model.Event) {
	defer s.wg.Done()
	defer c.Close()
	defer func() {
		s.mu.Lock()
		uid := s.conns[c]
		bytes, entries := adapterConnectionBytes, uint64(1)
		if signer, ok := s.authed[c]; ok {
			bytes += identityBytes(signer)
			entries++
		}
		delete(s.conns, c)
		delete(s.authed, c)
		if s.perUID[uid] <= 1 {
			delete(s.perUID, uid)
		} else {
			s.perUID[uid]--
		}
		_ = releaseInventory(s.cfg.Inventory, bytes, entries)
		s.mu.Unlock()
	}()
	if err := runtimecontext.EnableCredentials(c); err != nil {
		return
	}
	session, hello, err := s.receiver.NewSession()
	if err != nil {
		return
	}
	defer func() {
		if n := session.Close(); n > 0 && s.ctx.Err() == nil {
			s.lost.Add(uint64(n))
		}
	}()
	raw, _ := json.Marshal(hello)
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(raw); err != nil {
		return
	}
	for s.ctx.Err() == nil {
		c.SetReadDeadline(time.Now().Add(90 * time.Second))
		raw, cred, err := runtimecontext.ReceivePacket(c)
		if err != nil {
			return
		}
		s.received.Add(1)
		event, ackValue, err := session.AcceptWithAck(raw, cred)
		if err != nil {
			s.rejected.Add(1)
			if session.Signer() != "" {
				s.lost.Add(1)
			}
			ack, _ := json.Marshal(runtimecontext.Ack{Error: err.Error()})
			c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			c.Write(ack)
			return
		}
		if event != nil {
			select {
			case out <- *event:
				s.delivered.Add(1)
			case <-s.ctx.Done():
				return
			default:
				s.lost.Add(1)
				return
			}
		}
		signer := session.Signer()
		s.mu.Lock()
		var reserveBytes, reserveEntries uint64
		if _, ok := s.authed[c]; !ok {
			reserveBytes += identityBytes(signer)
			reserveEntries++
		}
		if _, ok := s.seen[signer]; !ok {
			reserveBytes += identityBytes(signer)
			reserveEntries++
		}
		if reserveEntries > 0 {
			if err := reserveInventory(s.cfg.Inventory, reserveBytes, reserveEntries); err != nil {
				s.mu.Unlock()
				s.rejected.Add(1)
				s.lost.Add(1)
				return
			}
		}
		if _, ok := s.seen[signer]; !ok {
			s.seenBytes += identityBytes(signer)
		}
		s.seen[signer] = time.Now()
		s.authed[c] = signer
		s.mu.Unlock()
		ack, _ := json.Marshal(ackValue)
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(ack); err != nil {
			return
		}
	}
}
func (s *Sensor) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	s.stopped = true
	if s.cancel != nil {
		s.cancel()
	}
	if s.listener != nil {
		s.listener.Close()
	}
	for c := range s.conns {
		c.Close()
	}
}
func (s *Sensor) Stop(ctx context.Context) error {
	s.shutdown()
	s.mu.Lock()
	started := s.listener != nil
	s.mu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-s.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.mu.Lock()
	seenBytes, seenEntries := s.seenBytes, uint64(len(s.seen))
	s.seen = map[string]time.Time{}
	s.seenBytes = 0
	s.mu.Unlock()
	var releaseErr error
	if seenEntries > 0 {
		releaseErr = releaseInventory(s.cfg.Inventory, seenBytes, seenEntries)
	}
	if current, err := os.Lstat(s.cfg.Path); err == nil && os.SameFile(current, s.owned) {
		return errors.Join(releaseErr, os.Remove(s.cfg.Path))
	}
	return releaseErr
}
func (s *Sensor) Health() sensors.Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	healthy := s.listener != nil && !s.stopped
	live := map[string]bool{}
	for _, source := range s.authed {
		live[source] = true
	}
	for _, signer := range s.receiver.Signers() {
		if at, ok := s.seen[signer]; !live[signer] || !ok || time.Since(at) > 60*time.Second {
			healthy = false
		}
	}
	reason := ""
	if !healthy {
		reason = "runtime source not started/stopped or an expected signed adapter has no recent heartbeat"
	}
	return sensors.Health{Healthy: healthy, Reason: reason, EventsReceived: s.received.Load(), DropCount: s.lost.Load(), DropConsumerFull: s.lost.Load()}
}

type Stats struct{ Received, Rejected, Delivered, Lost uint64 }

func (s *Sensor) Stats() Stats {
	return Stats{s.received.Load(), s.rejected.Load(), s.delivered.Load(), s.lost.Load()}
}
