package secretrelease

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/taskprobe"
)

const requestPacketLimit = 16 << 10
const replicaRequestPacketLimit = 32 << 10
const maxCatalogBytes = 8 << 20

type Catalog struct {
	objects map[string]credbroker.SealedFile
}

// NewCatalog snapshots bounded encrypted objects. No file path or provider
// lookup can be supplied by an application request. Authorization/decryption
// remains the release engine's job.
func NewCatalog(objects map[string]*credbroker.SealedFile) (*Catalog, error) {
	if len(objects) == 0 || len(objects) > 512 {
		return nil, fmt.Errorf("bounded explicit secret catalog required")
	}
	c := &Catalog{objects: map[string]credbroker.SealedFile{}}
	bytes := 0
	for id, object := range objects {
		if !bounded(id, 256) {
			return nil, fmt.Errorf("invalid catalog identity")
		}
		if _, err := ObjectHash(object); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(object)
		if err != nil {
			return nil, err
		}
		bytes += len(raw) + len(id)
		if bytes > maxCatalogBytes {
			return nil, fmt.Errorf("secret catalog byte budget exceeded")
		}
		copy := *object
		copy.Ciphertext = append([]byte(nil), object.Ciphertext...)
		c.objects[id] = copy
	}
	return c, nil
}

type SocketConfig struct {
	// Emit is optional cooperative best-effort fanout after durable terminal
	// acceptance and all guarded release locks unwind. It must return and must
	// not synchronously Close this server. A blocked callback retains handler
	// custody; its return is not a consumer/application acknowledgement.
	Emit                   func(model.Alert) `json:"-" yaml:"-"`
	TaskProbe              taskprobe.Source  `json:"-" yaml:"-"`
	AllowReplicaV3         bool
	Path                   string
	Timeout                time.Duration
	MaxConnections, PerUID int
}
type SocketStats struct {
	Active               int    `json:"active"`
	Started              bool   `json:"started"`
	Stopped              bool   `json:"stopped"`
	Connections          uint64 `json:"connections"`
	Rejected             uint64 `json:"rejected"`
	Denied               uint64 `json:"denied"`
	SecretPacketsWritten uint64 `json:"secret_packets_written"`
	ErrorsAfterWrite     uint64 `json:"errors_after_write"`
	HandlerFailures      uint64 `json:"handler_failures"`
	AuditFailures        uint64 `json:"audit_failures"`
}
type socketBucket struct {
	tokens float64
	at     time.Time
}
type SocketServer struct {
	now                                                          func() time.Time
	mu                                                           sync.Mutex
	cfg                                                          SocketConfig
	engine                                                       *Engine
	observer                                                     *PeerObserver
	catalog                                                      *Catalog
	allowed                                                      map[uint32]bool
	listener                                                     *net.UnixListener
	owned                                                        os.FileInfo
	conns                                                        map[*net.UnixConn]uint32
	perUID                                                       map[uint32]int
	buckets                                                      map[uint32]socketBucket
	ctx                                                          context.Context
	cancel                                                       context.CancelFunc
	auditCtx                                                     context.Context
	auditCancel                                                  context.CancelFunc
	auditFault                                                   atomic.Pointer[nativeAuditFault]
	auditFailures                                                atomic.Uint64
	started, stopped                                             bool
	done                                                         chan struct{}
	wg                                                           sync.WaitGroup
	connections, rejected, denied, written, afterWrite, failures atomic.Uint64
}
type socketOpen struct {
	Version int `json:"version"`
}
type socketChallenge struct {
	Version        int    `json:"version"`
	Challenge      string `json:"challenge"`
	MaxSecretBytes int    `json:"max_secret_bytes"`
}
type socketRequest struct {
	Version   int         `json:"version"`
	Challenge string      `json:"challenge"`
	Approval  SignedGrant `json:"approval"`
}

type socketReplicaRequest struct {
	Version   int                 `json:"version"`
	Challenge string              `json:"challenge"`
	Approval  SignedNativeGrantV3 `json:"approval"`
}

func strictSocketJSON(raw []byte, out any) error {
	if len(raw) > requestPacketLimit {
		return fmt.Errorf("native request packet too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing native request data")
	}
	return nil
}

// strictReplicaSocketJSON rejects duplicate and case-aliased keys before typed
// decoding. encoding/json otherwise accepts last-key-wins ambiguity.
func strictReplicaSocketJSON(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > replicaRequestPacketLimit || raw[0] != '{' {
		return fmt.Errorf("bounded V3 object required")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var scan func(int) error
	scan = func(depth int) error {
		if depth > 20 {
			return fmt.Errorf("V3 JSON nesting limit")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		if x, ok := t.(json.Delim); ok {
			switch x {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					k, e := d.Token()
					if e != nil {
						return e
					}
					key, ok := k.(string)
					if !ok {
						return fmt.Errorf("invalid V3 key")
					}
					fold := strings.ToLower(key)
					if seen[fold] {
						return fmt.Errorf("duplicate or case-aliased V3 key")
					}
					seen[fold] = true
					if e = scan(depth + 1); e != nil {
						return e
					}
				}
				if _, e = d.Token(); e != nil {
					return e
				}
			case '[':
				for d.More() {
					if e := scan(depth + 1); e != nil {
						return e
					}
				}
				if _, e = d.Token(); e != nil {
					return e
				}
			default:
				return fmt.Errorf("invalid V3 JSON delimiter")
			}
		}
		return nil
	}
	if e := scan(0); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return fmt.Errorf("trailing V3 data")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	return nil
}
func NewSocketServer(cfg SocketConfig, engine *Engine, observer *PeerObserver, catalog *Catalog) (*SocketServer, error) {
	if cfg.Path == "" || engine == nil || observer == nil || catalog == nil || len(catalog.objects) == 0 {
		return nil, fmt.Errorf("explicit native socket dependencies required")
	}
	if native, ok := engine.gate.(*NativeGate); ok && (native.observer != observer || !sameProbe(native.probe, cfg.TaskProbe)) {
		return nil, fmt.Errorf("native gate and socket dependencies differ")
	}
	if cfg.TaskProbe == nil {
		return nil, fmt.Errorf("native kernel task source required")
	}
	if cfg.AllowReplicaV3 {
		native, ok := engine.gate.(*NativeGate)
		if !ok || engine.replicaPolicy == nil || native.cfg.ReplicaProvider == nil || observer != native.cfg.ReplicaProvider.PeerObserver() || !sameProbe(cfg.TaskProbe, native.probe) {
			return nil, fmt.Errorf("explicit V3 provider, policy and shared socket observer required")
		}
	}
	value := reflect.ValueOf(cfg.TaskProbe)
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return nil, fmt.Errorf("native kernel task source unavailable")
	}
	if cfg.TaskProbe.BootID() != engine.cfg.BootID {
		return nil, fmt.Errorf("native kernel task source boot mismatch")
	}
	if err := cfg.TaskProbe.Check(); err != nil {
		return nil, err
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 32
	}
	if cfg.PerUID == 0 {
		cfg.PerUID = 4
		if cfg.PerUID > cfg.MaxConnections {
			cfg.PerUID = cfg.MaxConnections
		}
	}
	if cfg.Timeout < 10*time.Millisecond || cfg.Timeout > 10*time.Second || cfg.MaxConnections < 1 || cfg.MaxConnections > 64 || cfg.PerUID < 1 || cfg.PerUID > 8 || cfg.PerUID > cfg.MaxConnections {
		return nil, fmt.Errorf("bounded native socket limits required")
	}
	if err := observer.validateSocketView(engine.cfg.BootID); err != nil {
		return nil, err
	}
	allowed := map[uint32]bool{}
	for _, a := range engine.cfg.Policy.Authorities {
		for _, f := range a.Floors {
			if f.UID == 0 {
				return nil, fmt.Errorf("native socket authority requires unprivileged roles")
			}
			object, exists := catalog.objects[f.SecretID]
			hash, err := ObjectHash(&object)
			if !exists || err != nil || hash != f.ObjectHash || object.Meta.Purpose != f.Purpose {
				return nil, fmt.Errorf("native catalog does not satisfy authority floors")
			}
			allowed[f.UID] = true
		}
		for _, floor := range a.RoleFloors {
			provider, err := measuredGrantProvider(engine.gate)
			if err != nil {
				return nil, err
			}
			role, ok := provider.GetRoleFloor(floor.FloorDigest)
			object, exists := catalog.objects[floor.SecretID]
			hash, hashErr := ObjectHash(&object)
			if !ok || role.Role.UID == 0 || !exists || hashErr != nil || hash != floor.ObjectHash || object.Meta.Purpose != floor.Purpose {
				return nil, fmt.Errorf("native catalog does not satisfy measured role floors")
			}
			allowed[role.Role.UID] = true
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("unprivileged native caller authority required")
	}
	return &SocketServer{now: time.Now, cfg: cfg, engine: engine, observer: observer, catalog: catalog, allowed: allowed, conns: map[*net.UnixConn]uint32{}, perUID: map[uint32]int{}, buckets: map[uint32]socketBucket{}, done: make(chan struct{})}, nil
}
func (s *SocketServer) Stats() SocketStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SocketStats{Active: len(s.conns), Started: s.started, Stopped: s.stopped, Connections: s.connections.Load(), Rejected: s.rejected.Load(), Denied: s.denied.Load(), SecretPacketsWritten: s.written.Load(), ErrorsAfterWrite: s.afterWrite.Load(), HandlerFailures: s.failures.Load(), AuditFailures: s.auditFailures.Load()}
}
func (s *SocketServer) reserve(c *net.UnixConn, uid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || !s.allowed[uid] || len(s.conns) >= s.cfg.MaxConnections || s.perUID[uid] >= s.cfg.PerUID {
		return false
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	b, exists := s.buckets[uid]
	if !exists {
		b = socketBucket{tokens: 8, at: now}
	} else {
		b.tokens += now.Sub(b.at).Seconds() * 8
		if b.tokens > 8 {
			b.tokens = 8
		}
		b.at = now
	}
	if b.tokens < 1 {
		s.buckets[uid] = b
		return false
	}
	b.tokens--
	s.buckets[uid] = b
	s.conns[c] = uid
	s.perUID[uid]++
	s.connections.Add(1)
	s.wg.Add(1)
	return true
}
func (s *SocketServer) finish(c *net.UnixConn) {
	s.mu.Lock()
	uid := s.conns[c]
	delete(s.conns, c)
	s.perUID[uid]--
	if s.perUID[uid] == 0 {
		delete(s.perUID, uid)
	}
	s.mu.Unlock()
	s.wg.Done()
}
func (s *SocketServer) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.done == nil {
		s.stopped = true
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	s.shutdown()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
