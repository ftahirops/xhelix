package runtimecontext

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type ClientConfig struct {
	Socket, NodeID, BootID, Signer string
	Scope                          workloadidentity.Scope
	Generation                     uint64
	Process                        workloadidentity.ProcessRef
	ProtocolVersion                int // zero/one selects the preserved V1 protocol; V2 is explicit
	ReplicaClaims                  *ReplicaBindingClaimsV2
	Key                            ed25519.PrivateKey
	ExpectedDaemonUID              uint32
	Timeout                        time.Duration
	HeartbeatInterval              time.Duration
	OnError                        func(error)
}
type Reporter struct {
	gate      chan struct{} // one bounded enqueue-to-acknowledgement budget
	closeOnce sync.Once
	cfg       ClientConfig
	conn      *net.UnixConn
	session   string
	sequence  uint64
	closed    bool
	done      chan struct{}
	wg        sync.WaitGroup
	errors    atomic.Uint64
}
type handle struct {
	owner        *Reporter
	session      string
	context      Context
	handoffToken string
	unusable     atomic.Bool // sticky after any reporting failure or completed end
}
type contextKey struct{}

func NewReporter(cfg ClientConfig) (*Reporter, error) {
	if cfg.ProtocolVersion == 0 {
		cfg.ProtocolVersion = 1
	}
	if cfg.ProtocolVersion != 1 && cfg.ProtocolVersion != ReplicaRuntimeVersion {
		return nil, fmt.Errorf("unsupported runtime protocol version")
	}
	if cfg.ProtocolVersion == ReplicaRuntimeVersion {
		if cfg.ReplicaClaims == nil || cfg.Generation != 0 || cfg.Scope != (workloadidentity.Scope{}) {
			return nil, fmt.Errorf("V2 requires explicit replica claims and forbids caller workload scope")
		}
		claims := *cfg.ReplicaClaims
		if claims.Generation == 0 || claims.RoleEpoch == 0 || !replicaRuntimeHex(claims.BindingID, 64) || !replicaRuntimeHex(claims.GenerationApprovalDigest, 64) || !replicaRuntimeHex(claims.LifetimeAdmissionDigest, 64) {
			return nil, fmt.Errorf("valid V2 replica binding claims required")
		}
		cfg.ReplicaClaims = &claims
	} else if cfg.Generation == 0 || cfg.ReplicaClaims != nil {
		return nil, fmt.Errorf("V1 generation required and V2 claims forbidden")
	}
	if cfg.Socket == "" || cfg.NodeID == "" || cfg.BootID == "" || cfg.Process.PID <= 1 || cfg.Process.StartBootNS == 0 || cfg.Process.CgroupID == 0 || len(cfg.Key) != ed25519.PrivateKeySize || !bounded(cfg.Signer, 128) {
		return nil, fmt.Errorf("explicit runtime source identity and key required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	cfg.Key = append(ed25519.PrivateKey(nil), cfg.Key...)
	r := &Reporter{cfg: cfg, done: make(chan struct{}), gate: make(chan struct{}, 1)}
	if cfg.HeartbeatInterval > 0 {
		if cfg.HeartbeatInterval < time.Second {
			return nil, fmt.Errorf("heartbeat interval below one second")
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			ticker := time.NewTicker(cfg.HeartbeatInterval)
			defer ticker.Stop()
			for {
				select {
				case <-r.done:
					return
				case <-ticker.C:
					if err := r.send(context.Background(), "ping", nil, nil); err != nil {
						r.errors.Add(1)
					}
				}
			}
		}()
	}
	return r, nil
}
func (r *Reporter) Close() error {
	r.closeOnce.Do(func() { close(r.done) })
	r.gate <- struct{}{}
	if !r.closed {
		r.closed = true
		if r.conn != nil {
			r.conn.Close()
			r.conn = nil
		}
	}
	<-r.gate
	r.wg.Wait()
	return nil
}
func (r *Reporter) Errors() uint64 { return r.errors.Load() }
func (r *Reporter) failure(err error) error {
	if err != nil {
		r.errors.Add(1)
		if r.cfg.OnError != nil {
			r.cfg.OnError(err)
		}
	}
	return err
}
func (r *Reporter) Ping(ctx context.Context) error { return r.failure(r.send(ctx, "ping", nil, nil)) }
func (r *Reporter) Begin(ctx context.Context, kind, workflow, module string) (context.Context, error) {
	return r.begin(ctx, kind, workflow, module, "")
}

// BeginWithHandoff begins a context using an opaque token from an authorized
// prior execution. The receiver consumes the token once and binds it to scope.
func (r *Reporter) BeginWithHandoff(ctx context.Context, kind, workflow, module, token string) (context.Context, error) {
	if r.cfg.ProtocolVersion == ReplicaRuntimeVersion {
		return ctx, r.failure(fmt.Errorf("causal handoff is not implemented for runtime V2"))
	}
	if !validID(token) {
		return ctx, r.failure(fmt.Errorf("valid causal handoff token required"))
	}
	return r.begin(ctx, kind, workflow, module, token)
}

func (r *Reporter) begin(ctx context.Context, kind, workflow, module, token string) (context.Context, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ctx, r.failure(err)
	}
	h := &handle{owner: r, context: Context{ID: hex.EncodeToString(b[:]), Kind: kind, Workflow: workflow, Module: module}, handoffToken: token}
	if err := r.send(ctx, "begin", h, nil); err != nil {
		return ctx, r.failure(err)
	}
	return context.WithValue(ctx, contextKey{}, h), nil
}

// Handoff requests a one-use token for an exact target scope explicitly
// allowed by the source signer's trust policy.
func (r *Reporter) Handoff(ctx context.Context, target workloadidentity.Scope) (string, error) {
	if r.cfg.ProtocolVersion == ReplicaRuntimeVersion {
		return "", r.failure(fmt.Errorf("causal handoff is not implemented for runtime V2"))
	}
	h, _ := ctx.Value(contextKey{}).(*handle)
	if h == nil || h.owner != r {
		return "", r.failure(fmt.Errorf("explicit runtime execution context required"))
	}
	var token string
	err := r.send(ctx, "handoff", h, nil, completion{handoffTarget: &target, handoffResult: &token})
	return token, r.failure(err)
}
func (r *Reporter) Operation(ctx context.Context, o Operation) error {
	h, _ := ctx.Value(contextKey{}).(*handle)
	if h == nil || h.owner != r {
		return r.failure(fmt.Errorf("explicit runtime execution context required"))
	}
	return r.failure(r.send(ctx, "operation", h, &o))
}

// End explicitly asserts successful application completion. Use EndWithOutcome
// when the caller can distinguish failure/cancellation.
func (r *Reporter) End(ctx context.Context) error { return r.EndWithOutcome(ctx, "success") }
func (r *Reporter) EndWithOutcome(ctx context.Context, outcome string) error {
	h, _ := ctx.Value(contextKey{}).(*handle)
	if h == nil || h.owner != r {
		return r.failure(fmt.Errorf("explicit runtime execution context required"))
	}
	return r.failure(r.send(context.Background(), "end", h, nil, completion{outcome: outcome}))
}
func (r *Reporter) KeepAlive(ctx context.Context) error {
	h, _ := ctx.Value(contextKey{}).(*handle)
	if h == nil || h.owner != r {
		return r.failure(fmt.Errorf("explicit runtime execution context required"))
	}
	return r.failure(r.send(ctx, "heartbeat", h, nil))
}

func (r *Reporter) connect(ctx context.Context) error {
	if r.conn != nil {
		return nil
	}
	c, err := dialPacket(ctx, r.cfg.Socket, r.cfg.Timeout)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(r.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.SetReadDeadline(deadline)
	stopCancellation := interruptPacketOnCancel(ctx, c)
	defer stopCancellation()
	raw, cred, err := ReceivePacket(c)
	if err != nil {
		c.Close()
		return err
	}
	if cred.UID != r.cfg.ExpectedDaemonUID {
		c.Close()
		return fmt.Errorf("runtime server UID mismatch")
	}
	var hello Hello
	if err := decode(raw, &hello); err != nil || hello.Version != 1 || !validID(hello.Session) || hello.MaxFrame != MaxFrame {
		c.Close()
		return fmt.Errorf("invalid runtime challenge")
	}
	r.conn = c
	r.session = hello.Session
	r.sequence = 0
	return nil
}
func (r *Reporter) send(ctx context.Context, stage string, h *handle, o *Operation, endDetails ...completion) (reportErr error) {
	// Include queueing and connection setup in the same delivery budget. A
	// canceled/expired report must never leave its execution eligible for a
	// later clean completion, even when it did not reach the socket.
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	invalidate := func() {
		if reportErr != nil && h != nil {
			h.unusable.Store(true)
		}
	}
	defer invalidate()
	select {
	case r.gate <- struct{}{}:
		defer func() { invalidate(); <-r.gate }()
	case <-ctx.Done():
		return ctx.Err()
	case <-r.done:
		return fmt.Errorf("runtime reporter closed")
	}
	if r.closed {
		return fmt.Errorf("runtime reporter closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-r.done:
		return fmt.Errorf("runtime reporter closed")
	default:
	}
	if h != nil && h.unusable.Load() {
		return fmt.Errorf("runtime execution invalidated or already completed")
	}
	if err := r.connect(ctx); err != nil {
		return err
	}
	if h != nil && stage != "begin" && h.session != r.session {
		return fmt.Errorf("runtime execution lost its original session; begin new work explicitly")
	}
	next := r.sequence + 1
	if next == 0 {
		return fmt.Errorf("runtime sequence exhausted")
	}
	if h != nil && stage == "begin" {
		h.context.BeginSequence = next
		h.session = r.session
	}
	at, err := BootNS()
	if err != nil {
		return err
	}
	var raw []byte
	if r.cfg.ProtocolVersion == ReplicaRuntimeVersion {
		f := ReplicaFrameV2{Version: ReplicaRuntimeVersion, NodeID: r.cfg.NodeID, BootID: r.cfg.BootID, Replica: *r.cfg.ReplicaClaims, Process: r.cfg.Process, Session: r.session, Sequence: next, EventBootNS: at, Stage: stage, Operation: o}
		if len(endDetails) > 0 {
			f.EndOutcome = endDetails[0].outcome
			f.HTTP = endDetails[0].http
		}
		if h != nil {
			f.Context = h.context
		}
		signed, signErr := SignReplicaFrameV2(f, r.cfg.Signer, r.cfg.Key)
		if signErr != nil {
			return signErr
		}
		raw, err = json.Marshal(signed)
	} else {
		f := Frame{NodeID: r.cfg.NodeID, BootID: r.cfg.BootID, Scope: r.cfg.Scope, Generation: r.cfg.Generation, Process: r.cfg.Process, Session: r.session, Sequence: next, EventBootNS: at, Stage: stage, Operation: o}
		if len(endDetails) > 0 {
			f.EndOutcome = endDetails[0].outcome
			f.HTTP = endDetails[0].http
			f.HandoffTarget = endDetails[0].handoffTarget
		}
		if h != nil {
			f.Context = h.context
			if stage == "begin" {
				f.HandoffToken = h.handoffToken
			}
		}
		signed, signErr := Sign(f, r.cfg.Signer, r.cfg.Key)
		if signErr != nil {
			return signErr
		}
		raw, err = json.Marshal(signed)
	}
	if err != nil || len(raw) > MaxFrame {
		return fmt.Errorf("runtime frame exceeds bound")
	}
	if h != nil && h.unusable.Load() {
		return fmt.Errorf("runtime execution invalidated during reporting")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(r.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	r.conn.SetDeadline(deadline)
	stopCancellation := interruptPacketOnCancel(ctx, r.conn)
	defer stopCancellation()
	broken := func(err error) error {
		r.conn.Close()
		r.conn = nil
		r.session = ""
		return fmt.Errorf("runtime delivery failed or acknowledgement uncertain: %w", err)
	}
	if _, err := r.conn.Write(raw); err != nil {
		return broken(err)
	}
	ackRaw, cred, err := ReceivePacket(r.conn)
	if err != nil {
		return broken(err)
	}
	if cred.UID != r.cfg.ExpectedDaemonUID {
		return broken(fmt.Errorf("runtime acknowledgement UID mismatch"))
	}
	var ack Ack
	if err := decode(ackRaw, &ack); err != nil {
		return broken(err)
	}
	if !ack.Accepted || ack.Sequence != next {
		return broken(fmt.Errorf("runtime report rejected: %s", ack.Error))
	}
	if stage == "handoff" {
		if !validID(ack.HandoffToken) || len(endDetails) == 0 || endDetails[0].handoffResult == nil {
			return broken(fmt.Errorf("runtime handoff acknowledgement missing token"))
		}
		*endDetails[0].handoffResult = ack.HandoffToken
	}
	r.sequence = next
	if err := ctx.Err(); err != nil {
		return broken(err)
	}
	if h != nil {
		if h.unusable.Load() {
			return broken(fmt.Errorf("runtime execution invalidated during reporting"))
		}
		if stage == "end" {
			h.unusable.Store(true)
		}
	}
	return nil
}

// Join cancellation before handing the connection to another report: a late
// callback must not change the next report's socket deadline.
func interruptPacketOnCancel(ctx context.Context, c *net.UnixConn) func() {
	joined := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()); close(joined) })
	return func() {
		if !stop() {
			<-joined
		}
	}
}

type completion struct {
	outcome       string
	http          *HTTPResponse
	handoffTarget *workloadidentity.Scope
	handoffResult *string
}

// EndHTTP reports the observed handler/writer lifecycle, not client receipt.
func (r *Reporter) EndHTTP(ctx context.Context, response HTTPResponse) error {
	h, _ := ctx.Value(contextKey{}).(*handle)
	if h == nil || h.owner != r {
		return r.failure(fmt.Errorf("explicit runtime execution context required"))
	}
	return r.failure(r.send(context.Background(), "end", h, nil, completion{outcome: response.Outcome(), http: &response}))
}
