package runtimecontext

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type Receiver struct {
	policy    Policy
	workloads *workloadidentity.Registry
	inventory *budget.Inventory
	sessions  chan struct{}
	handoffMu sync.Mutex
	handoffs  map[string]handoff
}
type handoff struct {
	chain   string
	target  workloadidentity.Scope
	expires uint64 // CLOCK_BOOTTIME nanoseconds; same-node only
	bytes   uint64
}
type active struct {
	started        time.Time
	context        Context
	last           uint64
	excluded       bool
	causalChainID  string
	operations     map[string]string // bounded operation ID -> exact attempted identity, empty after completion
	stateBytes     uint64
	operationBytes uint64
	operationCount uint64
}
type Session struct {
	mu              sync.Mutex
	protocolVersion int
	receiver        *Receiver
	epoch           string
	sequence        uint64
	signer          string
	binding         string
	active          map[string]active
	closed          bool
	tracked         int
}

func decode(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing runtime report data")
	}
	return nil
}
func LoadPolicy(path string) (Policy, error) {
	raw, err := readPolicy(path)
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	if err := decode(raw, &p); err != nil {
		return Policy{}, err
	}
	return clonePolicy(p)
}
func clonePolicy(p Policy) (Policy, error) {
	if p.Version != 1 || len(p.Signers) == 0 || len(p.Signers) > 128 {
		return Policy{}, fmt.Errorf("explicit runtime trust policy required")
	}
	out := Policy{Version: 1, Signers: map[string]Grant{}}
	total := 0
	for name, g := range p.Signers {
		if !bounded(name, 128) || len(g.PublicKey) != ed25519.PublicKeySize || len(g.UIDs) == 0 || len(g.UIDs) > 64 || len(g.Modules) == 0 || len(g.Modules) > 128 || !bounded(g.Scope.Organization, 256) || !bounded(g.Scope.Tenant, 256) || !bounded(g.Scope.Application, 256) {
			return Policy{}, fmt.Errorf("invalid runtime source grant")
		}
		if len(g.HandoffTargets) > 32 {
			return Policy{}, fmt.Errorf("runtime handoff target capacity exceeded")
		}
		copy := Grant{PublicKey: append(ed25519.PublicKey(nil), g.PublicKey...), UIDs: append([]uint32(nil), g.UIDs...), Scope: g.Scope, HandoffTargets: append([]workloadidentity.Scope(nil), g.HandoffTargets...), AllowLearning: g.AllowLearning}
		handoffTargets := map[workloadidentity.Scope]bool{}
		for _, target := range copy.HandoffTargets {
			if err := validateHandoffScope(target); err != nil || handoffTargets[target] {
				return Policy{}, fmt.Errorf("invalid or duplicate runtime handoff target")
			}
			handoffTargets[target] = true
		}
		seen := map[string]bool{}
		for _, m := range g.Modules {
			if !bounded(m.Module, 256) || seen[m.Module] || len(m.Workflows) == 0 || len(m.Workflows) > 128 || len(m.Databases) > 256 || len(m.Secrets) > 256 {
				return Policy{}, fmt.Errorf("invalid runtime module rule")
			}
			seen[m.Module] = true
			for _, w := range m.Workflows {
				if !bounded(w, 256) {
					return Policy{}, fmt.Errorf("invalid runtime workflow class")
				}
			}
			for _, d := range m.Databases {
				if d.Rows != 0 || d.Bytes != 0 || d.RowsKnown || d.BytesKnown || d.RowsKind != "" || d.ResultState != "" {
					return Policy{}, fmt.Errorf("database contract rules cannot express result measurements")
				}
				if err := (Operation{Kind: "database", Outcome: "success", Database: &d}).validate(); err != nil {
					return Policy{}, err
				}
				if d.StatementShape != "" && !replicaRuntimeHex(d.StatementShape, 64) {
					return Policy{}, fmt.Errorf("database contract statement shape must be canonical SHA-256")
				}
			}
			for _, s := range m.Secrets {
				if err := (Operation{Kind: "secret", Outcome: "success", Secret: &s}).validate(); err != nil {
					return Policy{}, err
				}
			}
			copy.Modules = append(copy.Modules, ModuleRule{RequireHTTPCompletion: m.RequireHTTPCompletion, Module: m.Module, Workflows: append([]string(nil), m.Workflows...), Databases: append([]Database(nil), m.Databases...), Secrets: append([]Secret(nil), m.Secrets...)})
			total += len(m.Workflows) + len(m.Databases) + len(m.Secrets)
		}
		out.Signers[name] = copy
	}
	if total > 8192 {
		return Policy{}, fmt.Errorf("runtime policy capacity exceeded")
	}
	return out, nil
}
func NewReceiver(policy Policy, workloads *workloadidentity.Registry) (*Receiver, error) {
	return NewReceiverWithInventory(policy, workloads, nil)
}

func NewReceiverWithInventory(policy Policy, workloads *workloadidentity.Registry, inventory *budget.Inventory) (*Receiver, error) {
	p, err := clonePolicy(policy)
	if err != nil {
		return nil, err
	}
	if workloads == nil {
		return nil, fmt.Errorf("runtime reports require authenticated workload registry")
	}
	if err := initRuntimeInventory(inventory); err != nil {
		return nil, err
	}
	return &Receiver{policy: p, workloads: workloads, inventory: inventory, sessions: make(chan struct{}, MaxSessions), handoffs: map[string]handoff{}}, nil
}
func (r *Receiver) AllowsUID(uid uint32) bool {
	for _, g := range r.policy.Signers {
		for _, u := range g.UIDs {
			if u == uid {
				return true
			}
		}
	}
	return false
}
func (r *Receiver) Signers() []string {
	out := []string{}
	for s := range r.policy.Signers {
		out = append(out, s)
	}
	return out
}
func (r *Receiver) NewSession() (*Session, Hello, error) {
	select {
	case r.sessions <- struct{}{}:
	default:
		return nil, Hello{}, fmt.Errorf("runtime session capacity exceeded")
	}
	if err := r.reserveState(runtimeSessionBytes, 1); err != nil {
		<-r.sessions
		return nil, Hello{}, fmt.Errorf("runtime session resource budget: %w", err)
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		<-r.sessions
		if releaseErr := r.releaseState(runtimeSessionBytes, 1); releaseErr != nil {
			return nil, Hello{}, fmt.Errorf("session identifier generation: %v; release reservation: %w", err, releaseErr)
		}
		return nil, Hello{}, err
	}
	id := hex.EncodeToString(b[:])
	return &Session{receiver: r, epoch: id, active: map[string]active{}}, Hello{Version: 1, Session: id, MaxFrame: MaxFrame}, nil
}
func (s *Session) Close() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0
	}
	s.closed = true
	n := len(s.active)
	for _, a := range s.active {
		_ = s.receiver.releaseActiveState(a)
	}
	s.active = map[string]active{}
	<-s.receiver.sessions
	_ = s.receiver.releaseState(runtimeSessionBytes, 1)
	return n
}
func (s *Session) Signer() string { s.mu.Lock(); defer s.mu.Unlock(); return s.signer }

// Accept requires per-message SCM_CREDENTIALS from the transport. It does not
// reuse connection-open PID credentials after descriptor inheritance/handoff.
func (s *Session) Accept(raw []byte, cred Credentials) (*model.Event, error) {
	e, _, err := s.AcceptWithAck(raw, cred)
	return e, err
}

// AcceptWithAck accepts one report and returns an opaque one-use handoff token
// in the acknowledgement only for an authorized handoff stage.
func (s *Session) AcceptWithAck(raw []byte, cred Credentials) (*model.Event, Ack, error) {
	ack := Ack{}
	if len(raw) > MaxFrame {
		return nil, ack, fmt.Errorf("runtime frame too large")
	}
	if isReplicaRuntimeFrameV2(raw) {
		return s.acceptReplicaFrameV2(raw, cred)
	}
	var signed SignedFrame
	if err := decode(raw, &signed); err != nil {
		return nil, ack, err
	}
	f := signed.Frame
	if err := f.validate(); err != nil {
		return nil, ack, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || f.Session != s.epoch || f.Sequence != s.sequence+1 {
		return nil, ack, fmt.Errorf("runtime replay/session/sequence mismatch")
	}
	g, ok := s.receiver.policy.Signers[signed.Signer]
	if !ok {
		return nil, ack, fmt.Errorf("untrusted runtime signer")
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil || !ed25519.Verify(g.PublicKey, payload(signed), sig) {
		return nil, ack, fmt.Errorf("runtime signature invalid")
	}
	uidOK := false
	for _, uid := range g.UIDs {
		if uid == cred.UID {
			uidOK = true
			break
		}
	}
	if !uidOK || cred.PID != f.Process.PID || f.Scope != g.Scope {
		return nil, ack, fmt.Errorf("runtime peer process/uid/scope mismatch")
	}
	workload, err := s.receiver.workloads.AuthorizeReportedProcess(f.NodeID, f.BootID, f.Scope, f.Generation, f.Process, f.EventBootNS)
	if err != nil {
		return nil, ack, err
	}
	bindingRaw, _ := json.Marshal(struct {
		Node, Boot string
		Scope      workloadidentity.Scope
		Generation uint64
		Process    workloadidentity.ProcessRef
	}{f.NodeID, f.BootID, f.Scope, f.Generation, f.Process})
	return s.acceptVerifiedFrame(f, signed.Signer, g, workload, cred, Hash(signed), bindingRaw, signed, nil, 1)
}

// acceptVerifiedFrame runs the shared bounded execution lifecycle after the
// transport-specific signature, peer, and workload identity checks succeed.
// The caller holds s.mu for the whole operation.
func (s *Session) acceptVerifiedFrame(f Frame, signer string, g Grant, workload *model.WorkloadContext, cred Credentials, reportHash string, bindingRaw []byte, rawReport any, replicaProof *model.ReplicaRuntimeReportIdentity, protocolVersion int) (*model.Event, Ack, error) {
	ack := Ack{}
	var err error
	if s.protocolVersion != 0 && s.protocolVersion != protocolVersion {
		return nil, ack, fmt.Errorf("runtime protocol version cannot change within a session")
	}
	if s.signer != "" && (s.signer != signer || s.binding != string(bindingRaw)) {
		return nil, ack, fmt.Errorf("runtime session cannot change process/workload/source")
	}
	if f.Stage == "ping" {
		s.signer = signer
		s.binding = string(bindingRaw)
		s.sequence = f.Sequence
		s.protocolVersion = protocolVersion
		ack.Accepted, ack.Sequence = true, f.Sequence
		return nil, ack, nil
	}
	var rule *ModuleRule
	for i := range g.Modules {
		m := &g.Modules[i]
		if m.Module != f.Context.Module {
			continue
		}
		for _, w := range m.Workflows {
			if w == f.Context.Workflow {
				rule = m
				break
			}
		}
	}
	if rule == nil {
		return nil, ack, fmt.Errorf("runtime module/workflow outside source grant")
	}
	for id, a := range s.active {
		if f.EventBootNS > a.last && f.EventBootNS-a.last > uint64(5*time.Minute) {
			if err := s.receiver.releaseActiveState(a); err != nil {
				return nil, ack, fmt.Errorf("release expired runtime context: %w", err)
			}
			s.tracked -= len(a.operations)
			delete(s.active, id)
		}
	}
	previous, exists := s.active[f.Context.ID]
	if f.Stage == "begin" {
		if exists || len(s.active) >= MaxActive {
			return nil, ack, fmt.Errorf("duplicate execution or active-context capacity")
		}
	} else {
		if !exists || previous.context != f.Context {
			return nil, ack, fmt.Errorf("runtime operation missing exact begin/module/workflow context")
		}
		if f.EventBootNS < previous.last {
			return nil, ack, fmt.Errorf("runtime context boot clock regressed")
		}
	}
	if f.Stage == "handoff" {
		if !exists || !scopeAllowed(g.HandoffTargets, *f.HandoffTarget) {
			return nil, ack, fmt.Errorf("handoff target outside explicit source grant or no active context")
		}
	}
	var inherited string
	if f.Stage != "begin" {
		inherited = previous.causalChainID
	}
	var receiverNow uint64
	if f.Stage == "begin" && f.HandoffToken != "" {
		receiverNow, err = BootNS()
		if err != nil {
			return nil, ack, err
		}
	}
	if f.Stage == "begin" {
		previous.started = time.Now().UTC()
		previous.stateBytes = activeContextBytes(f.Context)
		if err := s.receiver.reserveState(previous.stateBytes, 1); err != nil {
			return nil, ack, fmt.Errorf("runtime active-context resource budget: %w", err)
		}
		if f.HandoffToken != "" {
			inherited, err = s.receiver.consumeHandoff(f.HandoffToken, f.Scope, receiverNow)
			if err != nil {
				if releaseErr := s.receiver.releaseState(previous.stateBytes, 1); releaseErr != nil {
					return nil, ack, fmt.Errorf("consume handoff: %v; release context reservation: %w", err, releaseErr)
				}
				return nil, ack, err
			}
		}
	}
	issuedToken := ""
	if f.Stage == "handoff" {
		issuedToken, err = s.receiver.issueHandoff(f, previous, signer, s.epoch)
		if err != nil {
			return nil, Ack{}, err
		}
	}
	if f.Stage == "end" {
		if err := s.receiver.releaseActiveState(previous); err != nil {
			return nil, ack, fmt.Errorf("release completed runtime context: %w", err)
		}
		s.tracked -= len(previous.operations)
		delete(s.active, f.Context.ID)
	} else {
		s.active[f.Context.ID] = active{started: previous.started, context: f.Context, last: f.EventBootNS, excluded: previous.excluded, causalChainID: inherited, operations: previous.operations, stateBytes: previous.stateBytes, operationBytes: previous.operationBytes, operationCount: previous.operationCount}
	}
	s.signer = signer
	s.binding = string(bindingRaw)
	s.sequence = f.Sequence
	s.protocolVersion = protocolVersion
	if f.Stage == "heartbeat" {
		ack.Accepted, ack.Sequence = true, f.Sequence
		return nil, ack, nil
	}
	contextRaw, _ := json.Marshal(struct {
		Source, Session string
		Context         Context
		Scope           workloadidentity.Scope
		Process         workloadidentity.ProcessRef
	}{signer, s.epoch, f.Context, f.Scope, f.Process})
	executionDomain := "xhelix.runtime.execution.v1\x00"
	if protocolVersion == ReplicaRuntimeVersion {
		executionDomain = "xhelix.runtime.execution.v2\x00"
	}
	contextHash := sha256.Sum256(append([]byte(executionDomain), contextRaw...))
	e := model.NewEvent("runtime.adapter", model.SeverityInfo)
	e.PID = f.Process.PID
	e.UID = cred.UID
	e.CGroupID = f.Process.CgroupID
	e.Comm = "runtime-adapter"
	e.Image = "runtime-adapter:" + signer
	e.Workload = workload
	e.Execution = &model.ExecutionContext{StartedAt: previous.started, Authenticated: true, LearningAllowed: g.AllowLearning, Stage: f.Stage, EndOutcome: f.EndOutcome, Key: hex.EncodeToString(contextHash[:]), Kind: f.Context.Kind, Workflow: f.Context.Workflow, Module: f.Context.Module, Adapter: signer, Session: s.epoch, ExecutionID: f.Context.ID, BeginSequence: f.Context.BeginSequence, Sequence: f.Sequence, ProcessStartBootNS: f.Process.StartBootNS, BootID: f.BootID, EventBootNS: f.EventBootNS, ReportHash: reportHash, CausalChainID: inherited, CausalContextState: map[bool]string{true: "inherited", false: "missing"}[inherited != ""]}
	if replicaProof != nil {
		e.Workload.ReplicaRuntimeReport = replicaProof
	}
	e.Tags["kind"] = "runtime_" + f.Stage
	e.Tags["fidelity"] = "adapter_reported"
	e.Tags["module_id"] = f.Context.Module
	e.Tags["runtime_report_hash"] = reportHash
	e.Tags["app_id"], e.Tags["tenant_id"], e.Tags["deployment_digest"] = workload.Application, workload.Tenant, workload.DeploymentDigest
	if f.Context.Kind == "request" {
		e.Tags["request_id"] = e.Execution.Key
		e.Tags["route_template"] = f.Context.Workflow
	} else {
		e.Tags["job_id"] = e.Execution.Key
		e.Tags["job_type"] = f.Context.Workflow
	}
	if rule.RequireHTTPCompletion && (f.Context.Kind != "request" || f.Stage == "end" && f.HTTP == nil) {
		e.Tags["learning_exclusion"] = "HTTP completion evidence required by module policy"
	}
	if f.HTTP != nil {
		h := f.HTTP
		e.Tags["http_status"], e.Tags["http_status_source"] = strconv.Itoa(h.Status), h.StatusSource
		e.Tags["http_bytes_known"], e.Tags["http_hijacked"], e.Tags["http_handler_returned"] = strconv.FormatBool(h.BytesKnown), strconv.FormatBool(h.Hijacked), strconv.FormatBool(h.HandlerReturned)
		if h.BytesKnown {
			e.Tags["http_bytes_accepted"] = strconv.FormatUint(h.BytesAccepted, 10)
		}
		if h.ContentLengthKnown {
			e.Tags["http_content_length"] = strconv.FormatUint(h.ContentLength, 10)
		}
	}
	if !g.AllowLearning {
		e.Tags["learning_exclusion"] = "runtime source not admitted for learning"
	}
	if previous.excluded {
		e.Tags["learning_exclusion"] = "runtime execution previously excluded"
	}
	if f.Operation != nil {
		o := f.Operation
		e.Tags["runtime_operation_kind"], e.Tags["runtime_outcome"] = o.Kind, o.Outcome
		allowed := false
		if o.Database != nil {
			d := o.Database
			for _, a := range rule.Databases {
				if a.System == d.System && a.Database == d.Database && a.Principal == d.Principal && a.Object == d.Object && a.Verb == d.Verb && (a.StatementShape == "" || a.StatementShape == d.StatementShape) {
					allowed = true
					break
				}
			}
			e.Tags["db_system"], e.Tags["db_name"], e.Tags["db_principal"], e.Tags["db_object"], e.Tags["db_verb"] = d.System, d.Database, d.Principal, d.Object, d.Verb
			if d.StatementShape != "" {
				shape := strings.ToLower(d.StatementShape)
				e.Tags["db_statement_shape"] = shape
				e.Tags["db_query_fingerprint"] = "sql1:" + shape
			}
			e.Tags["db_rows_known"], e.Tags["db_bytes_known"] = strconv.FormatBool(d.RowsKnown), strconv.FormatBool(d.BytesKnown)
			e.Tags["db_rows_kind"], e.Tags["db_result_state"] = d.RowsKind, d.ResultState
			if d.RowsKnown {
				e.Tags["db_rows"] = strconv.FormatUint(d.Rows, 10)
			}
			if d.BytesKnown {
				e.Tags["db_bytes"] = strconv.FormatUint(d.Bytes, 10)
			}
			if o.Outcome == "success" && (d.ResultState != "complete" || !d.RowsKnown) {
				e.Tags["learning_exclusion"] = "runtime database result incomplete or unmeasured"
			}
		}
		if o.Secret != nil {
			v := o.Secret
			for _, a := range rule.Secrets {
				if a == *v {
					allowed = true
					break
				}
			}
			e.Tags["secret_id"], e.Tags["secret_purpose"], e.Tags["secret_provider"] = v.ID, v.Purpose, v.Provider
		}
		if !allowed {
			e.Tags["runtime_contract_violation"] = "true"
			e.Tags["learning_exclusion"] = "runtime module sensitive-access contract deviation"
			e.Severity = model.SeverityHigh
		}
		if o.Outcome == "denied" || o.Outcome == "error" {
			e.Tags["learning_exclusion"] = "runtime operation not successful"
		}
	}
	// Incomplete/unpaired results remain observable, but cannot become clean
	// learning evidence. Tracking is bounded and retained until exact end.
	state := s.active[f.Context.ID]
	if f.Stage == "end" {
		state = previous
	}
	if f.Operation != nil {
		o := f.Operation
		identity := operationIdentity(*o)
		if o.ID == "" {
			e.Tags["learning_exclusion"] = "runtime operation lacks paired attempt identity"
		} else if o.Outcome == "attempt" {
			if _, exists := state.operations[o.ID]; exists || len(state.operations) >= 128 || s.tracked >= maxTrackedOperations {
				e.Tags["learning_exclusion"] = "runtime operation identity reused or tracking capacity exceeded"
			} else {
				bytes := operationStateBytes(o.ID, identity)
				if err := s.receiver.reserveState(bytes, 1); err != nil {
					e.Tags["learning_exclusion"] = "runtime operation resource budget exceeded"
				} else {
					if state.operations == nil {
						state.operations = make(map[string]string)
					}
					state.operations[o.ID] = identity
					state.operationBytes += bytes
					state.operationCount++
					s.tracked++
				}
			}
		} else if expected, exists := state.operations[o.ID]; !exists || expected == "" || expected != identity {
			e.Tags["learning_exclusion"] = "runtime result missing exact pending attempt"
		} else {
			state.operations[o.ID] = ""
		}
	}
	if f.Stage == "end" {
		e.Tags["runtime_end_outcome"] = f.EndOutcome
		if f.EndOutcome != "success" {
			e.Tags["learning_exclusion"] = "runtime execution completion not successful"
		}
		for _, identity := range state.operations {
			if identity != "" {
				e.Tags["learning_exclusion"] = "runtime execution ended with incomplete operation"
				break
			}
		}
	} else {
		s.active[f.Context.ID] = state
	}
	if e.Tags["learning_exclusion"] != "" && f.Stage != "end" {
		a := s.active[f.Context.ID]
		a.excluded = true
		s.active[f.Context.ID] = a
	}
	// The signature is retained with metadata. No SQL, parameters, secret values
	// or response bodies are accepted anywhere in this schema.
	e.Raw = rawReport
	ack.Accepted, ack.Sequence = true, f.Sequence
	ack.HandoffToken = issuedToken
	return &e, ack, nil
}

func scopeAllowed(allowed []workloadidentity.Scope, target workloadidentity.Scope) bool {
	for _, s := range allowed {
		if s == target {
			return true
		}
	}
	return false
}

func (r *Receiver) issueHandoff(f Frame, a active, signer, session string) (string, error) {
	now, err := BootNS()
	if err != nil {
		return "", err
	}
	var raw [16]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw[:])
	// Keep a previously authenticated root chain stable through retries and
	// dead-letter forwarding. The current execution key is the root only for
	// the first handoff; replacing it at every hop would fragment one logical
	// queue workflow into unrelated causal chains.
	chain := a.causalChainID
	if chain == "" {
		contextRaw, _ := json.Marshal(struct {
			Source, Session string
			Context         Context
			Scope           workloadidentity.Scope
			Process         workloadidentity.ProcessRef
		}{signer, session, a.context, f.Scope, f.Process})
		contextHash := sha256.Sum256(append([]byte("xhelix.runtime.execution.v1\x00"), contextRaw...))
		chain = hex.EncodeToString(contextHash[:])
	}
	r.handoffMu.Lock()
	defer r.handoffMu.Unlock()
	for k, v := range r.handoffs {
		if v.expires <= now {
			if err := r.releaseState(v.bytes, 1); err != nil {
				return "", fmt.Errorf("release expired handoff token: %w", err)
			}
			delete(r.handoffs, k)
		}
	}
	if len(r.handoffs) >= maxHandoffTokens {
		return "", fmt.Errorf("handoff token capacity exceeded")
	}
	bytes := handoffStateBytes(token, *f.HandoffTarget)
	if err := r.reserveState(bytes, 1); err != nil {
		return "", fmt.Errorf("runtime handoff resource budget: %w", err)
	}
	r.handoffs[token] = handoff{chain: chain, target: *f.HandoffTarget, expires: now + uint64(5*time.Minute), bytes: bytes}
	return token, nil
}
func (r *Receiver) consumeHandoff(token string, target workloadidentity.Scope, now uint64) (string, error) {
	r.handoffMu.Lock()
	defer r.handoffMu.Unlock()
	h, ok := r.handoffs[token]
	if !ok {
		return "", fmt.Errorf("causal context missing, expired or replayed")
	}
	delete(r.handoffs, token)
	if err := r.releaseState(h.bytes, 1); err != nil {
		return "", fmt.Errorf("release consumed handoff token: %w", err)
	}
	if h.expires <= now {
		return "", fmt.Errorf("causal context expired")
	}
	if h.target != target {
		return "", fmt.Errorf("causal context target scope mismatch")
	}
	return h.chain, nil
}

// operationIdentity excludes result volume/outcome, preserving exact resource
// identity and statement shape without retaining query text or secret values.
func operationIdentity(o Operation) string {
	o.ID = ""
	o.Outcome = ""
	if o.Database != nil {
		d := *o.Database
		d.Rows = 0
		d.Bytes = 0
		d.RowsKnown = false
		d.BytesKnown = false
		d.ResultState = ""
		o.Database = &d
	}
	raw, _ := json.Marshal(o)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
