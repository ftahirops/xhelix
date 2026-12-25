package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/shadowgate"
)

// Phase P4: signed, versioned cage policy.
//
// The signed review candidate (P3) is the owner's approval of CONTENT.
// policy.compile deterministically compiles the highest verified candidate
// of a (unit, sha) into an immutable policy version under <units>/policy;
// a SEPARATE Ed25519-signed activation (policy.activate.prepare ->
// local signing in xhelixctl -> policy.activate.commit) makes a version live.
//
// NO kernel, cgroup, BPF, /etc or service-unit change is made here, and
// nothing is ever applied automatically (P6 will read policy.active). The
// operator's private key never reaches the daemon. Activation of a new
// version needs a daemon-attested shadow-gate report (P5, pkg/shadowgate,
// wired in registerPolicyAPI together with the attestation check); when the
// shadow gate cannot be built the daemon keeps cagepolicy.RefuseGate, which
// fails closed. There is deliberately no flag, config key or environment
// variable that swaps the gate; tests build
// a policyService with the fixture gate from internal/testgate (a package no
// production file may import), and TestPolicyFixtureGateNeverInProduction
// scans the whole module and the built daemon binary for it.
//
// P6 CONSUMER CONTRACT (policy.active): an ERROR reply, or a reply with
// log_ok false, means the live state cannot be determined. The consumer
// MUST keep the LAST LOADED state and fail closed; it must never read an
// error as "no policy / no cage". Only a nil-error reply with state
// never_activated or deactivated says "no policy is active", and even that
// only describes this subsystem: it enforces nothing by itself.

const (
	policySubdir      = "policy"
	policyMaxReqBytes = 64 << 10
)

type policyService struct {
	store   *cagepolicy.Store
	acquire func(context.Context) (func(), error)
	now     func() time.Time
}

type policyReq struct {
	Unit      string `json:"unit"`
	SHA       string `json:"sha"`
	Version   int    `json:"version"`
	VersionB  int    `json:"version_b"`
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	Signer    string `json:"signer"`
	Hash      string `json:"hash"`
	Signature string `json:"signature"`
}

type policyResponse struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`

	Unit    string                       `json:"unit,omitempty"`
	SHA256  string                       `json:"sha256,omitempty"`
	OK      bool                         `json:"ok,omitempty"`
	Created bool                         `json:"created,omitempty"`
	Policy  *cagepolicy.Policy           `json:"policy,omitempty"`
	List    []cagepolicy.ListEntry       `json:"list,omitempty"`
	History []cagepolicy.HistoryEntry    `json:"history,omitempty"`
	Acts    []cagepolicy.ActivationEntry `json:"activations,omitempty"`
	Diff    *cagepolicy.Diff             `json:"diff,omitempty"`
	Verify  *cagepolicy.VerifyReport     `json:"verify,omitempty"`
	Active  *cagepolicy.ActiveReport     `json:"active,omitempty"`

	// activation
	Prepared   *cagepolicy.Prepared    `json:"prepared,omitempty"`
	Activation *cagepolicy.Activation  `json:"activation,omitempty"`
	State      *cagepolicy.ActiveState `json:"state,omitempty"`
	GateStatus string                  `json:"gate_status,omitempty"`
	Blockers   []string                `json:"blockers,omitempty"`
	Notes      []string                `json:"notes,omitempty"`
	// Warning is set when an activation was RECORDED but something after the
	// append failed (head write): the operator must verify, not retry.
	Warning string `json:"warning,omitempty"`
}

// registerPolicyAPI wires policy.* on the root-only daemon socket. A store
// that cannot be opened leaves every method failing closed with the reason.
func registerPolicyAPI(server *localapi.Server, u *unitLearning, acquire func(context.Context) (func(), error), disabledReason string) {
	var svc *policyService
	var shadow *shadowService
	var openErr error
	if u != nil {
		machine := behaviorApprovalTarget()
		// P5: the REAL gate is the daemon's own shadow soak, attested with the
		// daemon's gate key. Any failure to build it leaves RefuseGate (fail
		// closed); there is no flag that swaps in anything else.
		var gate cagepolicy.GateVerifier = cagepolicy.RefuseGate{}
		var attest func(cagepolicy.GateReport) error
		var st *cagepolicy.Store
		lookup := func(unit, sha string, v int) (cagepolicy.Policy, error) {
			if st == nil {
				return cagepolicy.Policy{}, fmt.Errorf("policy store not open")
			}
			return st.Get(unit, sha, v)
		}
		activeOf := func(unit, sha string) *cagepolicy.Policy {
			if st == nil {
				return nil
			}
			if rep, err := st.Active(unit, sha); err == nil && rep.Policy != nil && rep.State == "active" {
				return rep.Policy
			}
			return nil
		}
		signer, serr := shadowSignerFn()
		var ssvc *shadowgate.Service
		if serr == nil && machine != "" {
			ssvc, serr = newShadowService(u, machine, signer, lookup, activeOf)
		}
		if serr != nil {
			slog.Warn("shadow gate unavailable: policy activation stays refused", "err", serr)
		} else if ssvc != nil {
			gate, attest = shadowGateFor(ssvc, signer, machine, nil)
		}
		var err error
		if attest == nil {
			// F16a: stored gate reports are only meaningful with the daemon
			// attestation check. Without it VerifyLog would accept them by
			// SHAPE alone, so the store is not opened at all (every policy.*
			// call, and therefore every cage arm, fails closed).
			err = fmt.Errorf("gate attestation key unavailable: the policy store is not opened without it (fail closed)")
		}
		if err == nil {
			st, err = cagepolicy.Open(cagepolicy.Config{
				// F7: the log head is pinned automatically in two places and
				// emitted to the journal/syslog on every change.
				PinMirror: filepath.Join(daemonStateDir, "policy-head.pin"),
				OnHead: func(seq uint64, hash string) {
					slog.Info("cage.policy.head", "seq", seq, "hash", hash)
				},
				Dir:            filepath.Join(u.dir, policySubdir),
				CandidatesRoot: filepath.Join(u.dir, reviewSubdir, "candidates"),
				MachineID:      machine,
				Trusted:        policyTrustedKeys,
				Gate:           gate,
				GateAttest:     attest,
			})
		}
		if err != nil {
			openErr = err
		} else {
			cagePolicyStore.Store(st)
			svc = &policyService{store: st, acquire: acquire, now: vclockNow}
			if ssvc != nil {
				ssvc.Resume()
				unitShadowSvc.Store(ssvc)
				shadow = &shadowService{svc: ssvc, pol: svc, acquire: acquire}
			}
		}
	}
	registerPolicyHandlers(server, svc, u != nil, disabledReason, openErr)
	registerShadowHandlers(server, shadow, u != nil, disabledReason, openErr)
}

// policyTrustedKeys is the trusted-keys.d key set restricted to file names
// that are valid signer ids: a key file whose name is not a valid id could
// never be named by a record, so it is skipped, loudly.
func policyTrustedKeys() map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for id, k := range loadBRPTrustRoot(behaviorTrustDir) {
		if !review.ValidSignerID(id) {
			slog.Warn("policy trust root: key file name is not a valid signer id; key ignored", "id", review.CleanText(id, 64))
			continue
		}
		out[id] = k
	}
	return out
}

func registerPolicyHandlers(server *localapi.Server, svc *policyService, unitLearningOn bool, disabledReason string, openErr error) {
	handle := func(method string, fn func(ctx context.Context, s *policyService, req *policyReq) (any, error)) {
		server.RegisterHandler("policy."+method, func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !unitLearningOn {
				return policyResponse{Enabled: false, Reason: disabledReason}, nil
			}
			if svc == nil {
				return nil, fmt.Errorf("policy unavailable (fail closed): %v", openErr)
			}
			if len(raw) > policyMaxReqBytes {
				return nil, fmt.Errorf("request larger than %d bytes", policyMaxReqBytes)
			}
			var req policyReq
			if len(raw) > 0 && string(raw) != "null" {
				if err := decodeBehaviorRequest(raw, &req); err != nil {
					return nil, err
				}
			}
			if len(req.Hash) > 64 || len(req.Signature) > 256 || len(req.Signer) > 64 || len(req.Reason) > cagepolicy.MaxReasonBytes || req.Version < 0 || req.VersionB < 0 || req.Version > 1<<20 || req.VersionB > 1<<20 {
				return nil, fmt.Errorf("request field out of bounds")
			}
			release, err := svc.acquire(ctx)
			if err != nil {
				return nil, err
			}
			defer release()
			return fn(ctx, svc, &req)
		})
	}
	handle("compile", func(_ context.Context, s *policyService, r *policyReq) (any, error) { return s.compile(r) })
	handle("show", func(_ context.Context, s *policyService, r *policyReq) (any, error) { return s.show(r) })
	handle("list", func(_ context.Context, s *policyService, r *policyReq) (any, error) { return s.list() })
	handle("history", func(_ context.Context, s *policyService, r *policyReq) (any, error) { return s.history(r) })
	handle("diff", func(_ context.Context, s *policyService, r *policyReq) (any, error) { return s.diff(r) })
	handle("verify", func(_ context.Context, s *policyService, r *policyReq) (any, error) { return s.verify(r) })
	handle("active", func(_ context.Context, s *policyService, r *policyReq) (any, error) { return s.active(r) })
	handle("activate.prepare", func(ctx context.Context, s *policyService, r *policyReq) (any, error) { return s.prepare(ctx, r) })
	handle("activate.commit", func(ctx context.Context, s *policyService, r *policyReq) (any, error) { return s.commit(ctx, r) })
}

// target resolves (unit, sha): the unit is normalised like the review API
// and an empty sha resolves to the unit's only binary.
func (s *policyService) target(req *policyReq, needSHA bool) (string, string, error) {
	unit, err := normalizeUnitArg(req.Unit, req.SHA)
	if err != nil {
		return "", "", err
	}
	sha := req.SHA
	if sha == "" && needSHA {
		if sha, err = s.store.ResolveSHA(unit); err != nil {
			return "", "", err
		}
	}
	return unit, sha, nil
}

func (s *policyService) compile(req *policyReq) (any, error) {
	unit, sha, err := s.target(req, true)
	if err != nil {
		return nil, err
	}
	p, created, err := s.store.Compile(unit, sha)
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, Created: created, Policy: &p, Notes: s.store.Notes()}, nil
}

func (s *policyService) show(req *policyReq) (any, error) {
	unit, sha, err := s.target(req, true)
	if err != nil {
		return nil, err
	}
	p, err := s.store.Get(unit, sha, req.Version)
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, Policy: &p}, nil
}

func (s *policyService) list() (any, error) {
	l, err := s.store.List()
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, OK: true, List: l, Notes: s.store.Notes()}, nil
}

func (s *policyService) history(req *policyReq) (any, error) {
	unit, sha, err := s.target(req, true)
	if err != nil {
		return nil, err
	}
	h, a, err := s.store.History(unit, sha)
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, History: h, Acts: a}, nil
}

func (s *policyService) diff(req *policyReq) (any, error) {
	unit, sha, err := s.target(req, true)
	if err != nil {
		return nil, err
	}
	d, err := s.store.Diff(unit, sha, req.Version, req.VersionB)
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, Diff: &d}, nil
}

func (s *policyService) verify(req *policyReq) (any, error) {
	unit, sha, err := s.target(req, true)
	if err != nil {
		return nil, err
	}
	v, err := s.store.Verify(unit, sha)
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, Unit: unit, SHA256: sha, OK: v.OK, Verify: &v}, nil
}

// active is the read API P6 will use: what is live, recomputed from the
// files and the signed activation log only. A log or policy that does not
// verify is an ERROR (fail closed), never "nothing active" (see the P6
// consumer contract at the top of this file).
func (s *policyService) active(req *policyReq) (any, error) {
	unit, sha := "", ""
	if req.Unit != "" {
		var err error
		if unit, sha, err = s.target(req, true); err != nil {
			return nil, err
		}
	}
	a, err := s.store.Active(unit, sha)
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, Active: &a}, nil
}

func (s *policyService) prepare(ctx context.Context, req *policyReq) (any, error) {
	unit, sha, err := s.target(req, true)
	if err != nil {
		return nil, err
	}
	pr, err := s.store.Prepare(ctx, cagepolicy.PrepareReq{Unit: unit, SHA: sha, Version: req.Version, Action: cagepolicy.Action(req.Action), Reason: req.Reason, Signer: req.Signer}, s.now())
	resp := policyResponse{Enabled: true, Unit: unit, SHA256: sha, Prepared: &pr, GateStatus: pr.GateStatus}
	var ge *cagepolicy.GateError
	if errors.As(err, &ge) {
		resp.Blockers = ge.Blockers
		resp.Prepared.Activation = cagepolicy.Activation{}
		return resp, nil // refused by the gate: nothing was prepared
	}
	if err != nil {
		return nil, err
	}
	resp.OK = true
	return resp, nil
}

func (s *policyService) commit(ctx context.Context, req *policyReq) (any, error) {
	a, st, err := s.store.Commit(ctx, req.Hash, req.Signature, req.Signer, s.now())
	if errors.Is(err, cagepolicy.ErrHeadWriteFailed) {
		// the record IS in the log and live: say so loudly, do not return a
		// bare error that reads as "nothing happened"
		return policyResponse{Enabled: true, Unit: a.Unit, SHA256: a.SHA256, OK: true, Activation: &a, State: &st,
			Warning: "RECORDED but the head write failed: run `xhelixctl policy verify --unit " + a.Unit + "`; do NOT retry (the head is healed on the next append or restart)"}, nil
	}
	if err != nil {
		return nil, err
	}
	return policyResponse{Enabled: true, Unit: a.Unit, SHA256: a.SHA256, OK: true, Activation: &a, State: &st}, nil
}
