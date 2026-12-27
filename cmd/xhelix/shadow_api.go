package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/daemon/lifecycle"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/shadowgate"
	"github.com/xhelix/xhelix/sensors"
)

// Phase P5: the 7-day shadow gate.
//
// OWNER DECISION: userspace shadow evaluation. The daemon evaluates each live
// event of a unit against the COMPILED policy version in userspace and counts
// what it WOULD block. There is NO kernel change and NO enforcement; this is
// observation. `policy activate` can pass the gate ONLY with a passing report
// that THIS daemon computed from its own shadow record and attested with its
// Ed25519 attestation key (pkg/shadowgate). Anything missing (no shadow, no
// key, an unreadable record) is a refusal, exactly like cagepolicy.RefuseGate.
//
// shadow.start / shadow.stop need no operator signature (they only observe)
// but are appended to the record's hash-chained audit log. All methods are on
// the root-only daemon socket, strict JSON, bounded, behind the shared limiter.

const (
	shadowSubdir      = "shadow"
	shadowAttestKey   = "shadow-gate-attest.key"
	shadowMaxReqBytes = 8 << 10
	shadowTickEvery   = 15 * time.Second
)

// unitShadowSvc is the live service the pipeline's event path reads; the
// pipeline is built before the policy API is registered, so it is handed over
// through this pointer (same pattern as unitLearningAgg).
var unitShadowSvc atomic.Pointer[shadowgate.Service]

// shadowLossSource samples the cumulative sensor loss counters; set by
// registerShadowRuntime before the first tick.
var shadowLossSource atomic.Pointer[func() (shadowgate.Loss, error)]

// unitShadowSink returns the pipeline sink, or a true nil interface when the
// shadow gate is not running (a typed nil would defeat the pipeline's check).
func unitShadowSink() pipeline.UnitShadowSink {
	if s := unitShadowSvc.Load(); s != nil {
		return s
	}
	return nil
}

// shadowLoss sums the cumulative loss counters of the kernel-telemetry
// sensors. Unhealthy counts sensors with attached kernel programs that are
// unhealthy or whose kernel loss is unknowable: a window cannot be complete
// when loss cannot be measured. attrLoss is pipeline attribution loss.
func shadowLoss(members []sensors.Sensor, attrLoss func() uint64) shadowgate.Loss {
	var l shadowgate.Loss
	for _, m := range members {
		h := m.Health()
		l.KernelHigh += h.DropKernelHigh
		l.KernelLow += h.DropKernelLow
		l.ConsumerHigh += h.DropConsumerHigh
		l.ConsumerLow += h.DropConsumerLow
		l.ForkRateLimited += h.DropForkRateLimited
		l.Decode += h.DropDecode
		l.Ringbuf += h.DropRingbuf
		l.HighTotal += h.HighPriorityDropsTotal
		l.ArgvUnavailable += h.SpawnArgvUnavailable
		if h.Flood != nil {
			l.FloodAlarms += h.Flood.Alarms
		}
		if h.AttachedPrograms > 0 && (!h.Healthy || !h.KernelLossKnown) {
			l.Unhealthy++
		}
		// F4: a kernel program that was skipped at attach time is partial
		// coverage; the aggregate drop total catches loss no itemised
		// counter explains. Only kernel-telemetry sensors feed them.
		if h.AttachedPrograms > 0 || h.SkippedPrograms > 0 {
			l.Skipped += uint64(h.SkippedPrograms)
			l.DropAggregate += h.DropCount
		}
	}
	if attrLoss != nil {
		l.AttrLoss = attrLoss()
	}
	return l
}

// registerShadowRuntime is the ONE wiring call in run.go: it hands the loss
// source to the shadow service and runs its ticker.
func registerShadowRuntime(background *lifecycle.Group, members []sensors.Sensor, u *unitLearning) {
	if u == nil {
		return
	}
	src := func() (shadowgate.Loss, error) {
		return shadowLoss(members, func() uint64 { return u.agg.Stats().UnitAttributionLoss }), nil
	}
	shadowLossSource.Store(&src)
	background.Go("shadow-gate", func(ctx context.Context) {
		t := time.NewTicker(vclockTickInterval(shadowTickEvery))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if s := unitShadowSvc.Load(); s != nil {
					s.Tick()
				}
			}
		}
	})
}

// shadowSignerFn is how registerPolicyAPI obtains the attestation key. It is a
// variable ONLY so tests (which call registerUnitLearningAPI with real unit
// learning) never create a key under the host state directory.
var shadowSignerFn = shadowAttestSigner

// shadowAttestSigner loads (or creates, 0600) the daemon's shadow-gate
// attestation key. It is a SEPARATE key from the forensics chain key and the
// UI key: it can attest gate reports and nothing else.
func shadowAttestSigner() (cagepolicy.KeySigner, error) {
	priv, err := loadOrCreateAttestKey(filepath.Join(daemonStateDir, shadowAttestKey))
	if err != nil {
		return cagepolicy.KeySigner{}, err
	}
	return cagepolicy.KeySigner{Priv: priv}, nil
}

// newShadowService builds the real shadow gate for the policy store. policy
// and active are late-bound to the store (opened afterwards).
func newShadowService(u *unitLearning, machine string, signer cagepolicy.GateSigner,
	policy func(unit, sha string, v int) (cagepolicy.Policy, error), active func(unit, sha string) *cagepolicy.Policy) (*shadowgate.Service, error) {
	loss := func() (shadowgate.Loss, error) {
		if f := shadowLossSource.Load(); f != nil {
			return (*f)()
		}
		return shadowgate.Loss{}, fmt.Errorf("sensor loss counters are not available yet")
	}
	return shadowgate.New(shadowgate.Config{Dir: filepath.Join(u.dir, shadowSubdir), MachineID: machine, Clock: vclockShadowClock(), Loss: loss, Signer: signer,
		Policy: policy, Active: active, WorkloadResolver: cageWorkloadResolver(slog.Default()), StrayWorkload: cageStrayResolver(slog.Default()),
		WorkloadRegistered: cageWorkloadRegistered(slog.Default()), Log: slog.Default(),
		Names: shadowNameSource()}) // nil unless cage.dns_refresh: named entries then HOLD the gate
}

type shadowService struct {
	svc     *shadowgate.Service
	pol     *policyService
	acquire func(context.Context) (func(), error)
}

type shadowReq struct {
	Unit    string `json:"unit"`
	SHA     string `json:"sha"`
	Version int    `json:"version"`
	Reason  string `json:"reason"`
}

type shadowResponse struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`

	Unit        string              `json:"unit,omitempty"`
	SHA256      string              `json:"sha256,omitempty"`
	OK          bool                `json:"ok,omitempty"`
	Created     bool                `json:"created,omitempty"`
	Record      *shadowgate.Record  `json:"record,omitempty"`
	Status      *shadowgate.Status  `json:"status,omitempty"`
	Active      []shadowgate.Record `json:"active,omitempty"`
	AttestKeyID string              `json:"attest_key_id,omitempty"`
	AttestPub   string              `json:"attest_pub,omitempty"`
	Notes       []string            `json:"notes,omitempty"`
}

func registerShadowHandlers(server *localapi.Server, svc *shadowService, unitLearningOn bool, disabledReason string, openErr error) {
	handle := func(method string, fn func(s *shadowService, req *shadowReq) (any, error)) {
		server.RegisterHandler("shadow."+method, func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !unitLearningOn {
				return shadowResponse{Enabled: false, Reason: disabledReason}, nil
			}
			if svc == nil || svc.svc == nil {
				return nil, fmt.Errorf("shadow gate unavailable (fail closed): %v", openErr)
			}
			if len(raw) > shadowMaxReqBytes {
				return nil, fmt.Errorf("request larger than %d bytes", shadowMaxReqBytes)
			}
			var req shadowReq
			if len(raw) > 0 && string(raw) != "null" {
				if err := decodeBehaviorRequest(raw, &req); err != nil {
					return nil, err
				}
			}
			if req.Version < 0 || req.Version > 1<<20 || len(req.Reason) > 256 || len(req.Unit) > 300 || len(req.SHA) > 64 {
				return nil, fmt.Errorf("request field out of bounds")
			}
			release, err := svc.acquire(ctx)
			if err != nil {
				return nil, err
			}
			defer release()
			return fn(svc, &req)
		})
	}
	handle("start", func(s *shadowService, r *shadowReq) (any, error) { return s.start(r) })
	handle("status", func(s *shadowService, r *shadowReq) (any, error) { return s.status(r, false) })
	handle("report", func(s *shadowService, r *shadowReq) (any, error) { return s.status(r, true) })
	handle("stop", func(s *shadowService, r *shadowReq) (any, error) { return s.stop(r) })
}

func (s *shadowService) target(r *shadowReq) (string, string, error) {
	return s.pol.target(&policyReq{Unit: r.Unit, SHA: r.SHA}, true)
}

func (s *shadowService) start(r *shadowReq) (any, error) {
	unit, sha, err := s.target(r)
	if err != nil {
		return nil, err
	}
	if r.Version < 1 {
		return nil, fmt.Errorf("shadow start needs a policy version (vN)")
	}
	rec, created, err := s.svc.Start(unit, sha, r.Version)
	if err != nil {
		return nil, err
	}
	return shadowResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, Created: created, Record: &rec,
		Notes: []string{"observation only: nothing is blocked or enforced; the first window is partial, so the soak counts from the next full hour"}}, nil
}

func (s *shadowService) status(r *shadowReq, attest bool) (any, error) {
	if r.Unit == "" {
		return shadowResponse{Enabled: true, OK: true, Active: s.svc.ActiveRecords()}, nil
	}
	unit, sha, err := s.target(r)
	if err != nil {
		return nil, err
	}
	st, err := s.svc.Status(unit, sha, r.Version, attest)
	if err != nil {
		return nil, err
	}
	resp := shadowResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, Status: &st}
	if st.Attested != nil && st.Attested.Attest != nil {
		resp.AttestKeyID, resp.AttestPub = st.Attested.Attest.KeyID, st.Attested.Attest.Pub
	}
	return resp, nil
}

func (s *shadowService) stop(r *shadowReq) (any, error) {
	unit, sha, err := s.target(r)
	if err != nil {
		return nil, err
	}
	rec, err := s.svc.Stop(unit, sha, "operator: "+review.CleanText(r.Reason, 100))
	if err != nil {
		return nil, err
	}
	return shadowResponse{Enabled: true, Unit: unit, SHA256: sha, OK: true, Record: &rec}, nil
}

// shadowGateFor returns the production gate and the attestation check for
// the policy store, or RefuseGate (fail closed) when the shadow service
// cannot be built.
func shadowGateFor(svc *shadowgate.Service, signer cagepolicy.GateSigner, machine string, err error) (cagepolicy.GateVerifier, func(cagepolicy.GateReport) error) {
	if err != nil || svc == nil || signer == nil {
		return cagepolicy.RefuseGate{}, nil
	}
	pub := signer.Public()
	return svc, cagepolicy.GateAttestVerifier(ed25519.PublicKey(pub), machine)
}
