//go:build linux

package secretrelease

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// Used by the existing real Unix-packet/SCM_CREDENTIALS child fixture. Its task
// source remains synthetic; these checks do not claim live BPF qualification.
type nativeAuditWireProbe struct {
	t        *testing.T
	control  *baseline.Scorer
	subject  *baseline.Subject
	registry *workloadidentity.Registry
	intent   workloadidentity.SignedManifest
	mu       sync.Mutex
	emitted  []model.Alert
	writers  sync.WaitGroup
}

func newNativeAuditWireProbe(t *testing.T, scope workloadidentity.Scope, registry *workloadidentity.Registry, intent workloadidentity.SignedManifest) *nativeAuditWireProbe {
	p := &nativeAuditWireProbe{t: t, control: baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir()}), subject: &baseline.Subject{Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application}, registry: registry, intent: intent}
	t.Cleanup(p.writers.Wait)
	return p
}
func (p *nativeAuditWireProbe) guard(inner Gate) Gate {
	return gateFunc(func(ctx context.Context, id workloadidentity.ObservedProcess, g Grant, action func(context.Context) error) error {
		return p.control.WithIncidentAdmission(ctx, p.subject, func(admitted context.Context) error { return inner.WithAllowedRelease(admitted, id, g, action) })
	})
}
func (p *nativeAuditWireProbe) emit(a model.Alert) {
	// These are actual mutation/custody locks, not a second reader which could
	// accidentally succeed while the release still holds a registry read lock.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := p.control.WithIncidentAdmission(ctx, p.subject, func(context.Context) error { return nil }); err != nil {
		p.t.Error("actual socket emitter reentered while scorer/crosswriter custody remained held", err)
	}
	done := make(chan struct{})
	p.writers.Add(1)
	go func() { defer p.writers.Done(); _, _ = p.registry.Apply(p.intent); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		p.t.Error("actual socket emitter ran while registry release read lock remained held")
	}
	p.mu.Lock()
	p.emitted = append(p.emitted, a)
	p.mu.Unlock()
}
func (p *nativeAuditWireProbe) verify(mode string, rows []alert.DurableRecord, stats SocketStats, ref workloadidentity.ProcessRef, uid uint32, scope workloadidentity.Scope) {
	p.t.Helper()
	p.writers.Wait()
	p.mu.Lock()
	emitted := append([]model.Alert(nil), p.emitted...)
	p.mu.Unlock()
	terminals := map[string]model.Alert{}
	for _, row := range rows {
		var a model.Alert
		if err := json.Unmarshal(row.Alert, &a); err != nil {
			p.t.Fatal(err)
		}
		if strings.HasPrefix(a.RuleID, "native.secret.") {
			terminals[row.ID] = a
		}
	}
	if len(terminals) != int(stats.Connections) || len(emitted) != len(terminals) {
		p.t.Fatalf("accepted wire requests lost or duplicated terminal evidence: persisted=%d emitted=%d accepted=%d", len(terminals), len(emitted), stats.Connections)
	}
	for _, live := range emitted {
		stored, ok := terminals[live.Event.Tags["durable_alert_id"]]
		if !ok {
			p.t.Fatal("emitted outcome preceded durable acceptance")
		}
		raw, _ := json.Marshal(stored.Event.Raw)
		var r NativeAuditRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			p.t.Fatal(err)
		}
		if r.ApplicationReceipt != "unknown" || stored.Event.Tags["learning_exclusion"] == "" || stored.Event.Tags["learnable"] != "false" {
			p.t.Fatal("wire audit promoted receipt/learning evidence", r)
		}
		if strings.Contains(string(raw), "fixture-sensitive-value") || strings.Contains(string(raw), "ciphertext") || strings.Contains(string(raw), "signature") {
			p.t.Fatal("wire terminal record leaked packet/capability data")
		}
		known := mode == "success" || mode == "wrong-purpose" || mode == "post-write-error" || mode == "panic-after-write" || mode == "panic-before-write" || mode == "replay" || mode == "probe-only" || mode == "source-during-gate" || mode == "audit-emitter-panic"
		if known {
			if r.Actor.PID != ref.PID || r.Actor.UID != uid || r.Actor.Process == nil || *r.Actor.Process != ref || r.Actor.Scope == nil || *r.Actor.Scope != scope || r.Actor.Source != "kernel_identity_and_signed_intent_at_request" {
				p.t.Fatalf("real wire actor did not retain independently joined scope: %+v", r.Actor)
			}
			if live.Event.KernelIdentity == nil || !live.Event.KernelIdentity.Observed || live.Event.Workload == nil || !live.Event.Workload.Authenticated {
				p.t.Fatal("live wire actor lost trusted internal qualification")
			}
		}
		switch mode {
		case "success", "probe-only", "audit-emitter-panic":
			if r.Outcome != "packet_written" || r.Effect != "packet_written" || !r.AuthorizationAccepted || r.AuthorizationID == "" {
				p.t.Fatal("success wire terminal mislabeled", r)
			}
		case "wrong-purpose":
			if r.Code != NativeAuditPolicyDenied || r.Outcome != "denied" || r.Effect != "not_attempted" || r.AuthorizationAccepted || r.RequestReference != "untrusted_request_assertion" || live.Class != 1 {
				p.t.Fatal("wrong-purpose wire policy denial lost trust/effect boundary", r)
			}
		case "post-write-error", "panic-after-write":
			if r.Outcome != "post_write_failure" || r.Effect != "packet_written" || !r.AuthorizationAccepted || live.Class != 2 {
				p.t.Fatal("completed wire exposure relabeled denial/security attack", r)
			}
		case "source-during-gate":
			if r.Outcome != "operational_failure" || r.Effect != "not_attempted" || !r.AuthorizationAccepted || live.Class != 2 {
				p.t.Fatal("operational source failure mislabeled policy denial", r)
			}
		}
	}
}
