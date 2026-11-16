//go:build linux

package secretrelease

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func nativeAuditTestServer(t *testing.T, emit func(model.Alert)) (*SocketServer, *fixture) {
	t.Helper()
	f := newFixture(t)
	requestCtx, requestCancel := context.WithCancel(context.Background())
	auditCtx, auditCancel := context.WithCancel(context.Background())
	t.Cleanup(requestCancel)
	t.Cleanup(auditCancel)
	return &SocketServer{engine: f.engine, cfg: SocketConfig{Emit: emit}, ctx: requestCtx, cancel: requestCancel, auditCtx: auditCtx, auditCancel: auditCancel}, f
}
func nativeTerminalRecords(t *testing.T, f *fixture) []NativeAuditRecord {
	t.Helper()
	rows, err := f.journal.Recent(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	out := []NativeAuditRecord{}
	for _, r := range rows {
		var a model.Alert
		if err = json.Unmarshal(r.Alert, &a); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(a.RuleID, "native.secret.") {
			continue
		}
		raw, _ := json.Marshal(a.Event.Raw)
		var report NativeAuditRecord
		if err = json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		out = append(out, report)
	}
	return out
}
func TestNativeAuditSafeActorNeverBorrowsRequestedVictimScope(t *testing.T) {
	var emitted model.Alert
	s, f := nativeAuditTestServer(t, func(a model.Alert) { emitted = a })
	c := newNativeAudit(runtimecontext.Credentials{PID: f.id.Observation.PID, UID: f.id.Observation.UID}, f.cfg.BootID)
	bad := f.signed
	bad.Grant.Binding.Scope.Application = "claimed-victim-app"
	bad.Grant.Binding.SecretID = "untrusted-secret-value-never-log"
	bad.Grant.Binding.Purpose = "untrusted-purpose-never-log"
	c.requested(bad)
	ctx := context.WithValue(context.Background(), nativeAuditContextKey{}, c)
	captureNativeAuditActor(ctx, f.id)
	setNativeAuditDecision(ctx, NativeAuditSignatureDenied)
	s.finishNativeAudit(c)
	records := nativeTerminalRecords(t, f)
	if len(records) != 1 {
		t.Fatal("terminal audit missing")
	}
	r := records[0]
	if r.Actor.Scope == nil || r.Actor.Scope.Application != f.id.Workload.Application || r.Actor.Scope.Tenant != f.id.Workload.Tenant || r.Actor.Source != "kernel_identity_and_signed_intent_at_request" {
		t.Fatal("request assertion laundered actor scope", r.Actor)
	}
	if r.AuthorizationAccepted || r.AuthorizationID != "" || r.RequestReference != "untrusted_request_assertion" || r.Outcome != "denied" || r.Effect != "not_attempted" || r.ApplicationReceipt != "unknown" {
		t.Fatal("invalid signature became authority/effect", r)
	}
	raw, _ := json.Marshal(emitted)
	for _, forbidden := range []string{"claimed-victim-app", "untrusted-secret-value-never-log", "untrusted-purpose-never-log", f.signed.Signature, string(f.key), "fixture-sensitive-value", "ciphertext"} {
		if forbidden != "" && strings.Contains(string(raw), forbidden) {
			t.Fatalf("unsafe data entered terminal projection: %q", forbidden)
		}
	}
	if emitted.Class != 1 || emitted.Event.Tags["learning_exclusion"] == "" || emitted.Event.Tags["learnable"] != "false" || emitted.Action != "log" {
		t.Fatal("denial became suppressible/learnable/automatic remediation", emitted)
	}
	if emitted.Event.Workload == nil || !emitted.Event.Workload.Authenticated || emitted.Event.KernelIdentity == nil || !emitted.Event.KernelIdentity.Observed {
		t.Fatal("live independently joined actor snapshot lost")
	}
}
func TestNativeAuditDistinctAuthorizationAndTransportEffects(t *testing.T) {
	for _, mode := range []string{"policy-denied", "operation-failed", "written", "post-write-error", "write-panic"} {
		t.Run(mode, func(t *testing.T) {
			s, f := nativeAuditTestServer(t, nil)
			c := newNativeAudit(runtimecontext.Credentials{PID: 1234, UID: 1000}, f.cfg.BootID)
			c.requested(f.signed)
			ctx := context.WithValue(context.Background(), nativeAuditContextKey{}, c)
			switch mode {
			case "policy-denied":
				setNativeAuditDecision(ctx, NativeAuditPolicyDenied)
			case "operation-failed":
				markNativeAuditAuthorization(ctx)
				c.failure(NativeAuditOperationalFailure)
			case "written":
				markNativeAuditAuthorization(ctx)
				markNativeAuditWriteAttempt(ctx)
				c.writeResult(true, false)
			case "post-write-error":
				markNativeAuditAuthorization(ctx)
				markNativeAuditWriteAttempt(ctx)
				c.writeResult(true, false)
				c.failure(NativeAuditOperationalFailure)
			case "write-panic":
				markNativeAuditAuthorization(ctx)
				markNativeAuditWriteAttempt(ctx)
				c.failure(NativeAuditPanic)
			}
			s.finishNativeAudit(c)
			records := nativeTerminalRecords(t, f)
			if len(records) != 1 {
				t.Fatal(records)
			}
			r := records[0]
			if r.ApplicationReceipt != "unknown" {
				t.Fatal("kernel transport promoted to app receipt")
			}
			switch mode {
			case "policy-denied":
				if r.Outcome != "denied" || r.AuthorizationAccepted {
					t.Fatal(r)
				}
			case "operation-failed":
				if r.Outcome != "operational_failure" || !r.AuthorizationAccepted || r.Effect != "not_attempted" {
					t.Fatal(r)
				}
			case "written":
				if r.Outcome != "packet_written" || r.Effect != "packet_written" || r.AuthorizationID != ID(f.signed) {
					t.Fatal(r)
				}
			case "post-write-error":
				if r.Outcome != "post_write_failure" || r.Effect != "packet_written" {
					t.Fatal("completed packet rewritten as denial", r)
				}
			case "write-panic":
				if r.Outcome != "write_uncertain" || r.Effect != "write_unconfirmed" {
					t.Fatal("panic during attempt rewritten as denial", r)
				}
			}
		})
	}
}
func TestNativeAuditEmitterReentersIncidentControlAfterGuardUnwinds(t *testing.T) {
	control := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir()})
	subject := &baseline.Subject{Organization: "org", Tenant: "tenant", Application: "shop"}
	called := false
	s, f := nativeAuditTestServer(t, func(a model.Alert) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if err := control.WithIncidentAdmission(ctx, subject, func(context.Context) error { called = true; return nil }); err != nil {
			t.Error("emitter called under admission/scorer locks", err)
		}
	})
	c := newNativeAudit(runtimecontext.Credentials{PID: 1234, UID: 1000}, f.cfg.BootID)
	c.requested(f.signed)
	ctx := context.WithValue(context.Background(), nativeAuditContextKey{}, c)
	f.engine.gate = gateFunc(func(admitted context.Context, _ workloadidentity.ObservedProcess, _ Grant, action func(context.Context) error) error {
		return control.WithIncidentAdmission(admitted, subject, action)
	})
	err := f.engine.releaseObserved(ctx, f.id, f.signed, f.sf, func(delivered context.Context, _ []byte) error {
		markNativeAuditWriteAttempt(delivered)
		c.writeResult(true, false)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.finishNativeAudit(c)
	if !called {
		t.Fatal("durably accepted terminal evidence never emitted")
	}
	if len(nativeTerminalRecords(t, f)) != 1 {
		t.Fatal("missing durable terminal evidence")
	}
}
func TestNativeAuditLossAndEmitterPanicRestrictFutureRelease(t *testing.T) {
	for _, mode := range []string{"persistence", "emitter-panic"} {
		t.Run(mode, func(t *testing.T) {
			emit := func(model.Alert) {}
			if mode == "emitter-panic" {
				emit = func(model.Alert) { panic("private-error-never-serialize") }
			}
			s, f := nativeAuditTestServer(t, emit)
			if mode == "persistence" {
				f.journal.Close()
			}
			c := newNativeAudit(runtimecontext.Credentials{PID: 1234, UID: 1000}, f.cfg.BootID)
			c.failure(NativeAuditPolicyDenied)
			s.finishNativeAudit(c)
			if s.CheckAudit(context.Background()) == nil || s.auditFailures.Load() != 1 {
				t.Fatal("known terminal loss remained healthy")
			}
			select {
			case <-s.ctx.Done():
			default:
				t.Fatal("audit failure waited for periodic health poll")
			}
			if mode == "emitter-panic" {
				records := nativeTerminalRecords(t, f)
				if len(records) != 1 {
					t.Fatal("emitter panic lost committed evidence")
				}
				raw, _ := json.Marshal(records)
				if strings.Contains(string(raw), "private-error-never-serialize") {
					t.Fatal("panic payload leaked")
				}
			}
		})
	}
}
func TestNativeAuditTerminalDrainSurvivesExpiredRequest(t *testing.T) {
	s, f := nativeAuditTestServer(t, nil)
	request, cancel := context.WithCancel(s.ctx)
	cancel()
	if !errors.Is(request.Err(), context.Canceled) {
		t.Fatal("fixture")
	}
	c := newNativeAudit(runtimecontext.Credentials{PID: 1234, UID: 1000}, f.cfg.BootID)
	c.failure(NativeAuditOperationalFailure)
	s.finishNativeAudit(c)
	if len(nativeTerminalRecords(t, f)) != 1 || s.CheckAudit(context.Background()) != nil {
		t.Fatal("expired request prevented owned terminal drain")
	}
}
