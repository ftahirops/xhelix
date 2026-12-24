package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/brp"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/verify"
)

func blindPipeline(blind bool, emitted *[]model.Alert) *Pipeline {
	return &Pipeline{
		BRPMatcher:       brp.NewMatcher(nil),
		BRPRuntime:       brp.NewRuntime(brp.DefaultInvariants()),
		VerifyEngine:     verify.NewEngine(),
		AttributionBlind: blind,
		Emit:             func(a model.Alert) { *emitted = append(*emitted, a) },
	}
}

// fimWrite is what the file-integrity sensor reports: a protected-path write
// with NO actor (no PID, no comm).
func fimWrite(path string) model.Event {
	ev := model.NewEvent("fim", model.SeverityWarn)
	ev.Tags["create"] = "true"
	ev.Tags["path"] = path
	return ev
}

func count(alerts []model.Alert, rule string) int {
	n := 0
	for _, a := range alerts {
		if a.RuleID == rule {
			n++
		}
	}
	return n
}

// Reproduces the vps1 flood: with host-wide collection an unattributed write
// to a credential store is promoted to brp.hard_deny. This is the behaviour
// the scoped-mode cap below must NOT change for host-wide collection.
func TestUnattributedWritePromotesWhenHostWide(t *testing.T) {
	var got []model.Alert
	p := blindPipeline(false, &got)
	p.Handle(context.Background(), fimWrite("/root/.ssh/known_hosts"))
	if count(got, "brp.hard_deny") < 1 {
		t.Fatalf("host-wide: an unattributed credential-store write must still promote: %+v", got)
	}
}

// Scoped collection: the same event is a weak signal, once per path per hour.
func TestAttributionBlindCapsAndRateLimits(t *testing.T) {
	var got []model.Alert
	p := blindPipeline(true, &got)
	for i := 0; i < 500; i++ { // ssh rewriting known_hosts every few minutes
		p.Handle(context.Background(), fimWrite("/root/.ssh/known_hosts"))
	}
	if n := count(got, "brp.hard_deny"); n != 0 {
		t.Fatalf("scoped: %d hard_deny for an unattributed write; the missing actor is a scope artefact", n)
	}
	if n := count(got, "brp.verify_protected_path"); n != 1 {
		t.Fatalf("scoped: 500 identical writes produced %d weak signals, want exactly 1", n)
	}
	p.Handle(context.Background(), fimWrite("/root/.ssh/known_hosts.old"))
	p.Handle(context.Background(), fimWrite("/etc/shadow"))
	if n := count(got, "brp.verify_protected_path"); n != 3 {
		t.Fatalf("a different path must still be reported once each: got %d weak signals, want 3", n)
	}
}

// An event that DOES have an actor is untouched by the scope cap.
func TestAttributionBlindDoesNotAffectAttributedEvents(t *testing.T) {
	var got []model.Alert
	p := blindPipeline(true, &got)
	ev := fimWrite("/etc/shadow")
	ev.PID = 4100
	ev.Comm = "attacker"
	p.Handle(context.Background(), ev)
	if count(got, "brp.hard_deny")+count(got, "brp.verify_protected_path") < 1 {
		t.Fatalf("an attributed protected write must still alert in scoped mode: %+v", got)
	}
}

func TestBlindLimiterBoundedAndExpires(t *testing.T) {
	var l blindLimiter
	t0 := time.Unix(1_000_000, 0)
	if !l.allow("a", t0, time.Hour) || l.allow("a", t0.Add(time.Minute), time.Hour) {
		t.Fatal("first call must pass, repeat within the hour must not")
	}
	if !l.allow("a", t0.Add(61*time.Minute), time.Hour) {
		t.Fatal("must pass again after the interval")
	}
	for i := 0; i < 3*blindMaxPaths; i++ {
		l.allow(string(rune('a'+i%26))+time.Duration(i).String(), t0, time.Hour)
		if len(l.last) > blindMaxPaths {
			t.Fatalf("limiter grew to %d entries, cap %d", len(l.last), blindMaxPaths)
		}
	}
}
