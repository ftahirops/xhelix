//go:build linux

package nativecontrol

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestAdmissionBudgetAndPanicCleanup(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	active := make([]*pending, 0, maxActive)
	defer func() {
		for _, p := range active {
			select {
			case <-p.resume:
			default:
				close(p.resume)
			}
		}
	}()
	for i := 0; i < maxActive; i++ {
		active = append(active, f.begin(t))
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("active release budget exceeded")
	}
	if f.s.Status().Active != maxActive {
		t.Fatal("admission accounting incorrect")
	}
	for _, p := range active {
		p.finish(t, false)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("missing callback panic")
			}
		}()
		_ = f.s.WithAuthority(context.Background(), f.subject, f.want, func(context.Context) error { panic("fixture") })
	}()
	if f.s.Status().Active != 0 || !f.allowed(t, f.subject, f.want) {
		t.Fatal("panic or budget leaked authority")
	}
}

func TestRetainedHoldSaturationCancelsWithoutEviction(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	p := f.begin(t)
	defer func() {
		select {
		case <-p.resume:
		default:
			close(p.resume)
		}
	}()
	// Seed retained history for an unrelated app at the documented limit.
	// Exercise the real admission and mutation paths at saturation, without
	// performing 1,024 unrelated filesystem syncs in this regression.
	f.s.mu.Lock()
	next := cloneState(f.s.state)
	now := time.Now().UTC()
	for i := 0; i < maxHolds; i++ {
		next.Holds = append(next.Holds, Hold{ID: fmt.Sprintf("%032x", i+1), Scope: Scope{Kind: "application", Subject: Subject{Organization: "other", Tenant: "other", Application: "other"}}, Actor: "detector", Reason: "retained history", EvidenceID: fmt.Sprintf("history-%d", i), OpenedAt: now})
	}
	err := f.s.commitLocked(next)
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.OpenHold(Scope{Kind: "host"}, "detector", "new incident", "new-evidence"); err == nil {
		t.Fatal("full restriction history accepted")
	}
	if p.ctx.Err() == nil {
		t.Fatal("saturation left release active")
	}
	p.finish(t, true)
	status := f.s.Status()
	if status.Holds != maxHolds || status.Error == "" {
		t.Fatal("restriction history evicted or failure hidden")
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("saturated failed store admitted")
	}
}

func TestSnapshotCannotMutateAuthorityAndNestedCallsDoNotDeadlock(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	state, err := f.s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	delete(state.Owners, f.want.Resource)
	if !f.allowed(t, f.subject, f.want) {
		t.Fatal("snapshot mutated live authority")
	}
	done := make(chan error, 1)
	go func() {
		done <- f.s.WithAuthority(context.Background(), f.subject, f.want, func(ctx context.Context) error {
			return f.s.WithAuthority(ctx, f.subject, f.want, func(inner context.Context) error { return inner.Err() })
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nested authority context deadlocked")
	}
}
