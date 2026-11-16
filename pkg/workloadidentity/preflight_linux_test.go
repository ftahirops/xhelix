//go:build linux

package workloadidentity

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestIntentPreflightUsesAuthorityWithoutObservingOrApplying(t *testing.T) {
	r, _, key, _ := fixture(t)
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	before := r.Status()
	hash := stateHash(r.state)
	if err := r.ValidateIntent(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, r.Status()) || stateHash(r.state) != hash {
		t.Fatal("intent preflight mutated registry state or observation")
	}
	if _, err := r.Apply(s); err == nil {
		t.Fatal("preflight substituted for independent kernel observation")
	}
	if !reflect.DeepEqual(before, r.Status()) || stateHash(r.state) != hash {
		t.Fatal("failed observation-free Apply mutated registry")
	}
}
func TestIntentPreflightRejectsInvalidAuthorityAndLifecycle(t *testing.T) {
	for _, which := range []string{"tampered", "scope", "node", "boot", "cgroup", "expired", "shape", "oversize", "signature", "canceled", "closed", "stopping", "state", "observationloss", "uninitialized"} {
		t.Run(which, func(t *testing.T) {
			r, _, key, _ := fixture(t)
			s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
			ctx := context.Background()
			switch which {
			case "tampered":
				s.Manifest.Generation++
			case "scope":
				m := s.Manifest
				m.Scope.Tenant = "other"
				s = signed(t, key, m)
			case "node":
				m := s.Manifest
				m.NodeID = "other"
				s = signed(t, key, m)
			case "boot":
				m := s.Manifest
				m.BootID = "11234567-89ab-cdef-0123-456789abcdef"
				s = signed(t, key, m)
			case "cgroup":
				m := s.Manifest
				m.Processes[0].CgroupID = 100
				s = signed(t, key, m)
			case "expired":
				m := s.Manifest
				m.IssuedAt = time.Now().Add(-2 * time.Hour)
				m.ExpiresAt = time.Now().Add(-time.Hour)
				s = signed(t, key, m)
			case "shape":
				s.Manifest.Processes[0].StartBootNS = 0
			case "oversize":
				s.Manifest.Processes = make([]ProcessRef, 257)
			case "signature":
				s.Signature = strings.Repeat("a", 1000)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "closed":
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			case "stopping":
				r.nativeStopping.Store(true)
			case "state":
				r.mu.Lock()
				r.stateErr = errors.New("fixture damaged state")
				r.mu.Unlock()
			case "observationloss":
				r.mu.Lock()
				r.nativeObservationLoss = true
				r.mu.Unlock()
			case "uninitialized":
				r.nativeHealth.Store(nil)
			}
			before := r.Status()
			if err := r.ValidateIntent(ctx, s); err == nil {
				t.Fatal("invalid intent or unavailable registry accepted")
			}
			if !reflect.DeepEqual(before, r.Status()) {
				t.Fatal("rejected preflight mutated registry")
			}
		})
	}
}
func TestIntentPreflightQueuedWaitHonorsContext(t *testing.T) {
	r, _, key, _ := fixture(t)
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	r.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- r.ValidateIntent(ctx, s) }()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			r.mu.Unlock()
			t.Fatalf("unexpected queued error: %v", err)
		}
	case <-time.After(time.Second):
		r.mu.Unlock()
		t.Fatal("queued intent verification ignored deadline")
	}
	r.mu.Unlock()
	if err := r.ValidateIntent(context.Background(), s); err != nil {
		t.Fatalf("timed-out preflight poisoned later verification: %v", err)
	}
	var absent *Registry
	if err := absent.ValidateIntent(context.Background(), s); err == nil {
		t.Fatal("nil registry accepted")
	}
	if err := r.ValidateIntent(nil, s); err == nil {
		t.Fatal("nil context accepted")
	}
}
