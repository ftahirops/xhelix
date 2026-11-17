//go:build linux

package workloadidentity

import (
	"context"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Real protected registry/ledger transactions, with explicitly synthetic kernel
// events. The native provider must still prove actual pidfd/origin boundaries.
func observedReplicaFixture(t *testing.T, phaseThree bool) (*replicaStoreFixture, *Registry, *uint64) {
	t.Helper()
	f := newReplicaStoreFixtureState(t, false, true)
	r, _, mode := migrationLegacyRegistry(t, f, nil, phaseThree)
	if !phaseThree {
		r.mu.Lock()
		f.store.mu.Lock()
		proof, err := r.replicaMigrationProofLocked(context.Background(), mode, f.store)
		if err == nil {
			_, err = f.store.applyMigrationLocked(proof)
		}
		f.store.mu.Unlock()
		r.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	clock := uint64(100 * time.Second)
	r.bootNow = func() (uint64, error) { return clock, nil }
	if err := r.AttachReplicaLedger(context.Background(), f.store); err != nil {
		t.Fatal(err)
	}
	return f, r, &clock
}

func observeReplicaTestEvent(r *Registry, b SignedLifetimeBindingV2, at uint64) {
	p := b.Payload
	e := event(p.Process.PID, p.Process.StartBootNS, p.Process.CgroupID, at)
	e.UID = p.UID
	e.KernelIdentity.BootID = p.Target.BootID
	r.ObserveAndEnrich(&e)
}

func TestReplicaBehaviorAttributionRequiresJoinedFreshKernelEvent(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, true)
	binding := f.bind(1)
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	*clock++
	p := binding.Payload
	e := event(p.Process.PID, p.Process.StartBootNS, p.Process.CgroupID, *clock)
	e.Time = time.Now().UTC()
	e.UID = p.UID
	e.KernelIdentity.BootID = p.Target.BootID
	e.Tags["request_id"] = "untrusted-request-label"
	e.Tags["module_id"] = "untrusted-module-label"
	e.Tags["replica_binding_id"] = "forged"
	e.Tags["replica_role_epoch"] = "999"
	r.ObserveAndEnrichBehavior(context.Background(), &e)

	assessment := model.AssessAttribution(e)
	if e.Workload == nil || !assessment.Learnable || assessment.CheckLearning() != nil {
		t.Fatalf("joined native replica process not attributed: status=%v assessment=%+v", e.Tags, assessment)
	}
	proof := e.Workload.NativeReplica
	if proof == nil || proof.BindingID != p.BindingID || proof.RoleEpoch != p.RoleEpoch || proof.ProcessStartBootNS != p.Process.StartBootNS || proof.ValidatedAtBootNS < proof.EventBootNS {
		t.Fatalf("native replica proof did not bind the observed lifetime: %+v", proof)
	}
	if e.Tags["app_identity_source"] != "native_replica_intent" || e.Tags["workload_identity_status"] != "authenticated_replica_process" || e.Tags["workload_manifest_hash"] != "" {
		t.Fatalf("replica intent was mislabeled as legacy manifest or left unverified: %v", e.Tags)
	}
	if e.Tags["request_context_verified"] != "" || e.Execution != nil {
		t.Fatal("kernel replica binding inferred request context")
	}
}

func TestRuntimeReportJoinsExactFreshReplicaObservation(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, true)
	binding := f.bind(1)
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	*clock++
	observeReplicaTestEvent(r, binding, *clock)
	process := binding.Payload.Process
	*clock++
	called := false
	err := r.WithObservedReplicaRuntimeReport(context.Background(), binding.Payload.Target.BootID, process.PID, binding.Payload.UID, process, *clock, func(ctx context.Context, observed ObservedReplicaProcess) error {
		called = true
		if observed.Binding.Payload.BindingID != binding.Payload.BindingID || observed.Observation.ProcessRef != process {
			t.Fatal("runtime report resolved to a different native lifetime")
		}
		return ctx.Err()
	})
	if err != nil || !called {
		t.Fatalf("fresh runtime report did not join native observation: called=%v err=%v", called, err)
	}
	for name, mutate := range map[string]func(*ProcessRef, *uint64){
		"wrong process birth":                func(p *ProcessRef, _ *uint64) { p.StartBootNS++ },
		"wrong cgroup":                       func(p *ProcessRef, _ *uint64) { p.CgroupID++ },
		"report predates kernel observation": func(_ *ProcessRef, at *uint64) { *at = *clock - 2 },
		"report from future":                 func(_ *ProcessRef, at *uint64) { *at = *clock + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			claim, at := process, *clock
			mutate(&claim, &at)
			if err := r.WithObservedReplicaRuntimeReport(context.Background(), binding.Payload.Target.BootID, process.PID, binding.Payload.UID, claim, at, func(context.Context, ObservedReplicaProcess) error {
				t.Fatal("invalid runtime process report admitted")
				return nil
			}); err == nil {
				t.Fatal("invalid runtime process report accepted")
			}
		})
	}
}

func TestObservedReplicaSameRoleSiblingIndependenceAndRetirement(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, true)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	*clock++
	observeReplicaTestEvent(r, a, *clock)
	resolve := func(binding SignedLifetimeBindingV2) (ObservedReplicaProcess, error) {
		var got ObservedReplicaProcess
		err := r.WithObservedReplica(context.Background(), binding.Payload.Target.BootID, binding.Payload.Process.PID, binding.Payload.UID, *clock-1, func(ctx context.Context, id ObservedReplicaProcess) error { got = id; return ctx.Err() })
		return got, err
	}
	first, err := resolve(a)
	if err != nil {
		t.Fatal(err)
	}
	b := f.bind(2)
	f.lease(b, nil, f.now.Add(10*time.Minute))
	*clock++
	observeReplicaTestEvent(r, a, *clock)
	observeReplicaTestEvent(r, b, *clock)
	after, err := resolve(a)
	if err != nil {
		t.Fatal(err)
	}
	if HashLifetimeBindingV2(first.Binding) != HashLifetimeBindingV2(after.Binding) || first.MigrationDigest != after.MigrationDigest {
		t.Fatal("sibling changed immutable worker authority")
	}
	other, err := resolve(b)
	if err != nil || other.Binding.Payload.BindingID != b.Payload.BindingID {
		t.Fatal("same-role sibling not independently resolved", err)
	}
	// Returned generation slice cannot alter authenticated store evidence.
	after.Generation.Payload.CgroupIDs[0] = 999
	if f.store.view.generations[a.Payload.GenerationDigest].Payload.CgroupIDs[0] == 999 {
		t.Fatal("resolved view aliases ledger state")
	}
	if _, err := f.store.ApplyBinding(context.Background(), f.revoke(b)); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(b); err == nil {
		t.Fatal("retired replica resolved")
	}
	if _, err := resolve(a); err != nil {
		t.Fatal("retiring sibling withdrew independent worker", err)
	}
}

func TestObservedReplicaRequiresBothModeHalvesAndFreshActualTuple(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, false)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(time.Minute))
	*clock++
	observeReplicaTestEvent(r, a, *clock)
	if err := r.WithObservedReplica(context.Background(), a.Payload.Target.BootID, a.Payload.Process.PID, a.Payload.UID, *clock-1, func(context.Context, ObservedReplicaProcess) error {
		t.Fatal("ledger half admitted without legacy acknowledgement")
		return nil
	}); err == nil {
		t.Fatal("pending halves resolved")
	}
	// Another fully joined fixture proves post-pin/UID/boot/retirement checks.
	f2, r2, clock2 := observedReplicaFixture(t, true)
	b := f2.bind(1)
	f2.lease(b, nil, f2.now.Add(time.Minute))
	*clock2++
	observeReplicaTestEvent(r2, b, *clock2)
	for _, mode := range []string{"pre-pin", "wrong-uid", "wrong-boot", "newer-birth"} {
		t.Run(mode, func(t *testing.T) {
			boot, uid, pin := b.Payload.Target.BootID, b.Payload.UID, *clock2-1
			switch mode {
			case "pre-pin":
				pin = *clock2
			case "wrong-uid":
				uid++
			case "wrong-boot":
				boot = testBoot
			case "newer-birth":
				changed := b
				changed.Payload.Process.StartBootNS++
				*clock2++
				observeReplicaTestEvent(r2, changed, *clock2)
			}
			if err := r2.WithObservedReplica(context.Background(), boot, b.Payload.Process.PID, uid, pin, func(context.Context, ObservedReplicaProcess) error { t.Fatal("unqualified tuple admitted"); return nil }); err == nil {
				t.Fatal("invalid kernel tuple resolved")
			}
		})
	}
}

func TestObservedReplicaBorrowCancelsOnRetirementAndRetainsCloseCustody(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, true)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(time.Minute))
	*clock++
	observeReplicaTestEvent(r, a, *clock)
	entered, release, canceled := make(chan struct{}), make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- r.WithObservedReplica(context.Background(), a.Payload.Target.BootID, a.Payload.Process.PID, a.Payload.UID, *clock-1, func(ctx context.Context, _ ObservedReplicaProcess) error {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			return ctx.Err()
		})
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("observed callback not entered")
	}
	if _, err := f.store.ApplyBinding(context.Background(), f.revoke(a)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		close(release)
		<-done
		t.Fatal("retirement failed to cancel active callback")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err := f.store.Close(ctx)
	cancel()
	if err == nil {
		close(release)
		<-done
		t.Fatal("close abandoned unjoined observed callback")
	}
	if replacement, err := OpenReplicaStore(f.cfg); err == nil {
		_ = replacement.Close(context.Background())
		close(release)
		<-done
		t.Fatal("timed out close released live ledger custody")
	}
	close(release)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("withdrawn callback returned clean")
		}
	case <-time.After(time.Second):
		t.Fatal("observed callback failed to join")
	}
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestObservedReplicaRechecksFreshnessAfterLedgerJoin(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, true)
	b := f.bind(1)
	f.lease(b, nil, f.now.Add(time.Minute))
	*clock++
	observeReplicaTestEvent(r, b, *clock)
	original := *clock
	calls := 0
	r.bootNow = func() (uint64, error) {
		calls++
		if calls > 1 {
			return original + uint64(31*time.Second), nil
		}
		return original, nil
	}
	err := r.WithObservedReplica(context.Background(), b.Payload.Target.BootID, b.Payload.Process.PID, b.Payload.UID, original-1, func(context.Context, ObservedReplicaProcess) error {
		t.Fatal("observation aged during custody join admitted")
		return nil
	})
	if err == nil || calls < 2 {
		t.Fatal("freshness not rechecked after ledger join", err, calls)
	}
}

func TestObservedReplicaCallbackCannotOutliveObservationFreshness(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, true)
	b := f.bind(1)
	f.lease(b, nil, f.now.Add(time.Minute))
	*clock++
	observeReplicaTestEvent(r, b, *clock)
	original := *clock
	r.bootNow = func() (uint64, error) { return original + uint64(30*time.Second-10*time.Millisecond), nil }
	err := r.WithObservedReplica(context.Background(), b.Payload.Target.BootID, b.Payload.Process.PID, b.Payload.UID, original-1, func(ctx context.Context, _ ObservedReplicaProcess) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 10*time.Millisecond {
			t.Fatal("callback did not retain remaining freshness budget")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			t.Fatal("callback context outlived observation budget")
			return nil
		}
	})
	if err == nil {
		t.Fatal("expired observation use returned clean")
	}
}

func TestObservedReplicaRegistryCloseCancelsAndJoinsBorrow(t *testing.T) {
	f, r, clock := observedReplicaFixture(t, true)
	b := f.bind(1)
	f.lease(b, nil, f.now.Add(time.Minute))
	*clock++
	observeReplicaTestEvent(r, b, *clock)
	entered, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- r.WithObservedReplica(context.Background(), b.Payload.Target.BootID, b.Payload.Process.PID, b.Payload.UID, *clock-1, func(ctx context.Context, _ ObservedReplicaProcess) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("callback did not enter")
	}
	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("shutdown borrow returned clean")
		}
	case <-time.After(time.Second):
		t.Fatal("registry close did not cancel borrowed callback")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("registry close did not join callback")
	}
	f.store.mu.Lock()
	uses := len(f.store.borrowed)
	f.store.mu.Unlock()
	if uses != 0 {
		t.Fatal("registry close returned before ledger borrow joined")
	}
}

func TestReplicaAdmissionContextErrDoesNotWaitForShutdownWakeup(t *testing.T) {
	shutdown, cancel := context.WithCancel(context.Background())
	child := context.Background() // No AfterFunc bridge: wakeup intentionally absent.
	joined := replicaAdmissionContext{Context: child, caller: context.Background(), shutdown: shutdown}
	if joined.Err() != nil {
		t.Fatal("live context denied")
	}
	cancel()
	if joined.Err() != context.Canceled {
		t.Fatal("shutdown cancellation waited for wakeup scheduling")
	}
	select {
	case <-joined.Done():
		t.Fatal("fixture unexpectedly delivered a wakeup")
	default:
	}
}
