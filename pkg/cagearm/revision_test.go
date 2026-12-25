package cagearm

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

// readGuard adds the kernel readback to the fake kernel: it remembers the
// tuples of every install and replacement.
type readGuard struct {
	*richGuard
	sets        map[uint64][]egressguard.Endpoint
	forgetOnErr bool // a failed replace leaves the cage unverifiable (kernel in doubt)
}

func (g *readGuard) InstallWorkloadPolicy(binary, pol, floor string, cg uint64, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error) {
	r, err := g.richGuard.InstallWorkloadPolicy(binary, pol, floor, cg, allowed)
	if err == nil {
		g.sets[cg] = sortedCopy(allowed)
	}
	return r, err
}

func (g *readGuard) ReplaceWorkloadAllows(r egressguard.WorkloadPolicyReceipt, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error) {
	next, err := g.richGuard.ReplaceWorkloadAllows(r, allowed)
	if err != nil {
		if g.forgetOnErr {
			delete(g.installed, r.CGroupID)
		}
		return next, err
	}
	g.sets[r.CGroupID] = sortedCopy(allowed)
	return next, nil
}

func (g *readGuard) ReadWorkloadAllows(r egressguard.WorkloadPolicyReceipt) ([]egressguard.Endpoint, error) {
	if err := g.VerifyWorkloadPolicy(r); err != nil {
		return nil, err
	}
	return g.sets[r.CGroupID], nil
}

func readEnv(t *testing.T) (*env, *readGuard) {
	e, rg := richEnv(t)
	g := &readGuard{richGuard: rg, sets: map[uint64][]egressguard.Endpoint{}}
	e.a.Guard = g
	return e, g
}

func blockReceiptWrites(t *testing.T, a *Armer) (unblock func()) {
	t.Helper()
	tmp := a.path("app1") + ".tmp"
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp+"/x", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(tmp); err != nil {
			t.Fatal(err)
		}
	}
}

// Finding 13: a result resolved under an older policy / binding / generation is
// discarded, nothing reaches the kernel and the receipt stays authoritative.
func TestApplyAllowsDiscardsAResultFromAnOlderState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*cagedns.Token)
		want   string
	}{
		{"new policy version", func(k *cagedns.Token) { k.PolicyHash = "0000000000000000" }, "policy changed"},
		{"new binding", func(k *cagedns.Token) { k.Binding++ }, "binding changed"},
		{"new generation", func(k *cagedns.Token) { k.Generation-- }, "generation changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, g := readEnv(t)
			if _, err := e.a.Arm("app1", ""); err != nil {
				t.Fatal(err)
			}
			u := NewAllowUpdater(e.a).(cagedns.VersionedUpdater)
			tok, err := u.Snapshot("app1")
			if err != nil {
				t.Fatal(err)
			}
			before := e.a.Verify("app1").Record.Receipt
			tc.mutate(&tok)
			res := u.ApplyAllows("app1", tok, []egressguard.Endpoint{ep("10.9.9.9", 1)})
			if res.Outcome != cagedns.OutcomeDiscarded || res.Err == nil || !strings.Contains(res.Err.Error(), tc.want) {
				t.Fatalf("result %+v, want discarded (%s)", res, tc.want)
			}
			if len(g.replaced) != 0 {
				t.Fatalf("the kernel was changed by a discarded result: %v", g.replaced)
			}
			st := e.a.Verify("app1")
			if st.State != StateArmed || st.Record.Receipt.Generation != before.Generation {
				t.Fatalf("receipt not authoritative: %+v", st)
			}
			if e.a.EffectiveAllows("app1").DiscardedApplies != 1 {
				t.Fatal("discard not counted")
			}
		})
	}
}

// Finding 13 end to end: the REAL refresher resolves while the cage is
// re-armed (under a new policy version, then the same policy); the result is
// discarded and the next cycle applies under the fresh token.
func TestRefresherResultDiscardedWhenTheCageIsRearmedMidResolution(t *testing.T) {
	for _, newPolicy := range []bool{true, false} {
		name := "re-arm same policy"
		if newPolicy {
			name = "re-arm under a new policy version"
		}
		t.Run(name, func(t *testing.T) {
			e, g := readEnv(t)
			if _, err := e.a.Arm("app1", ""); err != nil {
				t.Fatal(err)
			}
			inflight := true
			look := lookupFunc(func() {
				if !inflight {
					return
				}
				inflight = false
				if err := e.a.Disarm("app1"); err != nil {
					t.Error(err)
				}
				if newPolicy {
					e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": sealed("workload:app1", sha1, 4, 443, 5432)}}
				}
				if _, err := e.a.Arm("app1", ""); err != nil {
					t.Error(err)
				}
			})
			ref, err := cagedns.NewRefresher(cagedns.RefresherOptions{
				Resolver: cagedns.NewResolver(cagedns.ResolverOptions{Lookup: look, RatePerSecond: 1000, Burst: 1000}),
				Updater:  NewAllowUpdater(e.a),
				Policy: func(string) (cagedns.Allowed, error) {
					return cagedns.Allowed{Static: []egressguard.Endpoint{ep("10.1.2.3", 443)}, Names: []cagedns.Name{{Host: "api.example.com", Port: 443, Proto: "tcp"}}}, nil
				},
				Armed: e.a.ReceiptWorkloads,
			})
			if err != nil {
				t.Fatal(err)
			}
			ref.Refresh(context.Background())
			if len(g.replaced) != 0 {
				t.Fatalf("a result resolved before the re-arm reached the kernel: %v", g.replaced)
			}
			ws := ref.Status().Workloads[0]
			if ws.DiscardedResults != 1 {
				t.Fatalf("discard not surfaced: %+v", ws)
			}
			st := e.a.Verify("app1")
			if st.State != StateArmed || st.Record.PolicyVersion != map[bool]int{true: 4, false: 3}[newPolicy] {
				t.Fatalf("the NEW receipt must stay authoritative: %+v", st)
			}
			ref.Refresh(context.Background())
			if len(g.replaced) != 1 {
				t.Fatalf("next cycle must apply under the fresh token: %v", g.replaced)
			}
		})
	}
}

// Finding 15: receipt write fails after a successful kernel switch.
func TestUnrecordedSwitchIsTypedAndReconciledFromReadback(t *testing.T) {
	e, g := readEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	u := NewAllowUpdater(e.a).(cagedns.VersionedUpdater)
	tok, _ := u.Snapshot("app1")
	unblock := blockReceiptWrites(t, e.a)
	set := []egressguard.Endpoint{ep("10.9.9.9", 8443), ep("10.9.9.8", 80)}
	res := u.ApplyAllows("app1", tok, set)
	if res.Outcome != cagedns.OutcomeUnrecorded || res.Err == nil || !strings.Contains(res.Err.Error(), "receipt could not be written") {
		t.Fatalf("result %+v, want applied_unrecorded", res)
	}
	// The partial state is exposed; the start gate fails closed.
	st := e.a.Verify("app1")
	if st.State != StateBroken || !strings.Contains(st.Reason, "receipt write failed") {
		t.Fatalf("verify during the partial state: %+v", st)
	}
	if v := e.a.EffectiveAllows("app1"); v.Verified || !v.PendingUnrecorded {
		t.Fatalf("an unrecorded switch must not be reported as a verified view: %+v", v)
	}
	// Retry while the receipt is still unwritable: reconcile first, no second
	// replacement stacked on the stale receipt.
	n := len(g.replaced)
	if res := u.ApplyAllows("app1", tok, set[:1]); res.Outcome != cagedns.OutcomeUnrecorded {
		t.Fatalf("retry while unwritable: %+v", res)
	}
	if len(g.replaced) != n {
		t.Fatal("a retry replaced the set again on top of an unrecorded switch")
	}
	if _, err := u.Snapshot("app1"); err == nil {
		t.Fatal("Snapshot succeeded while the receipt is stale")
	}
	// The receipt becomes writable: the next Snapshot records the VERIFIED kernel
	// state instead of switching again.
	unblock()
	tok2, err := u.Snapshot("app1")
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if len(g.replaced) != n {
		t.Fatal("reconcile changed the kernel")
	}
	st = e.a.Verify("app1")
	if st.State != StateArmed || st.Record.Entries != 2 || st.Record.Receipt.Generation != tok2.Generation {
		t.Fatalf("after reconcile: %+v token=%+v", st, tok2)
	}
	if res := u.ApplyAllows("app1", tok2, set[:1]); res.Outcome != cagedns.OutcomeApplied {
		t.Fatalf("apply after reconcile: %+v", res)
	}
}

// Finding 15: when the kernel cannot be read back after a failed replacement,
// the state is unknown, never "not applied".
func TestFailedReplaceWithUnverifiableKernelIsUnknown(t *testing.T) {
	e, g := readEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	g.replaceErr, g.forgetOnErr = errors.New("flip back failed"), true
	u := NewAllowUpdater(e.a).(cagedns.VersionedUpdater)
	tok, _ := u.Snapshot("app1")
	res := u.ApplyAllows("app1", tok, []egressguard.Endpoint{ep("10.9.9.9", 1)})
	if res.Outcome != cagedns.OutcomeUnknown {
		t.Fatalf("result %+v, want unknown", res)
	}
	// And a plain refusal with the old set read back is NotApplied.
	e2, g2 := readEnv(t)
	if _, err := e2.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	g2.replaceErr = errors.New("map full")
	u2 := NewAllowUpdater(e2.a).(cagedns.VersionedUpdater)
	tok2, _ := u2.Snapshot("app1")
	if res := u2.ApplyAllows("app1", tok2, []egressguard.Endpoint{ep("10.9.9.9", 1)}); res.Outcome != cagedns.OutcomeNotApplied {
		t.Fatalf("result %+v, want not_applied", res)
	}
}

func TestApplyAllowsUnchangedWhenKernelReadbackEqualsTheSet(t *testing.T) {
	e, g := readEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	u := NewAllowUpdater(e.a).(cagedns.VersionedUpdater)
	tok, _ := u.Snapshot("app1")
	cur := g.sets[e.a.mustLoad(t, "app1").Receipt.CGroupID]
	res := u.ApplyAllows("app1", tok, cur)
	if res.Outcome != cagedns.OutcomeUnchanged || len(g.replaced) != 0 {
		t.Fatalf("result %+v replaced=%v", res, g.replaced)
	}
}

// Finding 16: the verified view lists the kernel's entries with generation.
func TestEffectiveAllowsIsVerifiedFromKernelReadback(t *testing.T) {
	e, _ := readEnv(t)
	if v := e.a.EffectiveAllows("app1"); v.Verified || v.State != StateUnarmed {
		t.Fatalf("unarmed view: %+v", v)
	}
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	u := NewAllowUpdater(e.a)
	if err := u.ReplaceAllows("app1", []egressguard.Endpoint{ep("10.9.9.9", 8443), ep("10.9.9.8", 80)}); err != nil {
		t.Fatal(err)
	}
	v := e.a.EffectiveAllows("app1")
	if !v.Verified || v.Source != "kernel_readback" || v.Generation != 5001 || v.EntryCount != 2 || len(v.Entries) != 2 ||
		v.Entries[0] != (EffectiveEntry{IP: "10.9.9.8", Port: 80, Proto: "tcp"}) || v.PolicyHash == "" || v.VerifiedAt.IsZero() {
		t.Fatalf("view: %+v", v)
	}
	// Armed in another boot: the receipt no longer vouches for the kernel.
	e.boot = "boot-b"
	if v := e.a.EffectiveAllows("app1"); v.Verified || len(v.Entries) != 0 || v.Reason == "" {
		t.Fatalf("an unverifiable cage must not produce entries: %+v", v)
	}
}

// A guard that cannot list entries never produces a "verified" entry list.
func TestEffectiveAllowsWithoutReadbackIsNotVerified(t *testing.T) {
	e, _ := richEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	if v := e.a.EffectiveAllows("app1"); v.Verified || len(v.Entries) != 0 || !strings.Contains(v.Reason, "cannot list") {
		t.Fatalf("view: %+v", v)
	}
}

func (a *Armer) mustLoad(t *testing.T, name string) Record {
	t.Helper()
	rec, err := a.load(name)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

type lookupFunc func()

func (f lookupFunc) LookupAddrs(context.Context, string) ([]netip.Addr, time.Duration, error) {
	f()
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, time.Minute, nil
}
