package cagearm

import (
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

// richGuard adds the optional kernel capabilities (inbound install, allow
// replacement) to the fake kernel.
type richGuard struct {
	*fakeGuard
	inboundPorts   [][]egressguard.InboundPort
	inboundErr     error
	replaceErr     error
	replaced       [][]egressguard.Endpoint
	nextGeneration uint64
}

func (g *richGuard) InstallWorkloadInbound(r egressguard.WorkloadPolicyReceipt, ports []egressguard.InboundPort) (egressguard.WorkloadPolicyReceipt, error) {
	if g.inboundErr != nil {
		return egressguard.WorkloadPolicyReceipt{}, g.inboundErr
	}
	g.inboundPorts = append(g.inboundPorts, ports)
	r.Inbound = &egressguard.InboundReceipt{Generation: 77, Ports: ports, ProgramIDs: [2]uint32{1, 2}}
	g.installed[r.CGroupID] = r
	return r, nil
}

func (g *richGuard) ReplaceWorkloadAllows(r egressguard.WorkloadPolicyReceipt, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error) {
	if g.replaceErr != nil {
		return egressguard.WorkloadPolicyReceipt{}, g.replaceErr
	}
	g.replaced = append(g.replaced, allowed)
	g.nextGeneration++
	r.Generation, r.AllowedEntries = g.nextGeneration, len(allowed)
	g.installed[r.CGroupID] = r
	return r, nil
}

func richEnv(t *testing.T) (*env, *richGuard) {
	e := newEnv(t)
	g := &richGuard{fakeGuard: e.g, nextGeneration: 5000}
	e.a.Guard = g
	return e, g
}

func ep(ip string, port uint16) egressguard.Endpoint {
	return egressguard.Endpoint{IP: netip.MustParseAddr(ip), Protocol: 6, Port: port}
}

func withListen(p cagepolicy.Policy, l ...cagepolicy.ListenAllow) cagepolicy.Policy {
	p.Listen = l
	p.Hash = p.ComputeHash()
	return p
}

func TestReplaceAllowsUpdatesKernelAndReceipt(t *testing.T) {
	e, g := richEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	u := NewAllowUpdater(e.a)
	set := []egressguard.Endpoint{ep("10.9.9.9", 8443), ep("10.9.9.8", 80), ep("10.9.9.7", 22)}
	if err := u.ReplaceAllows("app1", set); err != nil {
		t.Fatal(err)
	}
	if len(g.replaced) != 1 || !reflect.DeepEqual(g.replaced[0], set) {
		t.Fatalf("kernel got %v", g.replaced)
	}
	st := e.a.Verify("app1")
	if st.State != StateArmed || st.Record.Receipt.Generation != 5001 || st.Record.Entries != 3 {
		t.Fatalf("after replace: %+v record=%+v", st, st.Record)
	}
	// The receipt on disk is the new one: a fresh Armer reading the file agrees.
	rec, err := e.a.load("app1")
	if err != nil || rec.Receipt.Generation != 5001 || rec.Receipt.AllowedEntries != 3 {
		t.Fatalf("receipt on disk: %+v err=%v", rec, err)
	}
	// A second replacement chains from the new receipt.
	if err := u.ReplaceAllows("app1", set[:1]); err != nil {
		t.Fatal(err)
	}
	if st := e.a.Verify("app1"); st.State != StateArmed || st.Record.Receipt.Generation != 5002 || st.Record.Entries != 1 {
		t.Fatalf("after second replace: %+v", st)
	}
}

func TestReplaceAllowsFailureLeavesOldReceiptAndKernel(t *testing.T) {
	e, g := richEnv(t)
	before, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	g.replaceErr = errors.New("stage allow tuple: map full")
	err = NewAllowUpdater(e.a).ReplaceAllows("app1", []egressguard.Endpoint{ep("10.9.9.9", 1)})
	if err == nil || !strings.Contains(err.Error(), "map full") {
		t.Fatalf("expected the kernel error, got %v", err)
	}
	st := e.a.Verify("app1")
	if st.State != StateArmed || st.Record.Receipt.Generation != before.Receipt.Generation || st.Record.Entries != before.Entries {
		t.Fatalf("a failed replace changed the cage: %+v", st)
	}
}

func TestReplaceAllowsRefusals(t *testing.T) {
	// Not armed.
	e, g := richEnv(t)
	u := NewAllowUpdater(e.a)
	if err := u.ReplaceAllows("app1", nil); err == nil {
		t.Fatal("replaced the set of an unarmed workload")
	}
	// Armed but the receipt no longer matches the kernel (other boot).
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	e.boot = "boot-b"
	if err := u.ReplaceAllows("app1", nil); err == nil {
		t.Fatal("replaced the set of a cage that does not verify")
	}
	if len(g.replaced) != 0 {
		t.Fatalf("the kernel was asked anyway: %v", g.replaced)
	}
	// A guard without the capability.
	e2 := newEnv(t)
	if _, err := e2.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	if err := NewAllowUpdater(e2.a).ReplaceAllows("app1", nil); err == nil || !strings.Contains(err.Error(), "cannot replace") {
		t.Fatalf("expected a refusal, got %v", err)
	}
	// No guard at all.
	e2.a.Guard = nil
	if err := NewAllowUpdater(e2.a).ReplaceAllows("app1", nil); err == nil {
		t.Fatal("replaced with no enforcement")
	}
}

func TestReplaceAllowsReceiptWriteFailureIsReported(t *testing.T) {
	e, _ := richEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	// Block the receipt temp file so the save fails.
	tmp := e.a.path("app1") + ".tmp"
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp+"/x", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := NewAllowUpdater(e.a).ReplaceAllows("app1", []egressguard.Endpoint{ep("10.9.9.9", 1)})
	if err == nil || !strings.Contains(err.Error(), "receipt could not be written") {
		t.Fatalf("expected the stale-receipt error, got %v", err)
	}
	// The stale receipt fails verification: the start gate keeps the workload down.
	if st := e.a.Verify("app1"); st.State != StateBroken {
		t.Fatalf("stale receipt still verifies: %+v", st)
	}
}

func TestArmInstallsInboundPortsFromThePolicy(t *testing.T) {
	e, g := richEnv(t)
	pol := withListen(sealed("workload:app1", sha1, 3, 443),
		cagepolicy.ListenAllow{Proto: "tcp", Port: 8080},
		cagepolicy.ListenAllow{Proto: "udp", Port: 53},
		cagepolicy.ListenAllow{Proto: "tcp", Port: 8080}, // duplicate
		cagepolicy.ListenAllow{Proto: "tcp", Port: 9090, PeerClass: "lan"})
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": pol}}
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	want := []egressguard.InboundPort{{Protocol: 6, Port: 8080}, {Protocol: 17, Port: 53}}
	if len(g.inboundPorts) != 1 || !reflect.DeepEqual(g.inboundPorts[0], want) {
		t.Fatalf("kernel inbound ports %v, want %v", g.inboundPorts, want)
	}
	if rec.Version != 2 || rec.Receipt.Inbound == nil || rec.InboundPeerScopedNotEnforced != 1 {
		t.Fatalf("record: %+v", rec)
	}
	st := e.a.Verify("app1")
	if st.State != StateArmed || st.Record.Receipt.Inbound == nil || len(st.Record.Receipt.Inbound.Ports) != 2 {
		t.Fatalf("verify: %+v", st)
	}
}

func TestArmWithoutListenEntriesStillInstallsDefaultDenyInbound(t *testing.T) {
	e, g := richEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	if len(g.inboundPorts) != 1 || len(g.inboundPorts[0]) != 0 {
		t.Fatalf("a policy with no listen entries must deny every bind: %v", g.inboundPorts)
	}
}

func TestArmInboundFailureRollsBackTheEgressCage(t *testing.T) {
	e, g := richEnv(t)
	g.inboundErr = errors.New("attach cgroup/bind4: busy")
	if _, err := e.a.Arm("app1", ""); err == nil || !strings.Contains(err.Error(), "inbound policy") {
		t.Fatalf("expected the inbound error, got %v", err)
	}
	if len(g.installed) != 0 {
		t.Fatalf("the egress cage was left behind: %v", g.installed)
	}
	if st := e.a.Verify("app1"); st.State != StateUnarmed {
		t.Fatalf("a receipt exists after a failed arm: %+v", st)
	}
}

func TestArmUnenforceableListenProtocolFailsClosed(t *testing.T) {
	e, g := richEnv(t)
	pol := withListen(sealed("workload:app1", sha1, 3, 443), cagepolicy.ListenAllow{Proto: "sctp", Port: 80})
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": pol}}
	if _, err := e.a.Arm("app1", ""); err == nil {
		t.Fatal("armed with a listen entry the kernel cannot express")
	}
	if len(g.installed) != 0 || len(g.inboundPorts) != 0 {
		t.Fatalf("partial arm: %v %v", g.installed, g.inboundPorts)
	}
}

func TestArmWithoutInboundCapabilityWritesVersion1AndStaysReadable(t *testing.T) {
	e := newEnv(t) // plain fake: no InboundInstaller
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Version != 1 || rec.Receipt.Inbound != nil {
		t.Fatalf("record: %+v", rec)
	}
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("v1 receipt must still verify: %+v", st)
	}
}
