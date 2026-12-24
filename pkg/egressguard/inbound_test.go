package egressguard

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestNormalizeInboundPorts(t *testing.T) {
	got, err := NormalizeInboundPorts([]InboundPort{{17, 53}, {6, 8080}, {6, 80}})
	if err != nil || len(got) != 3 || got[0] != (InboundPort{6, 80}) || got[1] != (InboundPort{6, 8080}) || got[2] != (InboundPort{17, 53}) {
		t.Fatalf("got %v err %v", got, err)
	}
	for name, in := range map[string][]InboundPort{
		"port 0":    {{6, 0}},
		"icmp":      {{1, 80}},
		"sctp":      {{132, 80}},
		"duplicate": {{6, 80}, {6, 80}},
	} {
		if _, err := NormalizeInboundPorts(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if got, err := NormalizeInboundPorts(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty list (deny every bind) must be valid: %v %v", got, err)
	}
}

func TestInboundReceiptValid(t *testing.T) {
	ok := InboundReceipt{Generation: 1, Ports: []InboundPort{{6, 80}, {17, 53}}, ProgramIDs: [2]uint32{3, 4}}
	if !ok.Valid() {
		t.Fatal("valid receipt rejected")
	}
	for name, mut := range map[string]func(*InboundReceipt){
		"no generation": func(r *InboundReceipt) { r.Generation = 0 },
		"no bind4 id":   func(r *InboundReceipt) { r.ProgramIDs[0] = 0 },
		"no bind6 id":   func(r *InboundReceipt) { r.ProgramIDs[1] = 0 },
		"unsorted":      func(r *InboundReceipt) { r.Ports = []InboundPort{{17, 53}, {6, 80}} },
		"duplicate":     func(r *InboundReceipt) { r.Ports = []InboundPort{{6, 80}, {6, 80}} },
		"bad port":      func(r *InboundReceipt) { r.Ports = []InboundPort{{6, 0}} },
	} {
		r := ok
		r.Ports = append([]InboundPort(nil), ok.Ports...)
		mut(&r)
		if r.Valid() {
			t.Errorf("%s accepted", name)
		}
	}
}

func goodReceipt() WorkloadPolicyReceipt {
	h := strings.Repeat("a", 64)
	ids := [HookCount]uint32{1, 2, 3, 4, 5, 6}
	return WorkloadPolicyReceipt{Binary: "workload:x", PolicySHA256: h, FloorDigest: h, CGroupID: 9, Generation: 10, AllowedEntries: 1, ExpectedProgramIDs: ids, ObservedProgramIDs: ids}
}

func TestWorkloadReceiptVerifiedCoversInboundAndDigest(t *testing.T) {
	r := goodReceipt()
	if !r.Verified() {
		t.Fatal("base receipt must verify")
	}
	r.Inbound = &InboundReceipt{Generation: 1, Ports: []InboundPort{{6, 80}}, ProgramIDs: [2]uint32{1, 2}}
	if !r.Verified() {
		t.Fatal("receipt with inbound must verify")
	}
	r.Inbound.ProgramIDs[1] = 0
	if r.Verified() {
		t.Fatal("receipt with an inbound hook missing verified")
	}
	r = goodReceipt()
	r.AllowSetDigest = "not-a-digest"
	if r.Verified() {
		t.Fatal("malformed digest verified")
	}
	r.AllowSetDigest = strings.Repeat("b", 64)
	if !r.Verified() {
		t.Fatal("well-formed digest rejected")
	}
}

// A receipt written before the digest and inbound fields existed must still be
// readable, verify, and round-trip without growing new keys.
func TestOldReceiptJSONStaysReadable(t *testing.T) {
	old := `{"binary":"workload:x","policy_sha256":"` + strings.Repeat("a", 64) + `","floor_digest":"` + strings.Repeat("a", 64) +
		`","cgroup_id":9,"generation":10,"allowed_entries":2,"expected_program_ids":[1,2,3,4,5,6],"observed_program_ids":[1,2,3,4,5,6]}`
	var r WorkloadPolicyReceipt
	if err := json.Unmarshal([]byte(old), &r); err != nil {
		t.Fatal(err)
	}
	if !r.Verified() || r.Inbound != nil || r.AllowSetDigest != "" {
		t.Fatalf("old receipt: %+v", r)
	}
	out, _ := json.Marshal(r)
	if strings.Contains(string(out), "inbound") || strings.Contains(string(out), "allow_set_digest") {
		t.Fatalf("old receipt grew new keys: %s", out)
	}
}

// fakeReplaceBackend is the minimal enforcing backend for guard-level tests.
type fakeReplaceBackend struct {
	observeBackend
	replaceCalls int
	seenReceipt  WorkloadPolicyReceipt
	seenAllowed  []Endpoint
	err          error
	reply        DefaultDenyPolicyReceipt
	inCalls      int
	inReply      InboundReceipt
	inErr        error
	seenPorts    []InboundPort
}

func (f *fakeReplaceBackend) ReplaceDefaultDenyAllows(r WorkloadPolicyReceipt, a []Endpoint) (DefaultDenyPolicyReceipt, error) {
	f.replaceCalls++
	f.seenReceipt, f.seenAllowed = r, a
	return f.reply, f.err
}

func (f *fakeReplaceBackend) InstallInboundPolicy(r WorkloadPolicyReceipt, p []InboundPort) (InboundReceipt, error) {
	f.inCalls++
	f.seenPorts = p
	return f.inReply, f.inErr
}

func newReplaceGuard(f *fakeReplaceBackend) *guard {
	f.mode = ModeEnforce
	return NewGuard(f, nil, ModeEnforce).(*guard)
}

func TestGuardReplaceWorkloadAllows(t *testing.T) {
	old := goodReceipt()
	ids := old.ExpectedProgramIDs
	f := &fakeReplaceBackend{reply: DefaultDenyPolicyReceipt{CGroupID: 9, Generation: 99, AllowedEntries: 2, AllowSetDigest: strings.Repeat("c", 64), PolicyActive: true, ExpectedProgramIDs: ids, ObservedProgramIDs: ids}}
	g := newReplaceGuard(f)
	set := []Endpoint{{IP: netip.MustParseAddr("10.0.0.1"), Protocol: 6, Port: 80}, {IP: netip.MustParseAddr("10.0.0.2"), Protocol: 6, Port: 81}}
	next, err := g.ReplaceWorkloadAllows(old, set)
	if err != nil {
		t.Fatal(err)
	}
	if next.Generation != 99 || next.AllowedEntries != 2 || next.AllowSetDigest != strings.Repeat("c", 64) || next.PolicySHA256 != old.PolicySHA256 || next.CGroupID != 9 || !next.Verified() {
		t.Fatalf("next receipt: %+v", next)
	}
	if f.replaceCalls != 1 || f.seenReceipt.Generation != old.Generation || len(f.seenAllowed) != 2 {
		t.Fatalf("backend saw %+v %v", f.seenReceipt, f.seenAllowed)
	}
}

func TestGuardReplaceWorkloadAllowsFailsClosed(t *testing.T) {
	old := goodReceipt()
	ids := old.ExpectedProgramIDs
	// Backend error passes through with a zero receipt (the caller keeps the old one).
	f := &fakeReplaceBackend{err: errors.New("stage allow tuple: map full")}
	g := newReplaceGuard(f)
	if next, err := g.ReplaceWorkloadAllows(old, nil); err == nil || next.Generation != 0 {
		t.Fatalf("error not propagated: %+v %v", next, err)
	}
	// A reply for another cgroup, or an unverified one, is refused.
	f = &fakeReplaceBackend{reply: DefaultDenyPolicyReceipt{CGroupID: 8, Generation: 5, PolicyActive: true, ExpectedProgramIDs: ids, ObservedProgramIDs: ids}}
	if _, err := newReplaceGuard(f).ReplaceWorkloadAllows(old, nil); err == nil {
		t.Fatal("accepted a receipt for a different cgroup")
	}
	f = &fakeReplaceBackend{reply: DefaultDenyPolicyReceipt{CGroupID: 9, Generation: 5, PolicyActive: false, ExpectedProgramIDs: ids, ObservedProgramIDs: ids}}
	if _, err := newReplaceGuard(f).ReplaceWorkloadAllows(old, nil); err == nil {
		t.Fatal("accepted an inactive receipt")
	}
	// Not enforcing, invalid old receipt, backend without the capability.
	if _, err := NewGuard(newObserveBackend(ModeShadow), nil, ModeShadow).(*guard).ReplaceWorkloadAllows(old, nil); err == nil {
		t.Fatal("replaced in shadow mode")
	}
	if _, err := newReplaceGuard(&fakeReplaceBackend{}).ReplaceWorkloadAllows(WorkloadPolicyReceipt{}, nil); err == nil {
		t.Fatal("replaced with an invalid receipt")
	}
	obs := NewGuard(newObserveBackend(ModeEnforce), nil, ModeEnforce).(*guard)
	if _, err := obs.ReplaceWorkloadAllows(old, nil); err == nil {
		t.Fatal("backend without the capability replaced")
	}
}

func TestGuardInstallWorkloadInbound(t *testing.T) {
	old := goodReceipt()
	f := &fakeReplaceBackend{inReply: InboundReceipt{Generation: 4, Ports: []InboundPort{{6, 80}}, ProgramIDs: [2]uint32{7, 8}}}
	g := newReplaceGuard(f)
	next, err := g.InstallWorkloadInbound(old, []InboundPort{{6, 80}})
	if err != nil || next.Inbound == nil || next.Inbound.Generation != 4 || !next.Verified() || next.Generation != old.Generation {
		t.Fatalf("%+v %v", next, err)
	}
	if old.Inbound != nil {
		t.Fatal("the caller's receipt was mutated")
	}
	f = &fakeReplaceBackend{inReply: InboundReceipt{Generation: 4, ProgramIDs: [2]uint32{7, 0}}}
	if _, err := newReplaceGuard(f).InstallWorkloadInbound(old, nil); err == nil {
		t.Fatal("accepted an inbound receipt with a missing hook")
	}
	f = &fakeReplaceBackend{inErr: errors.New("attach failed")}
	if _, err := newReplaceGuard(f).InstallWorkloadInbound(old, nil); err == nil {
		t.Fatal("error swallowed")
	}
}
