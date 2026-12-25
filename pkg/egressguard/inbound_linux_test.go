//go:build linux

package egressguard

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func goodSpec() *ebpf.CollectionSpec {
	return &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			bindPoliciesName: {Type: ebpf.Hash, KeySize: 8, ValueSize: 16, MaxEntries: bindPolicyLimit},
			bindPortsName:    {Type: ebpf.Hash, KeySize: 16, ValueSize: 8, MaxEntries: bindPortLimit},
			peerRulesName:    {Type: ebpf.Hash, KeySize: 16, ValueSize: 8, MaxEntries: peerRuleLimit},
		},
		Programs: map[string]*ebpf.ProgramSpec{
			bindProg4Name: {Type: ebpf.CGroupSockAddr, AttachType: ebpf.AttachCGroupInet4Bind},
			bindProg6Name: {Type: ebpf.CGroupSockAddr, AttachType: ebpf.AttachCGroupInet6Bind},
			peerProgName:  {Type: ebpf.CGroupSKB, AttachType: ebpf.AttachCGroupInetIngress},
		},
	}
}

// A BPF object from before inbound enforcement (or with a different layout)
// must be refused whole: it also mis-keys the generation-scoped allow rows.
func TestValidateInboundABIRejectsStaleObjects(t *testing.T) {
	if err := validateInboundABI(goodSpec()); err != nil {
		t.Fatalf("current object rejected: %v", err)
	}
	for name, mut := range map[string]func(*ebpf.CollectionSpec){
		"no policy map":    func(s *ebpf.CollectionSpec) { delete(s.Maps, bindPoliciesName) },
		"no ports map":     func(s *ebpf.CollectionSpec) { delete(s.Maps, bindPortsName) },
		"wrong key size":   func(s *ebpf.CollectionSpec) { s.Maps[bindPortsName].KeySize = 8 },
		"wrong value size": func(s *ebpf.CollectionSpec) { s.Maps[bindPoliciesName].ValueSize = 8 },
		"wrong capacity":   func(s *ebpf.CollectionSpec) { s.Maps[bindPortsName].MaxEntries = 1 },
		"wrong map type":   func(s *ebpf.CollectionSpec) { s.Maps[bindPortsName].Type = ebpf.Array },
		"no peer map":      func(s *ebpf.CollectionSpec) { delete(s.Maps, peerRulesName) },
		"peer key size":    func(s *ebpf.CollectionSpec) { s.Maps[peerRulesName].KeySize = 8 },
		"no peer ingress":  func(s *ebpf.CollectionSpec) { delete(s.Programs, peerProgName) },
		"peer wrong hook":  func(s *ebpf.CollectionSpec) { s.Programs[peerProgName].AttachType = ebpf.AttachCGroupInetEgress },
		"no bind4":         func(s *ebpf.CollectionSpec) { delete(s.Programs, bindProg4Name) },
		"no bind6":         func(s *ebpf.CollectionSpec) { delete(s.Programs, bindProg6Name) },
		"bind4 wrong hook": func(s *ebpf.CollectionSpec) { s.Programs[bindProg4Name].AttachType = ebpf.AttachCGroupInet4Connect },
		"bind6 wrong type": func(s *ebpf.CollectionSpec) { s.Programs[bindProg6Name].Type = ebpf.CGroupSKB },
	} {
		s := goodSpec()
		mut(s)
		err := validateInboundABI(s)
		if err == nil || !strings.Contains(err.Error(), "stale") {
			t.Errorf("%s: stale object accepted (err=%v)", name, err)
		}
	}
}
