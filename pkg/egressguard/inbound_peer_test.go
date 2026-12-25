package egressguard

import "testing"

func TestNormalizePeerRulesSortsAndRejects(t *testing.T) {
	got, err := NormalizePeerRules([]InboundPeerRule{{Port: 8080, Class: PeerPublic}, {Port: 22, Class: PeerPrivate}, {Port: 22}})
	if err != nil || len(got) != 3 || got[0] != (InboundPeerRule{Port: 22}) || got[2].Port != 8080 {
		t.Fatalf("got %v err %v", got, err)
	}
	for name, in := range map[string][]InboundPeerRule{
		"port 0":        {{Port: 0}},
		"unknown class": {{Port: 80, Class: "unknown"}},
		"bogus class":   {{Port: 80, Class: "dmz"}},
		"duplicate":     {{Port: 80, Class: PeerPrivate}, {Port: 80, Class: PeerPrivate}},
	} {
		if _, err := NormalizePeerRules(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAnyPeerRulesCoversOnlyTCP(t *testing.T) {
	got := AnyPeerRules([]InboundPort{{Protocol: 6, Port: 80}, {Protocol: 17, Port: 53}})
	if len(got) != 1 || got[0] != (InboundPeerRule{Port: 80}) {
		t.Fatalf("got %v", got)
	}
}

func TestInboundReceiptValidatesPeers(t *testing.T) {
	base := InboundReceipt{Generation: 1, ProgramIDs: [2]uint32{1, 2}, Ports: []InboundPort{{Protocol: 6, Port: 80}}}
	if !base.Valid() {
		t.Fatal("receipt without peers (pre-peer format) must stay valid")
	}
	ok := base
	ok.Peers = []InboundPeerRule{{Port: 80, Class: PeerLoopback}}
	if !ok.Valid() {
		t.Fatal("valid peers rejected")
	}
	bad := base
	bad.Peers = []InboundPeerRule{{Port: 80, Class: PeerPublic}, {Port: 80, Class: PeerLoopback}}
	if bad.Valid() {
		t.Fatal("unsorted peers accepted")
	}
	bad.Peers = []InboundPeerRule{{Port: 80, Class: "unknown"}}
	if bad.Valid() {
		t.Fatal("unenforceable class accepted")
	}
}
