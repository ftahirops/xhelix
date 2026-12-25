package pipeline

import "testing"

// The snicheck detector emits a synthetic userspace event (tls_no_sni) with
// the process's pid but no kernel identity, so it has no exe digest. Fed to
// unit learning it was counted as exe_digest_unavailable and tainted the
// unit's hourly window, so ANY app that makes a TLS connection without SNI
// (an IP-literal client) could never complete a learning window or become
// ready. The signal itself comes from connstate at flow close, not from this
// event, so the event is not unit behaviour and is not fed to learning.
func TestSNICheckSyntheticEventDoesNotTaintUnitLearning(t *testing.T) {
	p, _ := unitPipelineFixture(t)
	ev := kev("snicheck", "tls_no_sni", 101, 200, map[string]string{"dst_ip": "198.51.100.7", "dst_port": "443", "outbound": "true"})
	ev.KernelIdentity = nil
	p.observeUnitBaselineWithSignals(ev, 0)
	st := p.UnitBaselineAgg.Stats()
	if n := st.UnitSkipped["exe_digest_unavailable"]; n != 0 {
		t.Fatalf("a synthetic snicheck event was counted as an unattributed unit event (%d)", n)
	}
	if st.UnitTaintedHours != 0 {
		t.Fatalf("tainted hours %d", st.UnitTaintedHours)
	}
}
