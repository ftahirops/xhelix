package baseline

import (
	"testing"
	"time"
)

// An ephemeral bind (port 0, e.g. glibc's resolver or a client choosing its
// source port) is not a listening service. The VM end-to-end run (E2E-C)
// learned "listen:tcp:0" for a pure client; a hand-sealed policy built from
// that item would grant a listener on port 0. A real port is still learned.
func TestUnitLearningIgnoresEphemeralBind(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 5, 0, 0, time.UTC)
	const path = "/xhelix.slice/xhelix-project1.slice/app.service"
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver, DenyJudge: func() DenyJudge { return fakeJudge{} }})
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "0", "family": "0"}), denyObs(path))
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "9201", "protocol": "tcp"}), denyObs(path))
	w := onlyWindow(t, a.FlushAll())
	if _, ok := w.ListenPorts["tcp:0"]; ok {
		t.Error("an ephemeral bind (port 0) was learned as a listener")
	}
	if _, ok := w.ListenPorts["tcp:9201"]; !ok {
		t.Error("a real listen port was not learned")
	}
}
