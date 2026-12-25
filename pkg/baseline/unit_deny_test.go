package baseline

import (
	"testing"
	"time"
)

// fakeJudge stands in for pkg/cagedeny.Ledger.
type fakeJudge struct {
	denied map[string]bool // "workload|ip|port"
	bind   map[string]bool // "workload|port"
	proto  map[string]bool // "workload|ip|port|proto"
}

func (f fakeJudge) DeniedOnlyProto(w, ip string, port uint16, proto string) bool {
	if f.proto != nil {
		return f.proto[w+"|"+ip+"|"+itoa(int(port))+"|"+proto]
	}
	return f.denied[w+"|"+ip+"|"+itoa(int(port))]
}

func (f fakeJudge) DeniedOnly(w, ip string, port uint16) bool {
	return f.denied[w+"|"+ip+"|"+itoa(int(port))]
}
func (f fakeJudge) DeniedBindOnly(w string, port uint16) bool {
	return f.bind[w+"|"+itoa(int(port))]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func denyObs(path string) UnitObservation {
	return UnitObservation{CGroupClass: "system", CGroupPath: path, ExeSHA256: testSHA, ShaSource: "exec_bound", ExePath: "/usr/bin/app"}
}

func feedNet(a *Aggregator, at time.Time, path, ip, port string) {
	ev := unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": ip, "dst_port": port, "protocol": "tcp", "src_port": "40000"})
	a.ObserveUnit(ev, denyObs(path))
}

// A destination the cage only ever denied must not be learned; an allowed
// one, and a mixed one (at least one attempt succeeded), must be.
func TestFlushDropsDestinationsTheCageOnlyDenied(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	const path = "/xhelix.slice/xhelix-project1.slice/app.service"
	judge := fakeJudge{
		denied: map[string]bool{"project1|1.0.0.1|443": true, "project1|8.8.8.8|53": true},
		bind:   map[string]bool{"project1|9999": true},
	}
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver, DenyJudge: func() DenyJudge { return judge }})
	feedNet(a, at, path, "1.1.1.1", "443") // allowed
	feedNet(a, at, path, "9.9.9.9", "53")  // mixed: the judge says not denied-only
	for i := 0; i < 3; i++ {
		feedNet(a, at, path, "1.0.0.1", "443") // denied only
		feedNet(a, at, path, "8.8.8.8", "53")  // denied only
	}
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "9999", "protocol": "tcp"}), denyObs(path))
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "8080", "protocol": "tcp"}), denyObs(path))
	w := onlyWindow(t, a.FlushAll())
	if w.Binary != "workload:project1" {
		t.Fatalf("window is for %q", w.Binary)
	}
	for _, gone := range []string{"1.0.0.1|443|tcp", "8.8.8.8|53|tcp"} {
		if _, ok := w.NetOut[gone]; ok {
			t.Errorf("denied-only destination %s was learned", gone)
		}
	}
	for _, kept := range []string{"1.1.1.1|443|tcp", "9.9.9.9|53|tcp"} {
		if _, ok := w.NetOut[kept]; !ok {
			t.Errorf("destination %s was dropped", kept)
		}
	}
	if _, ok := w.ListenPorts["tcp:9999"]; ok {
		t.Error("a listen port the cage refused was learned")
	}
	if _, ok := w.ListenPorts["tcp:8080"]; !ok {
		t.Error("an allowed listen port was dropped")
	}
	if w.DeniedNotLearned["1.0.0.1|443|tcp"] != 3 || w.DeniedNotLearned["8.8.8.8|53|tcp"] != 3 || w.DeniedNotLearned["bind|9999"] != 1 {
		t.Errorf("the dropped attempts must stay visible: %v", w.DeniedNotLearned)
	}
	for k := range w.Endpoints {
		if k == EndpointKey("1.0.0.1", "443") || k == EndpointKey("8.8.8.8", "53") {
			t.Errorf("cohort endpoint %s of a denied destination survived", k)
		}
	}
}

// Without a judge nothing changes (observe mode, no cage armed, or a daemon
// without the ledger): the same events are learned.
func TestFlushWithoutJudgeLearnsEverything(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver})
	feedNet(a, at, "/xhelix.slice/xhelix-project1.slice/app.service", "1.0.0.1", "443")
	w := onlyWindow(t, a.FlushAll())
	if _, ok := w.NetOut["1.0.0.1|443|tcp"]; !ok || len(w.DeniedNotLearned) != 0 {
		t.Fatalf("no judge must mean no change: %v %v", w.NetOut, w.DeniedNotLearned)
	}
}

// The judge is per workload: a destination denied for one workload is still
// learned by another, and unit (non-workload) profiles are never judged.
func TestJudgeAppliesOnlyToTheWorkloadItWasAskedFor(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	judge := fakeJudge{denied: map[string]bool{"project1|1.0.0.1|443": true}}
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver, DenyJudge: func() DenyJudge { return judge }})
	feedNet(a, at, "/xhelix.slice/xhelix-project2.slice/app.service", "1.0.0.1", "443")
	feedNet(a, at, "/system.slice/nginx.service", "1.0.0.1", "443")
	for _, w := range a.FlushAll() {
		if _, ok := w.NetOut["1.0.0.1|443|tcp"]; !ok {
			t.Errorf("%s lost a destination it was never denied", w.Binary)
		}
	}
}

// The normal path: a window older than the keep horizon leaves through
// FlushReady, not FlushAll, and must be pruned there too.
func TestFlushReadyPrunesToo(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	judge := fakeJudge{denied: map[string]bool{"project1|1.0.0.1|443": true}}
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver, DenyJudge: func() DenyJudge { return judge }})
	feedNet(a, at, "/xhelix.slice/xhelix-project1.slice/app.service", "1.0.0.1", "443")
	feedNet(a, at, "/xhelix.slice/xhelix-project1.slice/app.service", "1.1.1.1", "443")
	w := onlyWindow(t, a.FlushReady(at.Add(5*time.Hour)))
	if w.NetOut["1.0.0.1|443|tcp"] != nil || w.NetOut["1.1.1.1|443|tcp"] == nil {
		t.Fatalf("FlushReady did not prune: %v", w.NetOut)
	}
}

// A judge that appears later (daemon wiring is late bound) and a nil judge
// func result must both be safe.
func TestNilJudgeResultIsSafe(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver, DenyJudge: func() DenyJudge { return nil }})
	feedNet(a, at, "/xhelix.slice/xhelix-project1.slice/app.service", "1.0.0.1", "443")
	if w := onlyWindow(t, a.FlushAll()); w.NetOut["1.0.0.1|443|tcp"] == nil {
		t.Fatal("nil judge dropped data")
	}
}
