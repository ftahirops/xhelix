package requestscope

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/proctree"
)

func ref(pid uint32, start uint64) WorkerRef {
	return WorkerRef{ID: proctree.ProcessIdentity{BootID: "b", PID: pid, StartBootNS: start}, CGroupID: 7}
}

func TestSerialRequestsReplace(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	var prevRID string
	for i := 1; i <= 50; i++ {
		if tr.OnBegin(w, 0, 1).Ambiguous {
			t.Fatal("serial begin flagged overlap")
		}
		d := tr.OnParams(w, 0, true, true, 0)
		if d.Kind != ParamsNewRequest || d.Seq != uint64(i) || d.RID == prevRID {
			t.Fatalf("req %d: %+v prev %q", i, d, prevRID)
		}
		prevRID = d.RID
		tr.Commit(w, lineage.LineageID(1000+i), d.RID, "/x", "GET", uint64(i)*10, 0)
		if st, root := tr.State(w.ID); st != WorkerActive || root != lineage.LineageID(1000+i) {
			t.Fatalf("state %v root %d", st, root)
		}
		tr.OnEnd(w, 0, 1)
		if st, root := tr.State(w.ID); st != WorkerTail || root != lineage.LineageID(1000+i) {
			t.Fatalf("after end: %v %d", st, root)
		}
	}
	if s := tr.Stats(); s.RequestsSeen != 50 || s.RequestsAttached != 50 || s.Overlaps != 0 {
		t.Fatalf("%+v", s)
	}
}

// A BEGIN with a different id while a request is open is SUSPECT: the request
// is demoted to tail but its root is kept (a forged BEGIN must not blind the
// worker). A PARAMS that follows makes the interval ambiguous; END ends it, so a
// forged id never survives across requests.
func TestSuspectOverlapBoundedAndNeverBlindsOnForgedBegin(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 0)
	if bd := tr.OnBegin(w, 0, 2); bd.Ambiguous || bd.Detach {
		t.Fatalf("forged BEGIN id 2 must neither blind nor detach: %+v", bd)
	}
	if st, root := tr.State(w.ID); st != WorkerTail || root != 11 {
		t.Fatalf("worker must keep request 1's root (as tail): %v %d", st, root)
	}
	if tr.Stats().BeginSuspectOverlap != 1 {
		t.Fatal("begin_suspect_overlap not counted")
	}
	// the real END of request 1 ends the suspect interval: the forged id does
	// not survive, and the next request is attributed normally.
	tr.OnEnd(w, 0, 1)
	tr.OnBegin(w, 0, 1)
	d2 := tr.OnParams(w, 0, true, true, 50)
	if d2.Kind != ParamsNewRequest {
		t.Fatalf("next request after a forged BEGIN must open normally: %+v", d2)
	}
}

func TestSuspectBeginFollowedByParamsIsAmbiguousThenExpires(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 0)
	tr.OnBegin(w, 0, 2) // suspect
	if d := tr.OnParams(w, 0, true, true, 9); d.Kind != ParamsAmbiguous {
		t.Fatalf("PARAMS after a different-id BEGIN with request 1 open: %+v", d)
	}
	if st, _ := tr.State(w.ID); st != WorkerAmbiguous {
		t.Fatalf("state %v", st)
	}
	// a lost END must not blind the worker for good: the next BEGIN after a
	// PARAMS inside the ambiguity expires it.
	if bd := tr.OnBegin(w, 0, 1); bd.Ambiguous {
		t.Fatalf("next BEGIN after a PARAMS inside the interval must expire it: %+v", bd)
	}
	if tr.Stats().OverlapExpired != 1 {
		t.Fatal("expiry not counted")
	}
	if d := tr.OnParams(w, 0, true, true, 20); d.Kind != ParamsNewRequest {
		t.Fatalf("worker not recovered: %+v", d)
	}
	// and an END ends an ambiguity too
	tr.Commit(w, 12, "x", "/b", "GET", 20, 0)
	tr.OnBegin(w, 0, 3)
	tr.OnParams(w, 0, true, true, 30)
	tr.OnBegin(w, 0, 4)
	tr.OnEnd(w, 0, 3)
	if st, _ := tr.State(w.ID); st == WorkerAmbiguous {
		t.Fatal("END must close the ambiguity interval")
	}
}

// A forged END only demotes to tail and is counted.
func TestForgedEndOnlyMovesToTail(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 0)
	tr.OnEnd(w, 0, 77) // matches nothing outstanding
	if st, root := tr.State(w.ID); st != WorkerTail || root != 11 {
		t.Fatalf("forged END must demote to tail but keep the root: %v %d", st, root)
	}
	if tr.Stats().EndSuspect != 1 {
		t.Fatal("end_suspect not counted")
	}
}

// Two threads (two connections) both using requestId 1: the worker is
// non_serial_worker, ambiguous, never a wrong root.
func TestNonSerialWorkerTwoThreadsSameRequestID(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 101, 1)
	d := tr.OnParams(w, 101, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 0)
	if bd := tr.OnBegin(w, 102, 1); !bd.Ambiguous {
		t.Fatalf("second thread's BEGIN must make the worker ambiguous: %+v", bd)
	}
	if st, root := tr.State(w.ID); st != WorkerAmbiguous || root != 0 {
		t.Fatalf("state %v root %d", st, root)
	}
	if d := tr.OnParams(w, 102, true, true, 9); d.Kind != ParamsAmbiguous {
		t.Fatalf("params from thread 2: %+v", d)
	}
	tr.OnEnd(w, 101, 1)
	tr.OnEnd(w, 102, 1)
	if st, _ := tr.State(w.ID); st != WorkerAmbiguous {
		t.Fatal("a non-serial worker stays ambiguous for life")
	}
	if s := tr.Stats(); s.NonSerialWorker != 1 {
		t.Fatalf("non_serial_worker=%d", s.NonSerialWorker)
	}
}

// BEGIN after END detaches; a lost PARAMS must leave the worker unrooted, never
// the tail of the previous request.
func TestBeginAfterEndDetachesAndLostParamsIsUnrooted(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 0)
	tr.OnEnd(w, 0, 1)
	if st, root := tr.State(w.ID); st != WorkerTail || root != 11 {
		t.Fatalf("between END and BEGIN the worker is in tail: %v %d", st, root)
	}
	if bd := tr.OnBegin(w, 0, 1); !bd.Detach {
		t.Fatalf("BEGIN after END must detach the previous root: %+v", bd)
	}
	if st, root := tr.State(w.ID); st != WorkerUnrooted || root != 0 {
		t.Fatalf("BEGIN then lost PARAMS must be unrooted, not tail of N: %v %d", st, root)
	}
	tr.OnBegin(w, 0, 1) // the next BEGIN finds the previous PARAMS never came
	if tr.Stats().BeginWithoutParams != 1 {
		t.Fatal("begin_without_params not counted")
	}
}

// A child created during a rootless request must not resolve to the previous
// request's root.
func TestRootAtRootlessRequestIsFoundZero(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 100)
	tr.Commit(w, 11, d.RID, "/a", "GET", 100, 0)
	tr.OnEnd(w, 0, 1)
	tr.OnBegin(w, 0, 1)
	tr.OnParams(w, 0, true, false, 200) // request 2: no host -> never committed
	tr.NoRoot(w)
	if got, ok := tr.RootAt(w.ID, 250); !ok || got != 0 {
		t.Fatalf("RootAt during a rootless request = %d,%v want 0,true", got, ok)
	}
	if got, ok := tr.RootAt(w.ID, 150); !ok || got != 11 {
		t.Fatalf("RootAt during request 1 = %d,%v", got, ok)
	}
}

// A hostless PARAMS following a rooted PARAMS of the same open request is a
// continuation and must not detach the good root.
func TestHostlessParamsAfterRootedParamsIsContinuation(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 0)
	if d := tr.OnParams(w, 0, true, false, 6); d.Kind != ParamsContinuation {
		t.Fatalf("hostless PARAMS inside an open rooted request: %+v", d)
	}
	if st, root := tr.State(w.ID); st != WorkerActive || root != 11 {
		t.Fatalf("root must survive: %v %d", st, root)
	}
	// first PARAMS of a request without host is NOT a continuation
	tr.OnEnd(w, 0, 1)
	tr.OnBegin(w, 0, 1)
	if d := tr.OnParams(w, 0, true, false, 20); d.Kind != ParamsNewRequest {
		t.Fatalf("first PARAMS of a request: %+v", d)
	}
}

func TestUnitRootRememberedAcrossDetach(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 777)
	tr.OnEnd(w, 0, 1)
	tr.OnBegin(w, 0, 1)
	if got := tr.WorkerUnitRoot(w.ID); got != 777 {
		t.Fatalf("unit root lost after detach: %d", got)
	}
}

func TestRootEvictionLRUByActivityAndInUse(t *testing.T) {
	tr := NewWithCaps(0, 3)
	now := time.Unix(1000, 0)
	tr.now = func() time.Time { return now }
	w := ref(1, 100)
	var roots []lineage.LineageID
	for i := 1; i <= 3; i++ {
		tr.OnBegin(w, 0, 1)
		d := tr.OnParams(w, 0, true, true, uint64(i))
		tr.Commit(w, lineage.LineageID(i), d.RID, "/x", "GET", uint64(i), 0)
		roots = append(roots, lineage.LineageID(i))
		tr.OnEnd(w, 0, 1)
	}
	now = now.Add(time.Hour)
	// touch the OLDEST root (a long-lived child still emitting events)
	if _, ok := tr.RootRecord(1); !ok {
		t.Fatal("root 1 missing")
	}
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 10)
	tr.Commit(w, 4, d.RID, "/x", "GET", 10, 0)
	if _, ok := tr.RootRecord(1); !ok {
		t.Fatal("the recently active root must survive eviction (LRU by activity, not FIFO)")
	}
	if _, ok := tr.RootRecord(2); ok {
		t.Fatal("least recently active root should be evicted")
	}
	if s := tr.Stats(); s.RootsEvicted != 1 || s.RootsEvictedInUse != 0 {
		t.Fatalf("%+v", s)
	}
	// evicting a root touched a moment ago counts as in-use
	now = now.Add(time.Second)
	tr.RootRecord(3)
	tr.OnEnd(w, 0, 1)
	tr.OnBegin(w, 0, 1)
	d = tr.OnParams(w, 0, true, true, 20)
	tr.Commit(w, 5, d.RID, "/x", "GET", 20, 0)
	tr.OnEnd(w, 0, 1)
	tr.OnBegin(w, 0, 1)
	d = tr.OnParams(w, 0, true, true, 30)
	tr.Commit(w, 6, d.RID, "/x", "GET", 30, 0)
	if tr.Stats().RootsEvictedInUse == 0 {
		t.Fatal("roots_evicted_in_use not counted")
	}
	_ = roots
}

func TestOldTailDescendantHorizon(t *testing.T) {
	tr := New()
	tr.SetOldTailAfter(time.Minute)
	now := time.Unix(1000, 0)
	tr.now = func() time.Time { return now }
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a", "GET", 5, 0)
	tr.OnEnd(w, 0, 1)
	rec, _ := tr.RootRecord(11)
	if tr.OldTail(rec) {
		t.Fatal("fresh tail is not old")
	}
	now = now.Add(2 * time.Minute)
	if !tr.OldTail(rec) {
		t.Fatal("tail older than the horizon must be old")
	}
}

func TestRouteSanitizedAndNormalized(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	d := tr.OnParams(w, 0, true, true, 5)
	tr.Commit(w, 11, d.RID, "/a/\x1b[31mred\x00?token=SECRET", "GET\n", 5, 0)
	rec, _ := tr.RootRecord(11)
	if rec.Route != "/a/red" || rec.Method != "" {
		t.Fatalf("route=%q method=%q", rec.Route, rec.Method)
	}
	if got := NormalizeRoute("/u/12345/orders/3f2a9c1b-0000-1111-2222-333344445555/x"); got != "/u/{id}/orders/{id}/x" {
		t.Fatalf("norm=%q", got)
	}
}

// nginx always reuses requestId 1: a missed END marker must not be treated as
// multiplexing; it is counted.
func TestSameRequestIDWithoutEndIsSequential(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	tr.OnParams(w, 0, true, true, 0)
	if tr.OnBegin(w, 0, 1).Ambiguous {
		t.Fatal("same requestId reuse flagged as overlap")
	}
	if tr.Stats().BeginWithoutEnd != 1 {
		t.Fatal("missed END not counted")
	}
}

// A PARAMS record WITH identity opens a request even when its BEGIN was lost;
// only an identity-less record after a consumed BEGIN is a continuation.
func TestParamsContinuationVsLostBegin(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	tr.OnBegin(w, 0, 1)
	if d := tr.OnParams(w, 0, true, true, 0); d.Kind != ParamsNewRequest {
		t.Fatal("first params")
	}
	if d := tr.OnParams(w, 0, false, false, 0); d.Kind != ParamsContinuation {
		t.Fatalf("second record without identity: %+v", d)
	}
	if d := tr.OnParams(w, 0, true, true, 0); d.Kind != ParamsNewRequest {
		t.Fatalf("params with identity and a lost BEGIN must open a new request: %+v", d)
	}
	if tr.Stats().ParamsWithoutBegin != 1 {
		t.Fatal("lost BEGIN not counted")
	}
}

func TestRootAtUsesSpawnTime(t *testing.T) {
	tr := New()
	w := ref(1, 100)
	for i, start := range []uint64{100, 200, 300} {
		tr.OnBegin(w, 0, 1)
		d := tr.OnParams(w, 0, true, true, 0)
		tr.Commit(w, lineage.LineageID(10+i), d.RID, "", "", start, 0)
		tr.OnEnd(w, 0, 1)
	}
	for _, c := range []struct {
		at   uint64
		want lineage.LineageID
		ok   bool
	}{{99, 0, false}, {100, 10, true}, {250, 11, true}, {300, 12, true}, {9999, 12, true}} {
		if got, ok := tr.RootAt(w.ID, c.at); got != c.want || ok != c.ok {
			t.Fatalf("RootAt(%d)=%d,%v want %d,%v", c.at, got, ok, c.want, c.ok)
		}
	}
}

func TestUniqueRIDAcrossGenerationsAndBounds(t *testing.T) {
	a := UniqueRID("f", proctree.ProcessIdentity{PID: 5, StartBootNS: 1}, 1)
	b := UniqueRID("f", proctree.ProcessIdentity{PID: 5, StartBootNS: 2}, 1)
	if a == b {
		t.Fatal("pid reuse must change the id")
	}
	tr := NewWithCaps(2, 3)
	for i := uint32(1); i <= 5; i++ {
		w := ref(i, uint64(i))
		tr.OnBegin(w, 0, 1)
		d := tr.OnParams(w, 0, true, true, 0)
		tr.Commit(w, lineage.LineageID(i), d.RID, "", "", 1, 0)
	}
	s := tr.Stats()
	if s.WorkersTracked != 2 || s.WorkersEvicted != 3 || s.RootsEvicted != 2 {
		t.Fatalf("bounds %+v", s)
	}
	tr.OnExit(ref(5, 5).ID)
	if tr.IsWorker(ref(5, 5).ID) {
		t.Fatal("worker not dropped on exit")
	}
	if _, ok := tr.RootRecord(5); !ok {
		t.Fatal("root record must outlive the worker (children keep their phase)")
	}
}
