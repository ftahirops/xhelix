package correlator

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestSequenceCorrelationFires(t *testing.T) {
	var fires atomic.Uint64
	eng, err := New(func(model.Alert) { fires.Add(1) })
	if err != nil {
		t.Fatal(err)
	}

	rule := Rule{
		ID:          "ssh_then_curl",
		Desc:        "ssh login then curl spawn within 60s",
		SeverityRaw: "high",
		Window:      time.Minute,
		GroupBy:     []string{"src_ip"},
		Steps: []Step{
			{Select: `event.sensor == "identity.sshd" && event.tags["outcome"] == "success"`,
				Within: time.Minute},
			{Select: `event.sensor == "ebpf.proc" && event.comm == "curl"`,
				Within: time.Minute},
		},
	}
	if err := eng.Load([]Rule{rule}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	now := time.Now()

	// Step 0: ssh accepted
	ev1 := model.NewEvent("identity.sshd", model.SeverityInfo)
	ev1.Time = now
	ev1.Tags["outcome"] = "success"
	ev1.Tags["user"] = "alice"
	ev1.Tags["src_ip"] = "198.51.100.5"
	eng.Ingest(ctx, ev1)
	if fires.Load() != 0 {
		t.Fatal("fired prematurely")
	}

	// Step 1: curl runs
	ev2 := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev2.Time = now.Add(5 * time.Second)
	ev2.Comm = "curl"
	eng.Ingest(ctx, ev2)

	if fires.Load() != 1 {
		t.Errorf("expected 1 incident, got %d", fires.Load())
	}
}

// TestWindowlessSessionReclaimed verifies that a rule with no `window` does not
// leak sessions forever — the defaultSessionTTL backstop reclaims them.
func TestWindowlessSessionReclaimed(t *testing.T) {
	eng, _ := New(func(model.Alert) {})

	// No Window and no per-step Within: without the backstop this session
	// would live until process exit.
	rule := Rule{
		ID:          "leaky",
		SeverityRaw: "warn",
		GroupBy:     []string{"src_ip"},
		Steps: []Step{
			{Select: `event.sensor == "a"`},
			{Select: `event.sensor == "b"`},
		},
	}
	_ = eng.Load([]Rule{rule})

	ctx := context.Background()
	t0 := time.Now()

	a := model.NewEvent("a", model.SeverityInfo)
	a.Time = t0
	a.Tags["src_ip"] = "198.51.100.9"
	eng.Ingest(ctx, a)

	if len(eng.sessions) != 1 {
		t.Fatalf("expected 1 open session, got %d", len(eng.sessions))
	}

	// An unrelated event past the TTL should trigger reclamation.
	tick := model.NewEvent("z", model.SeverityInfo)
	tick.Time = t0.Add(defaultSessionTTL + time.Minute)
	eng.Ingest(ctx, tick)

	if len(eng.sessions) != 0 {
		t.Errorf("window-less session not reclaimed after TTL; sessions=%d", len(eng.sessions))
	}
}

func TestGroupKeyIsDeterministic(t *testing.T) {
	m := map[string]string{"b": "2", "a": "1", "c": "3"}
	got := groupKeyString(m)
	want := "a=1;b=2;c=3;"
	if got != want {
		t.Errorf("groupKeyString = %q, want %q", got, want)
	}
}

func TestCorrelationExpires(t *testing.T) {
	var fires atomic.Uint64
	eng, _ := New(func(model.Alert) { fires.Add(1) })

	rule := Rule{
		ID:          "expire",
		SeverityRaw: "warn",
		Window:      time.Minute,
		Steps: []Step{
			{Select: `event.sensor == "a"`, Within: time.Minute},
			{Select: `event.sensor == "b"`, Within: time.Minute},
		},
	}
	_ = eng.Load([]Rule{rule})

	ctx := context.Background()
	t0 := time.Now()

	a := model.NewEvent("a", model.SeverityInfo)
	a.Time = t0
	eng.Ingest(ctx, a)

	// Now elapsed time exceeds the window; an unrelated tick prunes.
	other := model.NewEvent("z", model.SeverityInfo)
	other.Time = t0.Add(2 * time.Minute)
	eng.Ingest(ctx, other)

	// Then the second step arrives — but the session already expired.
	b := model.NewEvent("b", model.SeverityInfo)
	b.Time = t0.Add(2 * time.Minute).Add(time.Second)
	eng.Ingest(ctx, b)

	if fires.Load() != 0 {
		t.Errorf("rule should not have fired after window; fires=%d", fires.Load())
	}
}

// P2b-H: group_by [incident_key] scopes a sequence to one causal chain. A step-1
// event of a DIFFERENT chain (same cgroup/pid) or of an unrooted process must
// not complete another chain's session.
func TestGroupByIncidentKeyScopesToChain(t *testing.T) {
	var fires atomic.Uint64
	eng, _ := New(func(model.Alert) { fires.Add(1) })
	rule := Rule{ID: "chain_seq", SeverityRaw: "high", Window: time.Minute, GroupBy: []string{"incident_key"},
		Steps: []Step{
			{Select: `event.sensor == "ebpf.proc" && event.comm == "curl"`, Within: time.Minute},
			{Select: `event.sensor == "ebpf.net"`, Within: time.Minute},
		}}
	if err := eng.Load([]Rule{rule}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()
	mk := func(sensor, comm, chain string, at time.Duration) model.Event {
		e := model.NewEvent(sensor, model.SeverityInfo)
		e.Time = now.Add(at)
		e.Comm = comm
		e.PID, e.CGroupID = 5, 9
		if chain != "" {
			e.Tags["chain_id"] = chain
		}
		return e
	}
	eng.Ingest(ctx, mk("ebpf.proc", "curl", "aaaaaaaaaaaaaaaa", 0))
	eng.Ingest(ctx, mk("ebpf.net", "x", "bbbbbbbbbbbbbbbb", time.Second)) // other chain
	eng.Ingest(ctx, mk("ebpf.net", "x", "", 2*time.Second))              // unrooted, same cgroup+pid
	if fires.Load() != 0 {
		t.Fatalf("other chain / unrooted event completed a chain's session (%d)", fires.Load())
	}
	eng.Ingest(ctx, mk("ebpf.net", "x", "aaaaaaaaaaaaaaaa", 3*time.Second))
	if fires.Load() != 1 {
		t.Fatalf("the same chain must complete it, fires=%d", fires.Load())
	}
	// an unrooted event opens a session only in its own FALLBACK namespace
	// (cgroup key), which no chain event can ever advance...
	eng.Ingest(ctx, mk("ebpf.proc", "curl", "", 4*time.Second))
	if eng.SessionCount() != 1 {
		t.Fatalf("fallback-keyed session expected, sessions=%d", eng.SessionCount())
	}
	eng.Ingest(ctx, mk("ebpf.net", "x", "aaaaaaaaaaaaaaaa", 5*time.Second))
	if fires.Load() != 1 {
		t.Fatalf("a chain event must not advance the fallback session, fires=%d", fires.Load())
	}
	// ...and an event with no usable identity at all opens nothing.
	e := model.NewEvent("ebpf.proc", model.SeverityInfo)
	e.Time, e.Comm = now.Add(6*time.Second), "curl"
	before := eng.SessionCount()
	eng.Ingest(ctx, e)
	if eng.SessionCount() != before {
		t.Fatal("a key-less event must not open a chain-scoped session")
	}
}

func TestIncidentKeyNeverGroupsSensorBuckets(t *testing.T) {
	ev := model.NewEvent("fim", model.SeverityWarn) // no pid, cgroup, chain
	if v := groupValue(ev, "incident_key"); v != "" {
		t.Fatalf("identity-less alerts of one sensor are not a causal group, got %q", v)
	}
	ev.CGroupID = 9
	if v := groupValue(ev, "incident_key"); v != "cg:9" {
		t.Fatalf("labelled cgroup fallback unchanged: %q", v)
	}
}
