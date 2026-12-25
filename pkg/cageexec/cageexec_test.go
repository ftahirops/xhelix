package cageexec

import (
	"errors"
	"testing"
)

const (
	slice = "/xhelix.slice/xhelix-app.slice"
	shaA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func hashOf(s string) func() (string, error) { return func() (string, error) { return s, nil } }

func newEngine(m Mode) *Engine {
	e := New(m)
	e.Set("app", slice, []Entry{{Path: "/usr/bin/app", SHA256: shaA}})
	return e
}

func TestAllowedBinaryRuns(t *testing.T) {
	e := newEngine(Enforce)
	if ok, ev := e.Judge(10, slice+"/app.service", "/usr/bin/app", hashOf(shaA)); !ok || ev != nil {
		t.Fatalf("listed binary refused: %v %+v", ok, ev)
	}
}

func TestDroppedBinaryRefusedWithEvent(t *testing.T) {
	e := newEngine(Enforce)
	ok, ev := e.Judge(10, slice, "/tmp/dropped", hashOf(shaA))
	if ok || ev == nil || ev.Reason != "not_in_allowlist" || !ev.Denied || ev.Workload != "app" {
		t.Fatalf("got %v %+v", ok, ev)
	}
}

func TestHashMismatchRefused(t *testing.T) {
	e := newEngine(Enforce)
	ok, ev := e.Judge(10, slice, "/usr/bin/app", hashOf(shaB))
	if ok || ev == nil || ev.Reason != "hash_mismatch" || ev.SHA256 != shaB {
		t.Fatalf("got %v %+v", ok, ev)
	}
}

func TestUnhashableAndUnresolvablePathFailClosed(t *testing.T) {
	e := newEngine(Enforce)
	if ok, ev := e.Judge(10, slice, "/usr/bin/app", func() (string, error) { return "", errors.New("io") }); ok || ev.Reason != "unhashable" {
		t.Fatalf("unhashable allowed: %v %+v", ok, ev)
	}
	if ok, ev := e.Judge(10, slice, "", hashOf(shaA)); ok || ev.Reason != "unresolvable_path" {
		t.Fatalf("empty path allowed: %v %+v", ok, ev)
	}
}

func TestDetectModeRecordsButAllows(t *testing.T) {
	e := newEngine(Detect)
	ok, ev := e.Judge(10, slice, "/tmp/dropped", hashOf(shaA))
	if !ok || ev == nil || ev.Denied {
		t.Fatalf("detect mode must allow and report: %v %+v", ok, ev)
	}
}

func TestOutsideTheCageIsNotJudged(t *testing.T) {
	e := newEngine(Enforce)
	hashed := false
	ok, ev := e.Judge(10, "/system.slice/ssh.service", "/tmp/anything", func() (string, error) { hashed = true; return "", nil })
	if !ok || ev != nil || hashed {
		t.Fatalf("host exec judged: %v %+v hashed=%v", ok, ev, hashed)
	}
	// a sibling slice sharing the name prefix is not inside the cage
	if ok, _ := e.Judge(10, slice+"x", "/tmp/anything", hashOf(shaA)); !ok {
		t.Fatal("prefix-sharing sibling cgroup was judged")
	}
}

func TestUnreadableCgroupIsAllowedAndCounted(t *testing.T) {
	e := newEngine(Enforce)
	if ok, _ := e.Judge(10, "", "/tmp/x", hashOf(shaA)); !ok {
		t.Fatal("unattributable exec refused")
	}
	if e.Stats().Unattributed != 1 {
		t.Fatalf("stats %+v", e.Stats())
	}
}

func TestEmptyAllowListMeansNothingMayExec(t *testing.T) {
	e := New(Enforce)
	e.Set("app", slice, nil)
	if ok, _ := e.Judge(10, slice, "/usr/bin/app", hashOf(shaA)); ok {
		t.Fatal("empty allow-list allowed an exec")
	}
	e.Clear("app")
	if ok, _ := e.Judge(10, slice, "/usr/bin/app", hashOf(shaA)); !ok {
		t.Fatal("cleared workload still judged")
	}
}

func TestStats(t *testing.T) {
	e := newEngine(Enforce)
	e.Judge(1, slice, "/usr/bin/app", hashOf(shaA))
	e.Judge(1, slice, "/tmp/x", hashOf(shaA))
	e.Judge(1, "/other", "/bin/ls", hashOf(shaA))
	if s := e.Stats(); s.Seen != 3 || s.Caged != 2 || s.Allowed != 1 || s.Violations != 1 {
		t.Fatalf("%+v", s)
	}
}
