package shadowgate

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var wireT0 = time.Unix(1_800_000_000, 0)

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestRecordAppliedCoalescesIdenticalAnswersAndStaysBounded(t *testing.T) {
	h := &NameHistory{}
	a := addrs("203.0.113.7")
	for i := 0; i < 5*maxNameSnapshots; i++ {
		at := wireT0.Add(time.Duration(i) * time.Minute)
		if err := h.RecordApplied("w", "api.example.com", 443, "tcp", a, at, at.Add(time.Minute), nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(h.snaps[nameKey{"api.example.com", 443, "tcp"}]); n != 1 {
		t.Fatalf("identical answers must coalesce into one snapshot, got %d", n)
	}
	// the first window of the series is still judged against the original answer
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", wireT0.Add(30*time.Second)); len(got) != 1 {
		t.Fatalf("history lost: %v", got)
	}
}

func TestRecordAppliedDoesNotBridgeAGapLongerThanStale(t *testing.T) {
	h := &NameHistory{}
	a := addrs("203.0.113.7")
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", a, wireT0, wireT0.Add(time.Minute), nil)
	later := wireT0.Add(3 * time.Hour)
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", a, later, later.Add(time.Minute), nil)
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", wireT0.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("a gap with no recorded answer was bridged: %v", got)
	}
}

func TestRotationBlocksOldAddressAndAllowsNew(t *testing.T) {
	h := &NameHistory{}
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", addrs("203.0.113.7"), wireT0, wireT0.Add(time.Minute), nil)
	rot := wireT0.Add(10 * time.Minute)
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", addrs("203.0.113.8"), rot, rot.Add(time.Minute), nil)
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", rot.Add(time.Second)); len(got) != 1 || got[0].String() != "203.0.113.8" {
		t.Fatalf("after rotation: %v", got)
	}
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", wireT0.Add(time.Second)); len(got) != 1 || got[0].String() != "203.0.113.7" {
		t.Fatalf("before rotation (event time judging): %v", got)
	}
}

func TestRecordAppliedEmptyWithdrawsFromThatTime(t *testing.T) {
	h := &NameHistory{}
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", addrs("203.0.113.7"), wireT0, wireT0.Add(time.Hour), nil)
	w := wireT0.Add(time.Minute)
	if err := h.RecordApplied("w", "api.example.com", 443, "tcp", nil, w, w, nil); err != nil {
		t.Fatal(err)
	}
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", w.Add(time.Second)); len(got) != 0 {
		t.Fatalf("withdrawn answer still allowed: %v", got)
	}
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", wireT0.Add(time.Second)); len(got) != 1 {
		t.Fatalf("withdrawal rewrote the past: %v", got)
	}
}

func TestHistorySurvivesRestartBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	h := &NameHistory{Path: path}
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", addrs("203.0.113.7"), wireT0, wireT0.Add(time.Minute), nil)
	r := wireT0.Add(5 * time.Minute)
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", addrs("203.0.113.8"), r, r.Add(time.Minute), nil)

	h2 := &NameHistory{Path: path}
	if err := h2.Load(wireT0.Add(10 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := h2.ResolvedAddrs("api.example.com", 443, "tcp", wireT0.Add(time.Second)); len(got) != 1 || got[0].String() != "203.0.113.7" {
		t.Fatalf("restart lost the old answer: %v", got)
	}
	if got := h2.ResolvedAddrs("api.example.com", 443, "tcp", r.Add(time.Second)); len(got) != 1 || got[0].String() != "203.0.113.8" {
		t.Fatalf("restart lost the new answer: %v", got)
	}
}

func TestLoadFailsClosedOnDamageAndRefusesTrustedRestricted(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &NameHistory{Path: bad}
	if err := h.Load(wireT0); err == nil {
		t.Fatal("a damaged file must be reported")
	}
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", wireT0); len(got) != 0 {
		t.Fatalf("damaged file produced addresses: %v", got)
	}
	// a restricted address with no signed static entry behind it is dropped on load
	forged := filepath.Join(dir, "forged.json")
	doc := `{"v":1,"names":[{"host":"api.example.com","port":443,"proto":"tcp","snaps":[{"at":"` +
		wireT0.UTC().Format(time.RFC3339) + `","expires":"` + wireT0.Add(time.Hour).UTC().Format(time.RFC3339) +
		`","addrs":["127.0.0.1"]}]}]}`
	if err := os.WriteFile(forged, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	h = &NameHistory{Path: forged}
	_ = h.Load(wireT0.Add(time.Minute))
	if got := h.ResolvedAddrs("api.example.com", 443, "tcp", wireT0.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("restricted address accepted from file: %v", got)
	}
}

func TestLoadDropsSnapshotsFromTheFuture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	h := &NameHistory{Path: path}
	_ = h.RecordApplied("w", "api.example.com", 443, "tcp", addrs("203.0.113.7"), wireT0.Add(time.Hour), wireT0.Add(2*time.Hour), nil)
	h2 := &NameHistory{Path: path}
	_ = h2.Load(wireT0)
	if got := h2.ResolvedAddrs("api.example.com", 443, "tcp", wireT0.Add(90*time.Minute)); len(got) != 0 {
		t.Fatalf("future-dated snapshot kept: %v", got)
	}
}
