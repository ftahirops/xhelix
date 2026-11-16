package intel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sourceClock(m *Manager) (*time.Time, *uint64) {
	wall := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	boot := uint64(time.Hour)
	m.wallNow = func() time.Time { return wall }
	m.bootNow = func() (uint64, error) { return boot, nil }
	return &wall, &boot
}
func TestRequiredSourceFailureFreshnessAndRecovery(t *testing.T) {
	var body atomic.Value
	body.Store("203.0.113.7\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body.Load().(string))) }))
	defer srv.Close()
	m := NewManager(nil, "", nil)
	wall, boot := sourceClock(m)
	policy := []SourceRequirement{{Name: "feed:fixture", MaxAge: time.Minute}}
	if m.AdmissionEvidence(policy).Ready {
		t.Fatal("missing source qualified")
	}
	feed := Feed{Name: "fixture", URL: srv.URL}
	refresh := func() {
		t.Helper()
		if err := m.refreshFeed(context.Background(), feed); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	first := m.AdmissionEvidence(policy)
	if !first.Ready || len(first.Hash) != 64 {
		t.Fatalf("fresh source denied: %+v", first)
	}
	for _, data := range []string{"", "# only comments\n", "203.0.114.7\nnot-an-indicator\n"} {
		body.Store(data)
		if err := m.refreshFeed(context.Background(), feed); err == nil {
			t.Fatal("empty/malformed source accepted")
		}
		if m.AdmissionEvidence(policy).Ready {
			t.Fatal("failed source remained eligible")
		}
		if !m.IsBad(net.ParseIP("203.0.113.7")) || m.IsBad(net.ParseIP("203.0.114.7")) {
			t.Fatal("failure corrupted negative evidence")
		}
	}
	body.Store("203.0.113.7\n")
	refresh()
	if got := m.AdmissionEvidence(policy); !got.Ready || got.Hash == first.Hash {
		t.Fatal("fresh success did not replace failed source revision")
	}
	*wall = wall.Add(time.Minute)
	*boot += uint64(time.Minute)
	if m.AdmissionEvidence(policy).Ready {
		t.Fatal("expired source remained eligible")
	}
	refresh()
	if !m.AdmissionEvidence(policy).Ready {
		t.Fatal("fresh recovery denied")
	}
	// Boot clock alone ages data even when wall time has not advanced.
	*boot += uint64(time.Minute)
	if m.AdmissionEvidence(policy).Ready {
		t.Fatal("boot expiry ignored")
	}
}
func TestRequiredSourcePolicyClockAndClose(t *testing.T) {
	var absent *Manager
	if !absent.AdmissionEvidence(nil).Ready || absent.AdmissionEvidence([]SourceRequirement{{Name: "static:operator", MaxAge: time.Minute}}).Ready {
		t.Fatal("optional and missing-required semantics confused")
	}
	for _, p := range [][]SourceRequirement{{{Name: "feed:", MaxAge: time.Minute}}, {{Name: "feed:a", MaxAge: time.Second}}, {{Name: "feed:a", MaxAge: time.Minute}, {Name: "feed:a", MaxAge: time.Hour}}} {
		if ValidateSourceRequirements(p) == nil {
			t.Fatal("invalid policy accepted")
		}
	}
	m := NewManager(nil, "", nil)
	wall, boot := sourceClock(m)
	req := []SourceRequirement{{Name: "feed:fixture", MaxAge: time.Minute}}
	m.recordFeedState(Feed{Name: "fixture"}, *wall, *boot, strings.Repeat("a", 64), nil, nil)
	first := m.AdmissionEvidence(req)
	if !first.Ready {
		t.Fatal(first)
	}
	req[0].MaxAge = time.Hour
	if next := m.AdmissionEvidence(req); !next.Ready || next.Hash == first.Hash {
		t.Fatal("policy age not bound")
	}
	*wall = wall.Add(-time.Second)
	if m.AdmissionEvidence(req).Ready {
		t.Fatal("clock regression accepted")
	}
	*wall = wall.Add(time.Hour)
	if m.AdmissionEvidence(req).Ready {
		t.Fatal("clock failure did not latch")
	}
	m = NewManager(nil, "", nil)
	wall, boot = sourceClock(m)
	m.recordFeedState(Feed{Name: "fixture"}, *wall, *boot, "hash", nil, nil)
	if err := m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.AdmissionEvidence(req).Ready {
		t.Fatal("closed manager qualified")
	}
	m = NewManager(nil, "", nil)
	sourceClock(m)
	m.bootNow = func() (uint64, error) { return 0, errors.New("sensitive clock detail") }
	if e := m.AdmissionEvidence(req); e.Ready || strings.Contains(strings.Join(e.Blockers, ""), "sensitive") {
		t.Fatal("bad clock qualified or leaked detail")
	}
}
