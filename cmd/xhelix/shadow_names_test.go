package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

type stubLookup struct{ ans map[string][]netip.Addr }

func (s *stubLookup) LookupAddrs(_ context.Context, host string) ([]netip.Addr, time.Duration, error) {
	return s.ans[host], time.Minute, nil
}

type stubUpdater struct{}

func (stubUpdater) ReplaceAllows(string, []egressguard.Endpoint) error { return nil }

func runWiredRefresh(t *testing.T, now time.Time, look *stubLookup) {
	t.Helper()
	o := cageRefresherOptions()
	o.Resolver = cagedns.NewResolver(cagedns.ResolverOptions{Lookup: look, Now: func() time.Time { return now }, RatePerSecond: 1000, Burst: 1000})
	o.Updater = stubUpdater{}
	o.Now = func() time.Time { return now }
	o.Policy = func(string) (cagedns.Allowed, error) {
		return cagedns.Allowed{Names: []cagedns.Name{{Host: "api.example.com", Port: 443, Proto: "tcp"}}, PolicyHash: "p"}, nil
	}
	o.Armed = func() []string { return []string{"dnsapp"} }
	ref, err := cagedns.NewRefresher(o)
	if err != nil {
		t.Fatal(err)
	}
	ref.Refresh(context.Background())
}

// The refresher the daemon builds feeds the SAME history the shadow gate is
// given: an applied answer is visible to the gate at its own time.
func TestShadowNamesWiredToRefresher(t *testing.T) {
	defer configureShadowNames(false, "", nil)
	configureShadowNames(true, t.TempDir(), nil)
	src := shadowNameSource()
	if src == nil {
		t.Fatal("enabled but the shadow gate gets no name source: named entries would still HOLD")
	}
	t0 := time.Unix(1_800_000_000, 0)
	look := &stubLookup{ans: map[string][]netip.Addr{"api.example.com": {netip.MustParseAddr("203.0.113.7")}}}
	runWiredRefresh(t, t0, look)
	got := src.ResolvedAddrs("api.example.com", 443, "tcp", t0.Add(time.Second))
	if len(got) != 1 || got[0].String() != "203.0.113.7" {
		t.Fatalf("applied answer not visible to the shadow gate: %v", got)
	}
	if got := src.ResolvedAddrs("other.example.com", 443, "tcp", t0.Add(time.Second)); len(got) != 0 {
		t.Fatalf("unrelated name resolved: %v", got)
	}
}

// With the wiring off the shadow gate gets NO source (named entries keep
// holding the gate) and the refresher records nothing.
func TestShadowNamesDisabledGivesNoSource(t *testing.T) {
	configureShadowNames(false, "", nil)
	if shadowNameSource() != nil {
		t.Fatal("disabled wiring still hands the shadow gate a name source")
	}
	if cageRefresherOptions().Recorder != nil {
		t.Fatal("disabled wiring still records")
	}
}

// The history survives a daemon restart (configure again over the same dir).
func TestShadowNamesSurviveRestart(t *testing.T) {
	defer configureShadowNames(false, "", nil)
	dir := t.TempDir()
	configureShadowNames(true, dir, nil)
	t0 := time.Unix(1_800_000_000, 0)
	look := &stubLookup{ans: map[string][]netip.Addr{"api.example.com": {netip.MustParseAddr("203.0.113.7")}}}
	runWiredRefresh(t, t0, look)
	if _, err := filepath.Glob(filepath.Join(dir, shadowNamesFile)); err != nil {
		t.Fatal(err)
	}
	configureShadowNamesAt(true, dir, nil, t0.Add(5*time.Minute)) // "restart"
	got := shadowNameSource().ResolvedAddrs("api.example.com", 443, "tcp", t0.Add(time.Second))
	if len(got) != 1 {
		t.Fatalf("history lost across restart: %v", got)
	}
}

func shadowHoldsNamed(t *testing.T) bool {
	t.Helper()
	pol := signedPolicyWithName("api.example.com")
	pol.SHA256 = strings.Repeat("ab", 32)
	pol.Hash = pol.ComputeHash()
	lookup := func(string, string, int) (cagepolicy.Policy, error) { return pol, nil }
	active := func(string, string) *cagepolicy.Policy { return &pol }
	svc, err := newShadowService(&unitLearning{dir: t.TempDir()}, "m1", cagepolicy.KeySigner{Priv: ed25519.NewKeyFromSeed(make([]byte, 32))}, lookup, active)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Start("workload:dnsapp", pol.SHA256, 1); err != nil {
		t.Fatal(err)
	}
	st, err := svc.Status("workload:dnsapp", pol.SHA256, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Report.Shadow == nil {
		t.Fatal("no shadow evidence in the report")
	}
	b, _ := json.Marshal(st.Report.Shadow.CannotShadow)
	return strings.Contains(string(b), "api.example.com")
}

// The shadow service built by the daemon is given the name source exactly when
// the wiring is on; off, the named entry is listed as unshadowable (HOLDS).
func TestShadowServiceGetsNamesOnlyWhenWired(t *testing.T) {
	configureShadowNames(false, "", nil)
	if !shadowHoldsNamed(t) {
		t.Fatal("wiring off: the named entry must be reported as not judgeable")
	}
	defer configureShadowNames(false, "", nil)
	configureShadowNames(true, t.TempDir(), nil)
	if shadowHoldsNamed(t) {
		t.Fatal("wiring on: the shadow service was not given the name history")
	}
}
