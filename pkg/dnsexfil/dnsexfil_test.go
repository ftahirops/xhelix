package dnsexfil

import (
	"encoding/base32"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func TestDetectsBase32Tunnel(t *testing.T) {
	d := New(Config{
		Window:              time.Minute,
		MinQueriesPerWindow: 30,
	})
	t0 := time.Now()
	r := rand.New(rand.NewSource(1))
	var v *Verdict
	for i := 0; i < 60; i++ {
		// payload of 30 random bytes encoded into base32 → 48-char label
		buf := make([]byte, 30)
		r.Read(buf)
		label := base32.StdEncoding.EncodeToString(buf)
		ev := Event{
			Domain: fmt.Sprintf("%s.tunnel.example.com", label),
			QType:  "A",
			At:     t0.Add(time.Duration(i) * 500 * time.Millisecond),
		}
		if got := d.Observe(ev); got != nil && v == nil {
			v = got
		}
	}
	if v == nil {
		t.Fatal("expected base32-tunnel verdict")
	}
	if v.RegDomain != "example.com" {
		t.Errorf("regdomain = %q", v.RegDomain)
	}
	if v.AvgLabelLen < 25 {
		t.Errorf("avg label len = %f", v.AvgLabelLen)
	}
}

func TestDoesNotFireOnNormalTraffic(t *testing.T) {
	d := New(Config{Window: time.Minute, MinQueriesPerWindow: 30})
	t0 := time.Now()
	domains := []string{"www.google.com", "api.github.com", "cdn.example.com", "mail.example.com"}
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 200; i++ {
		ev := Event{
			Domain: domains[r.Intn(len(domains))],
			QType:  "A",
			At:     t0.Add(time.Duration(i) * 200 * time.Millisecond),
		}
		if v := d.Observe(ev); v != nil {
			t.Fatalf("false positive on normal traffic: %+v", v)
		}
	}
}

func TestRegisteredDomain(t *testing.T) {
	cases := map[string]string{
		"www.example.com": "example.com",
		"a.b.example.com": "example.com",
		"foo.co.uk":       "foo.co.uk",
		"x.foo.co.uk":     "foo.co.uk",
		"single":          "",
		"":                "",
	}
	for in, want := range cases {
		if got := registeredDomain(in); got != want {
			t.Errorf("registeredDomain(%q) = %q want %q", in, got, want)
		}
	}
}

func TestShannon(t *testing.T) {
	if shannon("") != 0 {
		t.Error("empty")
	}
	if shannon("aaaa") != 0 {
		t.Error("uniform should be 0")
	}
	// random base32 has high entropy
	if shannon("ABCDEFGHIJKLMNOP234567") < 4 {
		t.Error("base32 alphabet should have h≈4")
	}
}

func TestSampleHistoryIsBoundedAndInventoryReleasedOnSweep(t *testing.T) {
	inv := budget.NewInventory(8)
	d, err := NewWithInventory(Config{Window: time.Minute, MinQueriesPerWindow: 200}, inv)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1000, 0)
	for i := 0; i < maxSamplesPerDomain+20; i++ {
		d.Observe(Event{Domain: fmt.Sprintf("host%d.example.com", i), QType: "A", At: base.Add(time.Duration(i) * time.Millisecond)})
	}
	s := d.Stats()
	if s.Domains != 1 || s.Samples != maxSamplesPerDomain {
		t.Fatalf("state exceeded or missed configured cap: %+v", s)
	}
	if got := inventoryUsed(t, inv, domainResource); got != 1 {
		t.Fatalf("domain inventory=%d, want 1", got)
	}
	if got := inventoryUsed(t, inv, sampleResource); got != maxSamplesPerDomain {
		t.Fatalf("reserved sample slots=%d, want %d", got, maxSamplesPerDomain)
	}
	wantBytes := uint64(domainStateBytes + maxSamplesPerDomain*sampleStateBytes)
	if got := inventoryUsed(t, inv, budget.EngineEstimatedBytesResource); got != wantBytes {
		t.Fatalf("state bytes=%d, want %d", got, wantBytes)
	}
	d.Sweep(base.Add(10 * time.Minute))
	if s := d.Stats(); s.Domains != 0 || s.Samples != 0 {
		t.Fatalf("sweep retained stale state: %+v", s)
	}
	for _, resource := range []string{budget.EngineEstimatedBytesResource, domainResource, sampleResource, verdictResource} {
		if got := inventoryUsed(t, inv, resource); got != 0 {
			t.Fatalf("resource %q after sweep=%d, want 0", resource, got)
		}
	}
}

func TestDomainAdmissionIsBoundedAndVisible(t *testing.T) {
	d := New(Config{})
	d.maxDomains = 1
	base := time.Unix(1000, 0)
	d.Observe(Event{Domain: "a.one.example", QType: "A", At: base})
	d.Observe(Event{Domain: "b.two.example", QType: "A", At: base.Add(time.Second)})
	if s := d.Stats(); s.Domains != 1 || s.DomainAdmissionAttempts != 2 || s.DomainAdmissionRejected != 1 {
		t.Fatalf("domain admission was not bounded/reported: %+v", s)
	}
	d.Sweep(base.Add(20 * time.Minute))
	d.Observe(Event{Domain: "b.two.example", QType: "A", At: base.Add(21 * time.Minute)})
	if s := d.Stats(); s.Domains != 1 {
		t.Fatalf("sweep did not restore capacity: %+v", s)
	}
}

func TestMalformedOversizedDomainDoesNotEnterState(t *testing.T) {
	d := New(Config{})
	d.Observe(Event{Domain: strings.Repeat("a", 256) + ".example", QType: "A", At: time.Unix(1, 0)})
	if s := d.Stats(); s.Domains != 0 || s.Samples != 0 || s.MalformedDomains != 1 {
		t.Fatalf("oversized domain handling: %+v", s)
	}
}

func TestSampleLimitRetainsNewestEvidenceAndVerdictCapDoesNotHideAlert(t *testing.T) {
	d := New(Config{Window: time.Minute, MinQueriesPerWindow: 1, MaxLabelLen: 1, MinReasonsToFire: 1})
	d.maxSamples = 2
	d.maxVerdicts = 1
	base := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		d.Observe(Event{Domain: "payload.one.example", QType: "A", At: base.Add(time.Duration(i) * time.Second)})
	}
	d.mu.Lock()
	firstRetained := d.by["one.example"].events[0].at
	d.mu.Unlock()
	if want := base.Add(time.Second); !firstRetained.Equal(want) {
		t.Fatalf("first retained sample=%s, want newest-window sample %s", firstRetained, want)
	}
	v := d.Observe(Event{Domain: "payload.two.example", QType: "A", At: base.Add(4 * time.Second)})
	if v == nil {
		t.Fatal("verdict cap suppressed the current detection")
	}
	if s := d.Stats(); s.Samples != 3 || s.VerdictRecords != 1 || s.VerdictAdmissionRejected != 1 {
		t.Fatalf("bounded sample/verdict state: %+v", s)
	}
}

func TestDomainBudgetRejectionIsVisibleWithoutPartialReservation(t *testing.T) {
	inv := budget.NewInventory(8)
	maxBytes := domainStateBytes + maxSamplesPerDomain*sampleStateBytes
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", uint64(maxBytes-1)); err != nil {
		t.Fatal(err)
	}
	d, err := NewWithInventory(Config{}, inv)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1000, 0)
	d.Observe(Event{Domain: "host.example.com", QType: "A", At: base})
	if s := d.Stats(); s.Domains != 0 || s.DomainAdmissionRejected != 1 {
		t.Fatalf("domain budget rejection not visible: %+v", s)
	}
	d.Sweep(base.Add(20 * time.Minute))
	if got := inventoryUsed(t, inv, domainResource); got != 0 {
		t.Fatalf("domain reservation after sweep=%d, want 0", got)
	}
	if got := inventoryUsed(t, inv, sampleResource); got != 0 {
		t.Fatalf("sample slot reservation after rejected domain=%d, want 0", got)
	}
}

func TestInventoryConstructorRejectsUnobservableThreshold(t *testing.T) {
	if _, err := NewWithInventory(Config{MinQueriesPerWindow: maxSamplesPerDomain + 1}, budget.NewInventory(8)); err == nil {
		t.Fatal("constructor accepted threshold above bounded sample capacity")
	}
}

func TestSweepReleasesVerdictBudget(t *testing.T) {
	inv := budget.NewInventory(8)
	d, err := NewWithInventory(Config{Window: time.Minute, MinQueriesPerWindow: 1, MaxLabelLen: 1, MinReasonsToFire: 1}, inv)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1000, 0)
	if v := d.Observe(Event{Domain: "payload.example.com", QType: "A", At: base}); v == nil {
		t.Fatal("expected detector verdict")
	}
	if got := inventoryUsed(t, inv, verdictResource); got != 1 {
		t.Fatalf("verdict reservation=%d, want 1", got)
	}
	d.Sweep(base.Add(25 * time.Hour))
	if s := d.Stats(); s.Domains != 0 || s.Samples != 0 || s.VerdictRecords != 0 {
		t.Fatalf("stale state remains after sweep: %+v", s)
	}
	for _, resource := range []string{budget.EngineEstimatedBytesResource, domainResource, sampleResource, verdictResource} {
		if got := inventoryUsed(t, inv, resource); got != 0 {
			t.Fatalf("resource %q after stale verdict sweep=%d, want 0", resource, got)
		}
	}
}

func inventoryUsed(t *testing.T, inv *budget.Inventory, name string) uint64 {
	t.Helper()
	for _, resource := range inv.Snapshot() {
		if resource.Name == name {
			return resource.Used
		}
	}
	t.Fatalf("resource %q is not registered", name)
	return 0
}
