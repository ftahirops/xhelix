package cagepivot

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func randLabel(r *rand.Rand, n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[r.Intn(len(alpha))]
	}
	return string(b)
}

func TestRegisteredDomain(t *testing.T) {
	cases := map[string]string{
		"a.b.evil.com":      "evil.com",
		"evil.com":          "evil.com",
		"x.y.example.co.uk": "example.co.uk",
		"localhost":         "localhost",
		"EVIL.com.":         "evil.com",
	}
	for in, want := range cases {
		if got := registeredDomain(in); got != want {
			t.Errorf("registeredDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

// 300 high-entropy TXT queries to one domain in 60 s must be reported once.
func TestTunnelDetectsHighEntropyBurst(t *testing.T) {
	d := NewTunnel(TunnelConfig{})
	r := rand.New(rand.NewSource(1))
	var found []*TunnelFinding
	for i := 0; i < 300; i++ {
		name := randLabel(r, 40) + "." + randLabel(r, 20) + ".t.evil-tunnel.net"
		if f := d.Observe(DNSQuery{Workload: "app1", Name: name, QType: "TXT", At: t0.Add(time.Duration(i) * 200 * time.Millisecond)}); f != nil {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one (rate-limited) finding, got %d", len(found))
	}
	f := found[0]
	if f.Workload != "app1" || f.RegDomain != "evil-tunnel.net" || f.Unique < 40 {
		t.Fatalf("bad finding: %+v", f)
	}
	if len(f.Reasons) < 2 {
		t.Fatalf("want rate plus an encoding signal, got %v", f.Reasons)
	}
}

// Ordinary resolver use: a handful of names, repeated, never fires.
func TestTunnelBenignTraffic(t *testing.T) {
	d := NewTunnel(TunnelConfig{})
	names := []string{"api.example.com", "db.internal.example.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "www.google.com", "ocsp.digicert.com"}
	for i := 0; i < 5000; i++ {
		n := names[i%len(names)]
		if f := d.Observe(DNSQuery{Workload: "app1", Name: n, QType: "A", At: t0.Add(time.Duration(i) * 200 * time.Millisecond)}); f != nil {
			t.Fatalf("benign traffic fired: %+v", f)
		}
	}
}

// Many distinct but plain-word subdomains (sharded service names) are not an
// encoding: no finding.
func TestTunnelManyPlainSubdomainsDoNotFire(t *testing.T) {
	d := NewTunnel(TunnelConfig{})
	for i := 0; i < 200; i++ {
		n := fmt.Sprintf("shard%d.cluster.example.com", i)
		if f := d.Observe(DNSQuery{Workload: "app1", Name: n, QType: "A", At: t0.Add(time.Duration(i) * 100 * time.Millisecond)}); f != nil {
			t.Fatalf("plain shard names fired: %+v", f)
		}
	}
}

// A slow drip (below the rate) is not reported: the window slides.
func TestTunnelSlowDripIsOutsideTheWindow(t *testing.T) {
	d := NewTunnel(TunnelConfig{})
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 100; i++ {
		name := randLabel(r, 40) + ".t.evil-tunnel.net"
		if f := d.Observe(DNSQuery{Workload: "app1", Name: name, QType: "TXT", At: t0.Add(time.Duration(i) * 10 * time.Second)}); f != nil {
			t.Fatalf("1 query / 10 s fired: %+v", f)
		}
	}
}

// Workloads are separate: one workload's burst does not borrow another's
// counts, and a second burst after the alert interval is reported again.
func TestTunnelPerWorkloadAndRateLimit(t *testing.T) {
	d := NewTunnel(TunnelConfig{AlertEvery: time.Minute})
	r := rand.New(rand.NewSource(3))
	burst := func(w string, start time.Time) (fired int) {
		for i := 0; i < 120; i++ {
			name := randLabel(r, 36) + ".t.evil-tunnel.net"
			if d.Observe(DNSQuery{Workload: w, Name: name, QType: "TXT", At: start.Add(time.Duration(i) * 100 * time.Millisecond)}) != nil {
				fired++
			}
		}
		return
	}
	// 30 queries each from two workloads interleaved: neither crosses alone.
	for i := 0; i < 30; i++ {
		for _, w := range []string{"a", "b"} {
			name := randLabel(r, 36) + ".t.evil-tunnel.net"
			if f := d.Observe(DNSQuery{Workload: w, Name: name, QType: "TXT", At: t0.Add(time.Duration(i) * time.Second)}); f != nil {
				t.Fatalf("per-workload counts leaked: %+v", f)
			}
		}
	}
	if n := burst("c", t0.Add(10*time.Minute)); n != 1 {
		t.Fatalf("first burst: want 1 finding, got %d", n)
	}
	if n := burst("c", t0.Add(11*time.Minute+30*time.Second)); n != 1 {
		t.Fatalf("a burst after the alert interval must be reported again, got %d", n)
	}
}

// State stays bounded however many workloads and names are thrown at it.
func TestTunnelBoundedMemory(t *testing.T) {
	d := NewTunnel(TunnelConfig{})
	r := rand.New(rand.NewSource(4))
	for i := 0; i < 20000; i++ {
		w := fmt.Sprintf("w%d", i%500)
		d.Observe(DNSQuery{Workload: w, Name: randLabel(r, 30) + "." + randLabel(r, 5) + ".com", QType: "A", At: t0.Add(time.Duration(i) * time.Millisecond)})
	}
	if w, s := d.size(); w > d.cfg.MaxWorkloads || s > d.cfg.MaxWorkloads*d.cfg.MaxSamples {
		t.Fatalf("unbounded: %d workloads, %d samples", w, s)
	}
}
