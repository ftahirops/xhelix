package cagepivot

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// A workload cannot switch the detector off by first sending a burst of
// unique plain names: the learned "normal" is capped (and decays), so a
// tunnel afterwards still reaches the threshold within the kept samples.
func TestTunnelNotDisabledByPrimingBurst(t *testing.T) {
	count := func(prime bool) int {
		d := NewTunnel(TunnelConfig{})
		r := rand.New(rand.NewSource(2))
		at := t0
		if prime {
			for i := 0; i < 300; i++ {
				d.Observe(DNSQuery{Workload: "app1", Name: fmt.Sprintf("%d.evil.com", i), QType: "A", At: at})
				at = at.Add(100 * time.Millisecond)
			}
		}
		n := 0
		for i := 0; i < 600; i++ {
			name := randLabel(r, 40) + "." + randLabel(r, 20) + ".evil.com"
			if d.Observe(DNSQuery{Workload: "app1", Name: name, QType: "TXT", At: at}) != nil {
				n++
			}
			at = at.Add(100 * time.Millisecond)
		}
		return n
	}
	if count(false) < 1 {
		t.Fatal("control: a fresh detector must alert")
	}
	if got := count(true); got < 1 {
		t.Fatalf("a priming burst of plain unique names disabled the detector (alerts=%d)", got)
	}
}

// The learned normal decays: a sweep long ago does not raise today's bar.
func TestTunnelBenignDecays(t *testing.T) {
	d := NewTunnel(TunnelConfig{})
	for i := 0; i < 100; i++ {
		d.Observe(DNSQuery{Workload: "app1", Name: fmt.Sprintf("%d.sweep.com", i), QType: "A", At: t0.Add(time.Duration(i) * 100 * time.Millisecond)})
	}
	if d.by["app1"].benign == 0 {
		t.Fatal("setup: the sweep should have been learned")
	}
	d.Observe(DNSQuery{Workload: "app1", Name: "x.sweep.com", QType: "A", At: t0.Add(2 * time.Hour)})
	if b := d.by["app1"].benign; b > 1 {
		t.Fatalf("benign baseline did not decay: %d", b)
	}
}
