package cagearm

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// gateGuard pauses inside ReplaceWorkloadAllows AFTER the kernel (the fake) has
// switched and BEFORE the armer rewrote the receipt: the window a start gate
// used to fall into.
type gateGuard struct {
	*richGuard
	entered chan struct{}
	release chan struct{}
}

func (g *gateGuard) ReplaceWorkloadAllows(r egressguard.WorkloadPolicyReceipt, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error) {
	next, err := g.richGuard.ReplaceWorkloadAllows(r, allowed)
	close(g.entered)
	<-g.release
	return next, err
}

// Verify (the start gate) must not report a healthy cage as broken while an
// allow-set replacement is between the kernel switch and the receipt write.
func TestVerifyWaitsForAnAllowSetReplacement(t *testing.T) {
	e, rg := richEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	g := &gateGuard{richGuard: rg, entered: make(chan struct{}), release: make(chan struct{})}
	e.a.Guard = g
	done := make(chan error, 1)
	go func() { done <- NewAllowUpdater(e.a).ReplaceAllows("app1", []egressguard.Endpoint{ep("10.9.9.9", 8443)}) }()
	<-g.entered
	res := make(chan Status, 1)
	go func() { res <- e.a.Verify("app1") }()
	select {
	case st := <-res:
		t.Fatalf("Verify answered in the middle of a replacement: %+v", st)
	case <-time.After(150 * time.Millisecond):
	}
	close(g.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := <-res; st.State != StateArmed {
		t.Fatalf("after the replacement: %+v", st)
	}
}
