//go:build linux

package nativecontrol

import (
	"context"
	"fmt"
	"testing"
)

func TestDependencyJoinsShutdownAndRetainsUnrecordedFailure(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	d, err := f.s.RegisterDependency("native.release.health")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.RegisterDependency("native.release.health"); err == nil {
		t.Fatal("duplicate controller name admitted")
	}
	p := f.begin(t)
	defer func() {
		select {
		case <-p.resume:
		default:
			close(p.resume)
		}
		_ = d.Close()
	}()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.s.Close(ctx); err == nil {
		t.Fatal("store closed before dependent work joined")
	}
	select {
	case <-d.Context().Done():
	default:
		t.Fatal("store shutdown did not notify dependency")
	}
	p.finish(t, true)
	if other, err := Open(f.cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("writer custody released while dependency still owned work")
	}
	// Recording can lose a race with closing. An owned controller must still be
	// able to preserve an unclean marker before releasing its dependency.
	if err := d.MarkUnclean("pending health restriction not persisted"); err == nil {
		t.Fatal("failure not latched")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(f.cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("clean restart erased pending dependency restriction")
	}
}

func TestDependencyBudgetAndSharedAdmissionDrain(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	var all []*Dependency
	defer func() {
		for _, d := range all {
			_ = d.Close()
		}
	}()
	for i := 0; i < maxDependencies; i++ {
		d, err := f.s.RegisterDependency(fmt.Sprintf("component-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, d)
	}
	if _, err := f.s.RegisterDependency("overflow"); err == nil {
		t.Fatal("dependency limit bypassed")
	}
	p := f.begin(t)
	p.finish(t, false)
	if f.s.Status().Dependencies != maxDependencies {
		t.Fatal("admission drained another component's custody")
	}
	for _, d := range all {
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if f.s.Status().Dependencies != 0 || !f.allowed(t, f.subject, f.want) {
		t.Fatal("dependency handles leaked or damaged admission")
	}
	var zero Dependency
	if err := zero.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-zero.Context().Done():
	default:
		t.Fatal("uninitialized dependency exposed live context")
	}
}
