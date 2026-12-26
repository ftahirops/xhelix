//go:build linux

package dpiscoped

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
)

func TestStartRefusesWithoutTableOrSlices(t *testing.T) {
	if err := New(Config{ScopeSlices: func() []string { return nil }}, nil).Start(context.Background()); err == nil {
		t.Error("nil table accepted")
	}
	if err := New(Config{}, connstate.New(8)).Start(context.Background()); err == nil {
		t.Error("missing slice source accepted (would capture with no workload names)")
	}
}

// A missing or unreadable object must leave the sensor not running and
// capturing nothing: Health reports why, Shutdown still joins.
func TestMissingObjectFailsClosed(t *testing.T) {
	s := New(Config{ScopeSlices: func() []string { return nil }, ObjectPath: "/nonexistent/dpiscoped.o"}, connstate.New(8))
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := s.Health(); err != nil && strings.Contains(err.Error(), "read BPF object") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no load failure reported, Health=%v", s.Health())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); len(st.Workloads) != 0 || st.RingRead != 0 {
		t.Fatalf("captured something without a program: %+v", st)
	}
}

func TestSliceName(t *testing.T) {
	if got := sliceName("/sys/fs/cgroup/xhelix.slice/xhelix-shop.slice"); got != "shop" {
		t.Fatalf("got %q", got)
	}
}
