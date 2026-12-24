package main

import (
	"errors"
	"testing"

	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestWorkloadKeyerResolvesCachesAndFailsToEmpty(t *testing.T) {
	reads := 0
	cls := cgroupclass.NewWithReader(16, func(path string) ([]byte, error) {
		reads++
		switch path {
		case "/proc/10/cgroup":
			return []byte("0::/xhelix.slice/xhelix-web.slice/web.service\n"), nil
		case "/proc/11/cgroup":
			return []byte("0::/system.slice/ssh.service\n"), nil
		}
		return nil, errors.New("gone")
	})
	k := &workloadKeyer{classifier: cls, resolve: func(p string) (string, bool) {
		if p == "/xhelix.slice/xhelix-web.slice/web.service" {
			return "web", true
		}
		return "", false
	}}
	ev := func(pid uint32, cg uint64) model.Event { return model.Event{PID: pid, CGroupID: cg} }
	if got := k.key(ev(10, 100)); got != "web" {
		t.Fatalf("web process: %q", got)
	}
	if got := k.key(ev(11, 101)); got != "" {
		t.Fatalf("non-workload process: %q", got)
	}
	if got := k.key(ev(12, 102)); got != "" {
		t.Fatalf("exited process must be unattributed: %q", got)
	}
	if got := k.key(ev(0, 100)); got != "" || k.key(ev(10, 0)) != "" {
		t.Fatal("no pid / no cgroup must be unattributed")
	}
	before := reads
	k.key(ev(10, 100))
	k.key(ev(99, 100)) // same cgroup id: served from the cache, no /proc read
	if reads != before {
		t.Fatalf("cached cgroup id re-read /proc %d times", reads-before)
	}
}
