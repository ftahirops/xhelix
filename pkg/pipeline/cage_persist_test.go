package pipeline

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func spawnEv(pid, ppid uint32, image string) model.Event {
	ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev.PID, ev.ParentPID = pid, ppid
	ev.Image = image
	ev.Tags["kind"] = "proc_spawn"
	return ev
}

// A caged workload exec'ing crontab/at/batch/systemd-run is tagged: the job it
// installs runs in cron's / atd's / systemd's cgroup, outside the cage.
func TestEnrichCagePersistence(t *testing.T) {
	var alerts []model.Alert
	p := pivotPipeline(t, &stubRelay{}, &alerts)

	for _, img := range []string{"/usr/bin/crontab", "/usr/bin/at", "/usr/bin/batch", "/usr/bin/systemd-run"} {
		ev := spawnEv(100, 1, img)
		ev.Tags["persist_via"] = "forged"
		p.enrichCagePivot(&ev)
		if ev.Tags["cage_workload"] != "app1" || ev.Tags["persist_via"] == "" || ev.Tags["persist_via"] == "forged" {
			t.Errorf("%s from a caged process not tagged: %v", img, ev.Tags)
		}
	}
	// an ordinary binary is untouched
	ev := spawnEv(100, 1, "/usr/bin/curl")
	p.enrichCagePivot(&ev)
	if ev.Tags["persist_via"] != "" {
		t.Errorf("curl must not be tagged: %v", ev.Tags)
	}
	// crontab from a process that is not in a cage is not this rule's concern
	ev = spawnEv(999, 998, "/usr/bin/crontab")
	ev.Tags["persist_via"] = "forged"
	p.enrichCagePivot(&ev)
	if ev.Tags["persist_via"] != "" || ev.Tags["cage_workload"] != "" {
		t.Errorf("an uncaged crontab must not be tagged: %v", ev.Tags)
	}
}

// crontab lives for milliseconds: when its own cgroup can no longer be read the
// (still running) parent's is used; in scoped collection, where the sensor only
// emits workload processes, an unresolvable one is still a workload process.
func TestEnrichCagePersistenceShortLivedProcess(t *testing.T) {
	var alerts []model.Alert
	p := pivotPipeline(t, &stubRelay{}, &alerts)
	cg := procCgroupPath
	procCgroupPath = func(pid uint64) (string, bool) {
		if pid == 100 { // only the parent is still alive
			return cg(pid)
		}
		return "", false
	}
	ev := spawnEv(555, 100, "/usr/bin/crontab")
	p.enrichCagePivot(&ev)
	if ev.Tags["cage_workload"] != "app1" {
		t.Fatalf("parent cgroup fallback failed: %v", ev.Tags)
	}
	ev = spawnEv(556, 557, "/usr/bin/crontab")
	p.enrichCagePivot(&ev)
	if ev.Tags["persist_via"] != "" {
		t.Fatalf("host-wide collection must not guess: %v", ev.Tags)
	}
	p.AttributionBlind = true // scoped: every event is from a workload slice
	ev = spawnEv(556, 557, "/usr/bin/crontab")
	p.enrichCagePivot(&ev)
	if ev.Tags["persist_via"] != "crontab" || ev.Tags["cage_workload"] != "(scoped)" {
		t.Fatalf("scoped fallback failed: %v", ev.Tags)
	}
}
