package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestSpawnExecutableIdentityRequiresCompleteDigest(t *testing.T) {
	cache, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	path := filepath.Join(t.TempDir(), "app")
	data := []byte("trusted executable bytes")
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{ImageCache: cache}
	ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	setProcessIdentity(&ev, 42, 100, 1000, 7)
	ev.Tags = map[string]string{"path": path, "exe_sha256": "attacker-supplied"}
	p.enrichExecutableIdentity(context.Background(), &ev)
	want := sha256.Sum256(data)
	if got := ev.Tags["exe_sha256"]; got != hex.EncodeToString(want[:]) {
		t.Fatalf("digest %q, want %x", got, want)
	}
	if ev.Tags["exe_hash_status"] != "verified_process_generation" || ev.Tags["learning_exclusion"] != "" {
		t.Fatalf("unexpected identity status: %#v", ev.Tags)
	}

	activity := model.NewEvent("ebpf.net", model.SeverityInfo)
	setProcessIdentity(&activity, 42, 100, 1100, 7)
	activity.Tags["exe_sha256"] = "forged-on-non-spawn"
	p.enrichExecutableIdentity(context.Background(), &activity)
	if activity.Tags["exe_sha256"] != hex.EncodeToString(want[:]) || activity.Tags["learnable"] == "false" {
		t.Fatalf("verified process identity was not propagated: %#v", activity.Tags)
	}
}

func TestSpawnWithoutTrustedDigestIsExcludedFromLearning(t *testing.T) {
	ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	setProcessIdentity(&ev, 42, 100, 1000, 7)
	ev.Tags = map[string]string{"path": "/does/not/matter", "exe_sha256": "attacker-supplied"}
	(&Pipeline{}).enrichExecutableIdentity(context.Background(), &ev)
	if ev.Tags["exe_sha256"] != "" || ev.Tags["learnable"] != "false" || ev.Tags["learning_exclusion"] == "" || ev.Tags["executable_identity"] != "unknown" {
		t.Fatalf("unverified executable remained learnable: %#v", ev.Tags)
	}
}

func TestOversizedSpawnExecutableCannotTeachPrefixDigest(t *testing.T) {
	cache, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	path := filepath.Join(t.TempDir(), "large-app")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(imagecache.MaxHashSize + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	setProcessIdentity(&ev, 42, 100, 1000, 7)
	ev.Tags = map[string]string{"path": path}
	(&Pipeline{ImageCache: cache}).enrichExecutableIdentity(context.Background(), &ev)
	if ev.Tags["exe_sha256"] != "" || ev.Tags["learnable"] != "false" || ev.Tags["learning_exclusion"] == "" {
		t.Fatalf("oversized executable was assigned a learnable digest: %#v", ev.Tags)
	}
}

func TestExecutableDigestCannotCrossPIDReuseOrExecGeneration(t *testing.T) {
	cache, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	dir := t.TempDir()
	path1, path2 := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	data1, data2 := []byte("first executable"), []byte("second executable")
	if err := os.WriteFile(path1, data1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path2, data2, 0o755); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{ImageCache: cache}
	first := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	setProcessIdentity(&first, 42, 100, 1000, 7)
	first.Tags["path"] = path1
	p.enrichExecutableIdentity(context.Background(), &first)

	secondExec := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	setProcessIdentity(&secondExec, 42, 100, 2000, 7)
	secondExec.Tags["path"] = path2
	p.enrichExecutableIdentity(context.Background(), &secondExec)

	oldActivity := model.NewEvent("ebpf.net", model.SeverityInfo)
	setProcessIdentity(&oldActivity, 42, 100, 1500, 7)
	p.enrichExecutableIdentity(context.Background(), &oldActivity)
	wantOld := sha256.Sum256(data1)
	if oldActivity.Tags["exe_sha256"] != hex.EncodeToString(wantOld[:]) {
		t.Fatalf("delayed pre-exec event got wrong digest: %#v", oldActivity.Tags)
	}
	newActivity := model.NewEvent("ebpf.net", model.SeverityInfo)
	setProcessIdentity(&newActivity, 42, 100, 2100, 7)
	p.enrichExecutableIdentity(context.Background(), &newActivity)
	wantNew := sha256.Sum256(data2)
	if newActivity.Tags["exe_sha256"] != hex.EncodeToString(wantNew[:]) {
		t.Fatalf("post-exec event got wrong digest: %#v", newActivity.Tags)
	}

	reusedPID := model.NewEvent("ebpf.net", model.SeverityInfo)
	setProcessIdentity(&reusedPID, 42, 3000, 3100, 7)
	p.enrichExecutableIdentity(context.Background(), &reusedPID)
	if reusedPID.Tags["exe_sha256"] != "" || reusedPID.Tags["learnable"] != "false" || reusedPID.Tags["learning_exclusion"] == "" {
		t.Fatalf("PID reuse inherited prior process digest: %#v", reusedPID.Tags)
	}
}

func TestNonSpawnWithoutKernelIdentityCannotLearnCallerDigest(t *testing.T) {
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.CGroupID = 42, 7
	ev.Tags["exe_sha256"] = strings.Repeat("a", 64)
	(&Pipeline{}).enrichExecutableIdentity(context.Background(), &ev)
	if ev.Tags["exe_sha256"] != "" || ev.Tags["learnable"] != "false" || ev.Tags["learning_exclusion"] == "" {
		t.Fatalf("non-spawn event trusted caller digest without kernel identity: %#v", ev.Tags)
	}
}

func setProcessIdentity(ev *model.Event, pid uint32, startBootNS, eventBootNS, cgroupID uint64) {
	ev.PID, ev.CGroupID = pid, cgroupID
	ev.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot-test", StartBootNS: startBootNS, EventBootNS: eventBootNS}
}
