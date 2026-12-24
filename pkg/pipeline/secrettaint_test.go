package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/secrettaint"
)

// TestSecretTaint_TouchStampsClassAndState exercises the Phase B.2
// pipeline integration end-to-end. A metadata-access event should:
//  1. Cause SecretTaint.ObserveTouch to fire
//  2. Stamp secret_class=metadata on the event tags
//  3. Stamp secret_taint=secret_touched on the event tags
//  4. Leave subsequent events from the same lineage tainted
func TestSecretTaint_TouchStampsTags(t *testing.T) {
	st := secrettaint.NewStore(0)
	p := &Pipeline{SecretTaint: st}

	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID = 1234
	ev.CGroupID = 99
	ev.Tags["dst_ip"] = "169.254.169.254"
	ev.Tags["dst_port"] = "80"
	ev.Tags["source_anchor_id"] = "55"

	p.Handle(context.Background(), ev)

	if got := ev.Tags["secret_class"]; got != "metadata" {
		t.Errorf("secret_class=%q, want metadata", got)
	}
	if got := ev.Tags["secret_taint"]; got != "secret_touched" {
		t.Errorf("secret_taint=%q, want secret_touched", got)
	}
	if state := st.StateForLineage(55); state != secrettaint.TaintSecretTouched {
		t.Errorf("store state=%s, want secret_touched", state)
	}
}

func TestSecretTaintPersistentGenerationSurvivesRestartAndFencesMismatch(t *testing.T) {
	bootRaw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	boot := strings.TrimSpace(string(bootRaw))
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	store, err := secrettaint.NewPersistentStore(path, 24*time.Hour, 16)
	if err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{SecretTaint: store}
	secretRead := model.NewEvent("ebpf.file", model.SeverityInfo)
	secretRead.PID, secretRead.CGroupID = 8181, 99
	secretRead.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: 100, EventBootNS: 120, PIDNamespaceID: 3}
	secretRead.Tags["kind"], secretRead.Tags["mode"], secretRead.Tags["path"] = "file_open", "read", "/etc/shadow"
	p.Handle(context.Background(), secretRead)
	if secretRead.Tags["secret_taint"] != "secret_touched" {
		t.Fatalf("secret-touch event did not retain taint: %#v", secretRead.Tags)
	}
	if err := secrettaint.AsMemStore(store).Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := secrettaint.NewPersistentStore(path, 24*time.Hour, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer secrettaint.AsMemStore(restarted).Close()
	p = &Pipeline{SecretTaint: restarted}
	egress := model.NewEvent("ebpf.net", model.SeverityInfo)
	egress.PID, egress.CGroupID = secretRead.PID, secretRead.CGroupID
	egress.KernelIdentity = secretRead.KernelIdentity
	egress.Tags["kind"], egress.Tags["dst_ip"] = "net_connect", "203.0.113.7"
	p.Handle(context.Background(), egress)
	if egress.Tags["secret_taint"] != "secret_touched" {
		t.Fatalf("exact generation did not recover secret-taint after restart: %#v", egress.Tags)
	}

	reused := model.NewEvent("ebpf.net", model.SeverityInfo)
	reused.PID, reused.CGroupID = secretRead.PID, secretRead.CGroupID
	reused.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: 101, EventBootNS: 130, PIDNamespaceID: 3}
	reused.Tags["kind"] = "net_connect"
	p.Handle(context.Background(), reused)
	if reused.Tags["secret_taint"] != "tracking_overflow" || reused.Tags["learnable"] != "false" || reused.Tags["learning_exclusion"] == "" {
		t.Fatalf("unmatched pre-start process generation was treated as clean: %#v", reused.Tags)
	}

	unknown := model.NewEvent("ebpf.net", model.SeverityInfo)
	unknown.PID, unknown.CGroupID = secretRead.PID, secretRead.CGroupID
	unknown.Tags["kind"] = "net_connect"
	p.Handle(context.Background(), unknown)
	if unknown.Tags["secret_taint"] != "tracking_overflow" || unknown.Tags["learnable"] != "false" {
		t.Fatalf("missing kernel process identity was treated as clean: %#v", unknown.Tags)
	}
}

func TestSecretTaintPersistentParentExitPreservesChildSharedAnchor(t *testing.T) {
	bootRaw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	boot := strings.TrimSpace(string(bootRaw))
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	store, err := secrettaint.NewPersistentStore(path, 24*time.Hour, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer secrettaint.AsMemStore(store).Close()
	boundary, err := runtimecontext.BootNS()
	if err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{SecretTaint: store}
	parent := model.NewEvent("ebpf.file", model.SeverityInfo)
	parent.PID, parent.CGroupID = 8120, 91
	parent.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: boundary - 100, EventBootNS: boundary + 10}
	parent.Tags["source_anchor_id"] = "77"
	parent.Tags["kind"], parent.Tags["mode"], parent.Tags["path"] = "file_open", "read", "/etc/shadow"
	p.Handle(context.Background(), parent)
	if parent.Tags["secret_taint"] != "secret_touched" {
		t.Fatalf("parent touch failed: %#v", parent.Tags)
	}

	child := model.NewEvent("ebpf.net", model.SeverityInfo)
	child.PID, child.CGroupID = 8121, 91
	child.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: boundary + 1, EventBootNS: boundary + 20}
	child.Tags["source_anchor_id"] = "77"
	child.Tags["kind"] = "net_connect"
	p.Handle(context.Background(), child)
	if child.Tags["secret_taint"] != "secret_touched" {
		t.Fatalf("child did not inherit shared-anchor state: %#v", child.Tags)
	}

	exit := model.NewEvent("ebpf.exit", model.SeverityInfo)
	exit.PID, exit.TID, exit.CGroupID = parent.PID, parent.PID, parent.CGroupID
	exit.KernelIdentity = parent.KernelIdentity
	p.Handle(context.Background(), exit)

	childAgain := model.NewEvent("ebpf.net", model.SeverityInfo)
	childAgain.PID, childAgain.CGroupID = child.PID, child.CGroupID
	childAgain.KernelIdentity = child.KernelIdentity
	childAgain.Tags["source_anchor_id"] = "77"
	childAgain.Tags["kind"] = "net_connect"
	p.Handle(context.Background(), childAgain)
	if childAgain.Tags["secret_taint"] != "secret_touched" {
		t.Fatalf("parent exit erased child generation taint: %#v", childAgain.Tags)
	}
}

func TestSecretTaint_OverflowAndMissingLineageAreExplicitAndNonlearnable(t *testing.T) {
	st := secrettaint.NewStoreWithCapacity(time.Hour, 1)
	if !st.ObserveTouch(secrettaint.Touch{LineageID: 1, SecretClass: secrettaint.SecretMetadata, At: time.Now().UTC()}) {
		t.Fatal("failed to fill test store")
	}
	p := &Pipeline{SecretTaint: st}

	unknownLineage := model.NewEvent("ebpf.file", model.SeverityInfo)
	unknownLineage.PID = 222
	unknownLineage.Tags["kind"] = "file_open"
	unknownLineage.Tags["mode"] = "read"
	unknownLineage.Tags["path"] = "/etc/shadow"
	unknownLineage.Tags["source_anchor_id"] = "2"
	p.Handle(context.Background(), unknownLineage)
	if unknownLineage.Tags["secret_taint"] != "tracking_overflow" || unknownLineage.Tags["learnable"] != "false" || unknownLineage.Tags["learning_exclusion"] == "" {
		t.Fatalf("overflowed secret lineage was not made explicit and nonlearnable: %#v", unknownLineage.Tags)
	}

	missingLineage := model.NewEvent("ebpf.file", model.SeverityInfo)
	missingLineage.PID = 333
	missingLineage.Tags["kind"] = "file_open"
	missingLineage.Tags["mode"] = "read"
	missingLineage.Tags["path"] = "/etc/shadow"
	p.Handle(context.Background(), missingLineage)
	if missingLineage.Tags["secret_taint"] != "tracking_overflow" || missingLineage.Tags["learnable"] != "false" || missingLineage.Tags["learning_exclusion"] == "" {
		t.Fatalf("secret touch without lineage was not explicitly unlearnable: %#v", missingLineage.Tags)
	}
}

func TestSecretTaint_OverflowStatePropagatesToUntrackedLineages(t *testing.T) {
	st := secrettaint.NewStoreWithCapacity(0, 1)
	st.ObserveTouch(secrettaint.Touch{LineageID: 1, SecretClass: secrettaint.SecretMetadata})
	st.ObserveTouch(secrettaint.Touch{LineageID: 2, SecretClass: secrettaint.SecretCloudCreds})
	p := &Pipeline{SecretTaint: st}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID = 444
	ev.Tags["source_anchor_id"] = "3"
	p.Handle(context.Background(), ev)
	if ev.Tags["secret_taint"] != "tracking_overflow" || ev.Tags["learnable"] != "false" {
		t.Fatalf("uncertain lineage was represented as clean/learnable: %#v", ev.Tags)
	}
}

func TestSecretTaint_UsesProcessTreeAnchorAcrossSecretReadAndChildEgress(t *testing.T) {
	graph := proctree.New(32)
	parentIdentity := proctree.ProcessIdentity{BootID: "boot-test", PID: 100, StartBootNS: 100, PIDNamespaceID: 7}
	childIdentity := proctree.ProcessIdentity{BootID: "boot-test", PID: 200, StartBootNS: 200, PIDNamespaceID: 7}
	if !graph.OnSpawn(proctree.Node{PID: 100, Identity: parentIdentity, CGroupID: 9}) {
		t.Fatal("parent process admission failed")
	}
	if !graph.AttributeSourceProcess(parentIdentity, 9, lineage.LineageID(777)) {
		t.Fatal("parent source attribution failed")
	}
	if !graph.OnSpawn(proctree.Node{PID: 200, PPID: 100, Identity: childIdentity, CGroupID: 9}) {
		t.Fatal("child process admission failed")
	}
	store := secrettaint.NewStore(0)
	p := &Pipeline{SecretTaint: store, ProcTree: graph}

	secretRead := model.NewEvent("ebpf.file", model.SeverityInfo)
	secretRead.PID = 100
	secretRead.CGroupID = 9
	secretRead.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot-test", StartBootNS: 100, EventBootNS: 120, PIDNamespaceID: 7}
	secretRead.Tags["kind"] = "file_open"
	secretRead.Tags["mode"] = "read"
	secretRead.Tags["path"] = "/etc/shadow"
	p.Handle(context.Background(), secretRead)
	if got := store.StateForLineage(777); got != secrettaint.TaintSecretTouched {
		t.Fatalf("secret read was not keyed to process-tree source: %s", got)
	}

	egress := model.NewEvent("ebpf.net", model.SeverityInfo)
	egress.PID = 200
	egress.CGroupID = 9
	egress.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot-test", StartBootNS: 200, EventBootNS: 220, PIDNamespaceID: 7}
	egress.Tags["kind"] = "net_connect"
	egress.Tags["dst_ip"] = "203.0.113.9"
	p.Handle(context.Background(), egress)
	if egress.Tags["source_anchor_id"] != "777" || egress.Tags["secret_taint"] != "secret_touched" {
		t.Fatalf("child egress did not recover inherited secret context: %#v", egress.Tags)
	}
}

func TestSecretTaint_ProcessGenerationPreventsPIDReuseAndCleansOnExit(t *testing.T) {
	first := model.NewEvent("procscrape", model.SeverityInfo)
	first.PID = 333
	first.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot-a", StartBootNS: 100, EventBootNS: 120}
	firstKey := lineageIDFromEvent(first)
	if firstKey == 0 || firstKey == uint64(first.PID) {
		t.Fatalf("process-generation key is missing or raw PID: %d", firstKey)
	}

	store := secrettaint.NewStore(0)
	p := &Pipeline{SecretTaint: store}
	p.Handle(context.Background(), first)
	if got := store.StateForLineage(firstKey); got != secrettaint.TaintSecretTouched {
		t.Fatalf("secret touch was not retained for process generation: %s", got)
	}

	reused := first
	reused.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot-a", StartBootNS: 200, EventBootNS: 220}
	newKey := lineageIDFromEvent(reused)
	if newKey == firstKey || store.StateForLineage(newKey) != secrettaint.TaintClean {
		t.Fatalf("PID reuse inherited prior taint: old=%d new=%d state=%s", firstKey, newKey, store.StateForLineage(newKey))
	}

	exit := model.NewEvent("ebpf.exit", model.SeverityInfo)
	exit.PID, exit.TID = first.PID, first.PID
	exit.KernelIdentity = first.KernelIdentity
	p.Handle(context.Background(), exit)
	if got := store.StateForLineage(firstKey); got != secrettaint.TaintClean {
		t.Fatalf("exited process-generation taint was retained: %s", got)
	}
}

func TestSecretTaint_SubsequentEventCarriesTaint(t *testing.T) {
	st := secrettaint.NewStore(0)
	p := &Pipeline{SecretTaint: st}

	// Initial touch.
	ev1 := model.NewEvent("ebpf.file", model.SeverityInfo)
	ev1.PID = 100
	ev1.Tags["kind"] = "file_open"
	ev1.Tags["mode"] = "read"
	ev1.Tags["path"] = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	ev1.Tags["source_anchor_id"] = "77"
	p.Handle(context.Background(), ev1)

	// Subsequent unrelated event from same lineage — should carry taint
	// tag even though it's not itself a secret touch.
	ev2 := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev2.PID = 100
	ev2.Tags["dst_ip"] = "1.2.3.4"
	ev2.Tags["dst_port"] = "443"
	ev2.Tags["source_anchor_id"] = "77"
	p.Handle(context.Background(), ev2)

	if got := ev2.Tags["secret_taint"]; got != "secret_touched" {
		t.Errorf("secondary event missing taint tag: got %q", got)
	}
	// secret_class should NOT be re-stamped (event isn't itself a touch).
	if got := ev2.Tags["secret_class"]; got != "" {
		t.Errorf("secret_class wrongly stamped on non-touch event: %q", got)
	}
}

func TestSecretTaint_CleanLineageNoTags(t *testing.T) {
	st := secrettaint.NewStore(0)
	p := &Pipeline{SecretTaint: st}

	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID = 200
	ev.Tags["dst_ip"] = "8.8.8.8"
	ev.Tags["dst_port"] = "53"
	ev.Tags["source_anchor_id"] = "88"
	p.Handle(context.Background(), ev)

	if got := ev.Tags["secret_taint"]; got != "" {
		t.Errorf("clean lineage stamped taint: %q", got)
	}
}

func TestSecretTaint_NilStoreIsNoop(t *testing.T) {
	p := &Pipeline{SecretTaint: nil}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID = 1
	ev.Tags["dst_ip"] = "169.254.169.254"
	p.Handle(context.Background(), ev)
	if got := ev.Tags["secret_class"]; got != "" {
		t.Errorf("nil store should not stamp tags: secret_class=%q", got)
	}
}

func TestSecretTaint_ProcEnvironTouch(t *testing.T) {
	st := secrettaint.NewStore(0)
	p := &Pipeline{SecretTaint: st}
	ev := model.NewEvent("procscrape", model.SeverityWarn)
	ev.PID = 333
	ev.CGroupID = 444
	p.Handle(context.Background(), ev)
	if got := ev.Tags["secret_class"]; got != "proc_environ" {
		t.Errorf("procscrape: secret_class=%q, want proc_environ", got)
	}
}

func TestSecretTaint_PromotionAndContainment(t *testing.T) {
	st := secrettaint.NewStore(0)
	// Touch first to enter SecretTouched state.
	st.ObserveTouch(secrettaint.Touch{
		LineageID:   500,
		SecretClass: secrettaint.SecretCloudCreds,
		At:          time.Now().UTC(),
	})
	// Promote.
	st.PromoteOutboundRestricted(500, time.Now().UTC(), "novel destination after touch")
	if st.StateForLineage(500) != secrettaint.TaintOutboundRestricted {
		t.Errorf("promote to OutboundRestricted failed")
	}
	// Escalate.
	st.PromoteContainmentRequired(500, time.Now().UTC(), "outbound + persistence")
	if st.StateForLineage(500) != secrettaint.TaintContainmentRequired {
		t.Errorf("escalate to ContainmentRequired failed")
	}
	// Now run a pipeline event and confirm tag.
	p := &Pipeline{SecretTaint: st}
	ev := model.NewEvent("ebpf.net", model.SeverityWarn)
	ev.PID = 500
	ev.Tags["source_anchor_id"] = "500"
	p.Handle(context.Background(), ev)
	if got := ev.Tags["secret_taint"]; got != "containment_required" {
		t.Errorf("tainted lineage tag = %q, want containment_required", got)
	}
}

// A file-integrity event has no process, so it has no lineage to admit. It was
// counted as a dropped admission and raised a false "telemetry loss" alarm each
// time /etc/shadow changed (207 alarms in 18 days on vps1).
func TestSecretTouchWithNoProcessIsNotALoss(t *testing.T) {
	st := secrettaint.NewStore(0)
	p := &Pipeline{SecretTaint: st}
	for i := 0; i < 5; i++ {
		ev := model.NewEvent("fim", model.SeverityWarn)
		ev.Tags["create"], ev.Tags["path"] = "true", "/etc/shadow"
		p.Handle(context.Background(), ev)
		if ev.Tags["secret_class"] != "secret_file" || ev.Tags["secret_taint_skipped"] != "no_process" {
			t.Fatalf("the secret class must still be stamped and the skip recorded: %v", ev.Tags)
		}
	}
	s := secrettaint.AsMemStore(st).Stats()
	if s.DroppedAdmissions != 0 || s.AdmissionAttempts != 0 {
		t.Fatalf("a process-less touch was counted as an admission: attempts=%d dropped=%d", s.AdmissionAttempts, s.DroppedAdmissions)
	}
	// A touch from a real process is still admitted and tracked.
	ev := model.NewEvent("ebpf.file", model.SeverityInfo)
	ev.PID, ev.CGroupID = 4242, 77
	ev.Tags["path"], ev.Tags["source_anchor_id"] = "/etc/shadow", "9"
	p.Handle(context.Background(), ev)
	if s := secrettaint.AsMemStore(st).Stats(); s.AdmissionAttempts != 1 || s.DroppedAdmissions != 0 {
		t.Fatalf("a process-backed touch must still be admitted: %+v", s)
	}
}
