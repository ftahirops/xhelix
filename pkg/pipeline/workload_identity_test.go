//go:build linux

package pipeline

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/appident"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func TestAuthenticatedIntentWinsOverHeuristicsAndRawLabelsCannotImpersonate(t *testing.T) {
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "signed-app"}
	executable := filepath.Join(t.TempDir(), "php")
	if err := os.WriteFile(executable, []byte("verified php executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	images, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer images.Close()
	r, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: "node", BootID: boot, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: scope, BootID: boot, CgroupIDs: []uint64{99}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	clock := func() uint64 {
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
			t.Fatal(err)
		}
		return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
	}
	makeEvent := func() model.Event {
		e := model.NewEvent("ebpf.net", model.SeverityInfo)
		e.PID = 424242
		e.CGroupID = 99
		e.Image = executable
		e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: 10, EventBootNS: clock()}
		e.Tags["dst_ip"] = "127.0.0.1"
		e.Tags["dst_port"] = "5432"
		return e
	}
	observed := makeEvent()
	r.ObserveAndEnrich(&observed)
	now := time.Now().UTC()
	signed, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: "node", BootID: boot, Scope: scope, Generation: 7, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Role: "web", Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{{PID: 424242, StartBootNS: 10, CgroupID: 99}}}, "deployer", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(signed); err != nil {
		t.Fatal(err)
	}
	agg := baseline.NewAggregator(baseline.Config{})
	p := &Pipeline{RequireAuthenticatedAttribution: true, Workloads: r, BaselineAgg: agg, ImageCache: images, AppIdent: appident.New([]appident.Declaration{{App: "inferred-app", Kind: appident.KindWeb, Match: appident.MatchRules{ExePath: []string{executable}}}})}
	execEvent := makeEvent()
	execEvent.Sensor = "ebpf.spawn"
	execEvent.Tags["path"] = executable
	p.enrichExecutableIdentity(context.Background(), &execEvent)
	if execEvent.Tags["exe_hash_status"] != "verified_process_generation" {
		t.Fatalf("failed to seed verified process executable: %#v", execEvent.Tags)
	}
	e := makeEvent()
	e.Tags["request_context_verified"] = "true"
	e.Tags["workload_generation"] = "1"
	p.Handle(context.Background(), e)
	ws := agg.FlushAll()
	if len(ws) != 1 || ws[0].Subject == nil || !ws[0].Subject.AuthenticatedIntent || ws[0].Subject.Application != "signed-app" || ws[0].Subject.Generation != 7 || ws[0].Subject.Organization != "org" {
		t.Fatalf("signed intent lost or overridden: %+v", ws)
	}
	if e.Tags["attribution_confidence"] != "process_bound" || ws[0].LearningExcluded {
		t.Fatal("verified intent failed mandatory attribution", e.Tags)
	}
	if e.Tags["request_context_verified"] != "" {
		t.Fatal("raw request tag became precise")
	}
	raw := makeEvent()
	raw.KernelIdentity.Observed = false
	raw.Tags["workload_identity_verified"] = "true"
	p.Handle(context.Background(), raw)
	ws = agg.FlushAll()
	if len(ws) != 1 || !ws[0].LearningExcluded || ws[0].Subject != nil && ws[0].Subject.AuthenticatedIntent {
		t.Fatal("raw fields became trusted learning")
	}
}

func TestCredentialEventsDoNotEraseSourceAndThreadExitDoesNotRetireTGID(t *testing.T) {
	g := proctree.New(10)
	g.OnSpawn(proctree.Node{PID: 42, PrimarySource: lineage.LineageID(7)})
	p := &Pipeline{ProcTree: g}
	e := model.NewEvent("ebpf.proc", model.SeverityInfo)
	e.PID = 42
	e.Tags["kind"] = "proc_cred"
	p.Handle(context.Background(), e)
	if root, _ := g.SourceOf(42); root != 7 {
		t.Fatal("credential event reset process provenance")
	}
	e = model.NewEvent("ebpf.exit", model.SeverityInfo)
	e.PID = 42
	e.TID = 43
	p.Handle(context.Background(), e)
	if root, _ := g.SourceOf(42); root != 7 {
		t.Fatal("one thread exit erased TGID provenance")
	}
}
