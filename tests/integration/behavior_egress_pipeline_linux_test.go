//go:build linux

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/egresspolicy"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/rules"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// This is an offline event replay through the actual pipeline and rule engine.
// It does not open a socket or prove kernel prevention.
func TestAuthenticatedNginxKnownSharedPeerStillAlertsOnScopedEgressDeviation(t *testing.T) {
	const (
		bootID       = "01234567-89ab-cdef-0123-456789abcdef"
		nodeID       = "integration-node"
		pid          = uint32(4242)
		cgroupID     = uint64(9911)
		organization = "example-org"
		tenant       = "tenant-a"
		application  = "web"
		role         = "frontend"
		sharedIP     = "198.51.100.77"
		goodSNI      = "static.example.test"
		badSNI       = "operator-control.example.test"
	)
	binary := filepath.Join(t.TempDir(), "nginx")

	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := os.WriteFile(binary, []byte("synthetic nginx executable identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	images, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = images.Close() })
	scope := workloadidentity.Scope{Organization: organization, Tenant: tenant, Application: application, Role: role}
	workloadPub, workloadPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := workloadidentity.Open(workloadidentity.Config{
		Path:   filepath.Join(t.TempDir(), "workload-identity.json"),
		NodeID: nodeID,
		BootID: bootID,
		Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{
			"deployment-test": {PublicKey: workloadPub, Floors: []workloadidentity.Floor{{Scope: scope, BootID: bootID, CgroupIDs: []uint64{cgroupID}}}},
		}},
	})
	if err != nil {
		t.Fatalf("open identity registry: %v", err)
	}
	t.Cleanup(func() { _ = registry.Close() })

	startBootNS := currentBootNS(t) - uint64(time.Second)
	observation := networkEvent(t, bootID, pid, cgroupID, startBootNS, binary, sharedIP, goodSNI)
	registry.ObserveAndEnrich(&observation) // independent kernel-generation observation
	issued := time.Now().UTC().Truncate(time.Second)
	manifest, err := workloadidentity.Sign(workloadidentity.Manifest{
		NodeID: nodeID, BootID: bootID, Scope: scope, Generation: 1,
		DeploymentDigest: digest, Role: role, Action: "bind", Sequence: 1,
		IssuedAt: issued, ExpiresAt: issued.Add(time.Hour),
		Processes: []workloadidentity.ProcessRef{{PID: pid, StartBootNS: startBootNS, CgroupID: cgroupID}},
	}, "deployment-test", workloadPriv)
	if err != nil {
		t.Fatalf("sign workload intent: %v", err)
	}
	if _, err := registry.Apply(manifest); err != nil {
		t.Fatalf("apply workload intent: %v", err)
	}

	// The legacy baseline knows this exact IP:port. Its projection does not
	// include SNI, so it regards the later connection as familiar too.
	legacyBaseline, err := autobaseline.New(autobaseline.Options{Observation: time.Hour})
	if err != nil {
		t.Fatalf("new autobaseline: %v", err)
	}
	seed := networkEvent(t, bootID, pid, cgroupID, startBootNS, binary, sharedIP, goodSNI)
	verifiedImage, err := images.Compute(context.Background(), binary)
	if err != nil {
		t.Fatal(err)
	}
	seed.Tags["exe_sha256"] = verifiedImage.SHA256
	behavior, ok := autobaseline.EventToBehavior(seed)
	if !ok {
		t.Fatal("expected network seed behavior")
	}
	legacyBaseline.Observe(autobaseline.ImageKey(seed), behavior)
	if err := legacyBaseline.ForceSeal(context.Background()); err != nil {
		t.Fatalf("seal seed baseline: %v", err)
	}

	policyPub, policyPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policyStore, err := egresspolicy.NewStore(t.TempDir(), policyPub)
	if err != nil {
		t.Fatalf("new egress policy store: %v", err)
	}
	signedPolicy, err := egresspolicy.Sign(egresspolicy.Policy{
		SchemaVersion: egresspolicy.SchemaVersion,
		Binary:        binary,
		Mode:          egresspolicy.ModeDenyDefault,
		WorkloadScope: &egresspolicy.WorkloadScope{
			Organization: organization, Tenant: tenant, Application: application,
			DeploymentDigest: digest, Generation: 1, Role: role,
		},
		Allow: []egresspolicy.Rule{{DestCIDR: sharedIP + "/32", Ports: []uint16{443}, Protocols: []string{"tcp"}, SNI: goodSNI}},
	}, "operator-test", policyPriv)
	if err != nil {
		t.Fatalf("sign scoped egress policy: %v", err)
	}
	if err := policyStore.VerifyAndSave(signedPolicy); err != nil {
		t.Fatalf("save scoped egress policy: %v", err)
	}

	var alerts []model.Alert
	ruleEngine, err := rules.NewEngine(func(alert model.Alert) { alerts = append(alerts, alert) })
	if err != nil {
		t.Fatalf("new rule engine: %v", err)
	}
	rule := model.Rule{
		ID: "integration.scoped_egress_deviation", Desc: "familiar peer used for an unapproved virtual host",
		Match:       `event.sensor == "ebpf.net" && event.tags["kind"] == "net_connect" && event.tags["egress_policy_action"] == "deny" && event.tags["baseline_known"] == "true"`,
		SeverityRaw: "high", ModeRaw: "detect",
	}
	if err := rule.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := ruleEngine.Load([]model.Rule{rule}); err != nil {
		t.Fatalf("load integration rule: %v", err)
	}
	engine := &pipeline.Pipeline{
		Workloads: registry, AutoBaseline: legacyBaseline,
		EgressPolicy: egresspolicy.New(policyStore, egresspolicy.ModeObserve),
		Rules:        ruleEngine, ImageCache: images,
	}
	spawn := networkEvent(t, bootID, pid, cgroupID, startBootNS, binary, sharedIP, goodSNI)
	spawn.Tags["kind"] = "proc_spawn"
	spawn.Sensor = "ebpf.proc"
	spawn.Tags["path"] = binary
	engine.Handle(context.Background(), spawn) // establish the process-generation digest before network activity

	// Confirm the signed deployment and approved SNI take the allow path.
	good := networkEvent(t, bootID, pid, cgroupID, startBootNS, binary, sharedIP, goodSNI)
	engine.Handle(context.Background(), good)
	if good.Tags["baseline_known"] != "true" || good.Tags["egress_policy_action"] != "allow" {
		t.Fatalf("seed behavior not recognized: tags=%v", good.Tags)
	}
	if len(alerts) != 0 {
		t.Fatalf("approved endpoint unexpectedly alerted: %+v", alerts)
	}

	// Same destination IP and port, but a new SNI. The coarse historical
	// baseline still calls it known; the signed workload-scoped policy denies
	// it, and the pipeline rule must surface the deviation anyway.
	deviation := networkEvent(t, bootID, pid, cgroupID, startBootNS, binary, sharedIP, badSNI)
	engine.Handle(context.Background(), deviation)
	if deviation.Tags["baseline_known"] != "true" {
		t.Fatalf("test did not exercise familiar-baseline suppression path: tags=%v", deviation.Tags)
	}
	if deviation.Tags["egress_policy_action"] != "deny" {
		t.Fatalf("unapproved SNI was not denied by signed scoped policy: tags=%v", deviation.Tags)
	}
	if len(alerts) != 1 || alerts[0].RuleID != rule.ID {
		t.Fatalf("deviation was hidden from the alert path: alerts=%+v tags=%v", alerts, deviation.Tags)
	}
	if got := alerts[0].Event.Workload; got == nil || !got.Authenticated || got.Application != application || got.Tenant != tenant || got.Role != role {
		t.Fatalf("alert lost authenticated workload attribution: workload=%+v", got)
	}
}

func networkEvent(t *testing.T, bootID string, pid uint32, cgroupID, startBootNS uint64, binary, dstIP, sni string) model.Event {
	t.Helper()
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Time = time.Now().UTC()
	e.PID, e.UID, e.CGroupID = pid, 1000, cgroupID
	e.Comm, e.Image = "nginx", binary
	e.KernelIdentity = &model.KernelIdentity{
		Observed: true, BootID: bootID, StartBootNS: startBootNS, EventBootNS: currentBootNS(t),
	}
	e.Tags["kind"] = "net_connect"
	e.Tags["direction"] = "outbound"
	e.Tags["outbound"] = "true"
	e.Tags["dst_ip"] = dstIP
	e.Tags["dst_port"] = "443"
	e.Tags["protocol"] = "tcp"
	e.Tags["sni"] = sni
	return e
}

func currentBootNS(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Fatalf("read boot clock: %v", err)
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}
