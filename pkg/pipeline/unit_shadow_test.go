package pipeline

import (
	"fmt"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/shadowgate"
	"github.com/xhelix/xhelix/pkg/tier"
)

type shadowTestClock struct{ t time.Time }

func (c *shadowTestClock) Wall() time.Time     { return c.t }
func (c *shadowTestClock) Mono() time.Duration { return 0 }

// An attributed unit's events reach the shadow evaluator through the SAME
// attribution point as unit learning; judged events are counted, foreign
// units and user sessions are not, and the evaluator never changes the event.
func TestPipelineFeedsUnitShadow(t *testing.T) {
	p, img := unitPipelineFixture(t)
	pol := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: "nginx.service", SHA256: img.SHA256,
		Defaults:    cagepolicy.Defaults{Egress: "deny", Exec: "deny", Listen: "deny"},
		Egress:      []cagepolicy.EgressAllow{{IP: "93.184.216.34", Port: 443, Proto: "tcp", Basis: []cagepolicy.Basis{{ItemID: "a", Tier: tier.Safe}}}},
		EgressNamed: []cagepolicy.NamedAllow{}, Exec: []cagepolicy.ExecAllow{}, Listen: []cagepolicy.ListenAllow{}, Files: []cagepolicy.FileAllow{}, Records: []cagepolicy.RecordAllow{},
		Unmapped: []cagepolicy.Unmapped{}, NotAllowed: []cagepolicy.Denied{}, DeferredNotAllowed: []cagepolicy.Denied{},
		CandidateCounts: map[string]int{}, AllowedByTier: map[string]int{}, AllowedByKind: map[string]int{}, CompilerVersion: cagepolicy.CompilerVersion}
	pol.Hash = pol.ComputeHash()
	start := time.Date(2030, 1, 1, 10, 0, 5, 0, time.UTC)
	svc, err := shadowgate.New(shadowgate.Config{Dir: t.TempDir(), MachineID: "m", Clock: &shadowTestClock{t: start},
		Loss:   func() (shadowgate.Loss, error) { return shadowgate.Loss{}, nil },
		Policy: func(string, string, int) (cagepolicy.Policy, error) { return pol, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Start("nginx.service", img.SHA256, 1); err != nil {
		t.Fatal(err)
	}
	p.UnitShadow = svc

	okEv := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "93.184.216.34", "dst_port": "443", "src_port": "40001"})
	badEv := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "203.0.113.50", "dst_port": "4444", "src_port": "40002"})
	userEv := kev("ebpf.net", "net_connect", 300, 200, map[string]string{"dst_ip": "203.0.113.51", "dst_port": "4444", "src_port": "40003"}) // session scope
	before := fmt.Sprint(okEv.Tags, badEv.Tags)
	// fork-only worker inherits the master's verified image (as unit learning does)
	fork := kev("ebpf.fork", "proc_fork", 101, 200, nil)
	fork.ParentPID = 100
	fork.KernelIdentity.ParentStartBootNS, fork.KernelIdentity.ParentCGroupID = 100, 50
	p.observeUnitBaselineWithSignals(fork, 0)
	for _, e := range []model.Event{okEv, okEv, badEv, userEv} {
		p.observeUnitBaselineWithSignals(e, 0)
	}
	if fmt.Sprint(okEv.Tags, badEv.Tags) != before {
		t.Fatal("the shadow sink mutated an event")
	}
	st, err := svc.Status("nginx.service", img.SHA256, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Open == nil || st.Open.Events != 3 || st.Open.Allowed != 2 || st.Open.Unexpected != 1 {
		t.Fatalf("open window %+v", st.Open)
	}
	// the shadow also works when unit learning is disabled (no aggregator)
	p.UnitBaselineAgg = nil
	p.observeUnitBaselineWithSignals(badEv, 0)
	if st, _ = svc.Status("nginx.service", img.SHA256, 1, false); st.Open.Unexpected != 2 {
		t.Fatalf("no-aggregator path: %+v", st.Open)
	}
}
