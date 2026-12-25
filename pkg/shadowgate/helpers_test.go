package shadowgate

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/tier"
)

const (
	tUnit    = "worker.service"
	tMachine = "machine-test-1"
	tCG      = "/system.slice/worker.service"
)

var tSHA = strings.Repeat("a", 64)
var tOtherSHA = strings.Repeat("b", 64)

// fakeClock moves wall and monotonic time together; Jump moves only wall.
type fakeClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func newClock(start time.Time) *fakeClock { return &fakeClock{wall: start.UTC()} }
func (c *fakeClock) Wall() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}
func (c *fakeClock) Mono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mono
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.wall, c.mono = c.wall.Add(d), c.mono+d
	c.mu.Unlock()
}
func (c *fakeClock) Jump(d time.Duration) {
	c.mu.Lock()
	c.wall = c.wall.Add(d)
	c.mu.Unlock()
}

// fakeLoss is the injectable cumulative loss counter set.
type fakeLoss struct {
	mu  sync.Mutex
	l   Loss
	err error
}

func (f *fakeLoss) get() (Loss, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.l, f.err
}
func (f *fakeLoss) with(fn func(*Loss)) {
	f.mu.Lock()
	fn(&f.l)
	f.mu.Unlock()
}

func basis(t tier.Tier) []cagepolicy.Basis {
	return []cagepolicy.Basis{{ItemID: "i1", Key: "k", Tier: t, DecidedBy: "alice"}}
}

// testPolicy builds a hash-sealed policy directly (the evaluator only needs a
// verifying policy; compile is exercised in cmd/xhelix end to end).
func testPolicy(created time.Time, mut func(*cagepolicy.Policy)) cagepolicy.Policy {
	p := cagepolicy.Policy{
		Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: tUnit, SHA256: tSHA, Rubric: "t",
		Defaults: cagepolicy.Defaults{Egress: "deny", Exec: "deny", Listen: "deny"},
		Egress: []cagepolicy.EgressAllow{
			{IP: "10.0.0.5", Port: 5432, Proto: "tcp", Basis: basis(tier.Safe)},
			{IP: "192.0.2.10", Port: 443, Proto: "tcp", Basis: basis(tier.Safe)},
			{IP: "198.51.100.7", Port: 53, Proto: "udp", Basis: basis(tier.Safe)},
			{IP: "2001:db8::1", Port: 443, Proto: "tcp", Basis: basis(tier.Neutral)},
		},
		EgressNamed: []cagepolicy.NamedAllow{}, Records: []cagepolicy.RecordAllow{}, Unmapped: []cagepolicy.Unmapped{},
		Exec:   []cagepolicy.ExecAllow{{Path: "/usr/bin/worker", SHA256: tSHA, Basis: basis(tier.Safe)}},
		Listen: []cagepolicy.ListenAllow{{Proto: "tcp", Port: 8080, Basis: basis(tier.Safe)}},
		Files: []cagepolicy.FileAllow{
			{Class: "app_data", Op: "write", Basis: basis(tier.Safe)},
			{Path: "/var/log/worker.log", Op: "any", Basis: basis(tier.Safe)},
			{Path: "/etc/worker.conf", Op: "read", Basis: basis(tier.Safe)},
		},
		NotAllowed: []cagepolicy.Denied{
			{ItemID: "d1", Kind: tier.KindEgress, Key: "egress:203.0.113.9|25", Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny, DecidedBy: "alice"},
			{ItemID: "d2", Kind: tier.KindExec, Key: "exec:" + tOtherSHA + "|/bin/sh", Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny, DecidedBy: "alice"},
			{ItemID: "d3", Kind: tier.KindInbound, Key: "inbound:tcp:22|public|1.2.3.0/24", Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny, DecidedBy: "alice"},
		},
		DeferredNotAllowed: []cagepolicy.Denied{
			{ItemID: "d4", Kind: tier.KindEgress, Key: "egress:203.0.113.77|443", Tier: tier.Warn, Marker: cagepolicy.MarkerLearnBlock, DecidedBy: "alice"},
		},
		CandidateCounts: map[string]int{}, AllowedByTier: map[string]int{}, AllowedByKind: map[string]int{},
		CompilerVersion: cagepolicy.CompilerVersion, CreatedAt: created.UTC(),
	}
	if mut != nil {
		mut(&p)
	}
	p.Hash = p.ComputeHash()
	return p
}

func newKeySigner(t testing.TB) (cagepolicy.KeySigner, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return cagepolicy.KeySigner{Priv: priv}, pub
}

func sysObs(sha string) baseline.UnitObservation {
	return baseline.UnitObservation{CGroupClass: "system", CGroupPath: tCG, ExeSHA256: sha, ExePath: "/usr/bin/worker", ShaSource: "exec_bound"}
}

func connectEv(at time.Time, ip string, port int, src bool) model.Event {
	ev := model.Event{Sensor: "ebpf.net", PID: 10, Time: at, Tags: map[string]string{"kind": "net_connect", "dst_ip": ip, "dst_port": fmt.Sprint(port)}}
	if src {
		ev.Tags["src_port"] = "40000"
	}
	return ev
}

// connectProtoEv is a connect record that carries its protocol.
func connectProtoEv(at time.Time, ip string, port int, proto string) model.Event {
	ev := connectEv(at, ip, port, false)
	ev.Tags["protocol"] = proto
	return ev
}

func execEv(at time.Time, path string) model.Event {
	return model.Event{Sensor: "ebpf.spawn", PID: 10, Time: at, Image: path, Tags: map[string]string{"kind": "proc_spawn"}}
}

func bindEv(at time.Time, port int) model.Event {
	return model.Event{Sensor: "ebpf.net", PID: 10, Time: at, Tags: map[string]string{"kind": "net_bind", "dst_port": fmt.Sprint(port)}}
}

func fileWriteEv(at time.Time, path string) model.Event {
	return model.Event{Sensor: "ebpf.file", PID: 10, Time: at, Tags: map[string]string{"kind": "file_open", "path": path, "flags": "0x241"}}
}

// harness is a Service wired to temp dirs, a fake clock and fake loss.
type harness struct {
	t      *testing.T
	svc    *Service
	clk    *fakeClock
	loss   *fakeLoss
	signer cagepolicy.KeySigner
	pub    ed25519.PublicKey
	pol    cagepolicy.Policy
	dir    string
	active *cagepolicy.Policy
}

func newHarness(t *testing.T, mut func(*cagepolicy.Policy)) *harness {
	t.Helper()
	// start two hours into a day so the first window is hour-aligned only
	// after the first rotation
	start := time.Date(2030, 3, 1, 9, 17, 0, 0, time.UTC)
	h := &harness{t: t, clk: newClock(start), loss: &fakeLoss{}, dir: t.TempDir()}
	h.signer, h.pub = newKeySigner(t)
	h.pol = testPolicy(start.Add(-time.Hour), mut)
	h.build()
	return h
}

func (h *harness) build() {
	svc, err := New(Config{Dir: h.dir, MachineID: tMachine, Clock: h.clk, Loss: h.loss.get, Signer: h.signer,
		Policy: func(unit, sha string, v int) (cagepolicy.Policy, error) {
			if unit != h.pol.Unit || sha != h.pol.SHA256 || v != h.pol.PolicyVersion {
				return cagepolicy.Policy{}, fmt.Errorf("no such policy")
			}
			return h.pol, nil
		},
		Active: func(string, string) *cagepolicy.Policy { return h.active }})
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
	svc.Resume()
}

func (h *harness) start() Record {
	h.t.Helper()
	r, _, err := h.svc.Start(tUnit, tSHA, 1)
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

// step advances the clock by d in ticks no longer than step, landing exactly
// on hour boundaries (+1s) so rotation happens like in production.
func (h *harness) run(total time.Duration, perTick func(now time.Time)) {
	h.t.Helper()
	end := h.clk.Wall().Add(total)
	for h.clk.Wall().Before(end) {
		now := h.clk.Wall()
		d := 4 * time.Minute
		if toBoundary := now.Truncate(time.Hour).Add(time.Hour + time.Second).Sub(now); toBoundary > 0 && toBoundary < d {
			d = toBoundary
		}
		if rest := end.Sub(now); rest < d {
			d = rest
		}
		h.clk.Advance(d)
		if perTick != nil {
			perTick(h.clk.Wall())
		}
		h.svc.Tick()
	}
}

// goodTraffic sends allowed traffic of the unit.
func (h *harness) goodTraffic(now time.Time) {
	h.svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), sysObs(tSHA))
	// the gate requires every egress tuple of the policy to be exercised
	// with a known protocol (review finding 1)
	h.svc.ObserveUnitEvent(connectEv(now, "192.0.2.10", 443, true), sysObs(tSHA))
	h.svc.ObserveUnitEvent(connectEv(now, "2001:db8::1", 443, true), sysObs(tSHA))
	h.svc.ObserveUnitEvent(connectProtoEv(now, "198.51.100.7", 53, "udp"), sysObs(tSHA))
	h.svc.ObserveUnitEvent(bindEv(now, 8080), sysObs(tSHA))
	h.svc.ObserveUnitEvent(fileWriteEv(now, "/var/log/worker.log"), sysObs(tSHA))
}

func (h *harness) gate() (cagepolicy.GateReport, error) {
	return h.svc.Gate(contextBG(), tUnit, tSHA, h.pol, h.active)
}

func criticalTier() tier.Tier { return tier.Critical }
