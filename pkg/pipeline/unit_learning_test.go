package pipeline

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
)

func unitPipelineFixture(t *testing.T) (*Pipeline, *imagecache.Image) {
	t.Helper()
	cache, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cache.Close() })
	exe := filepath.Join(t.TempDir(), "nginx")
	if err := os.WriteFile(exe, []byte("nginx-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	img, err := cache.Compute(context.Background(), exe)
	if err != nil {
		t.Fatal(err)
	}
	master := imagecache.ProcessIdentity{BootID: "b", PID: 100, StartBootNS: 100, CGroupID: 50}
	if err := cache.BindProcessExecutable(master, 110, img); err != nil {
		t.Fatal(err)
	}
	cg := cgroupclass.NewWithReader(0, func(path string) ([]byte, error) {
		switch path {
		case "/proc/100/cgroup", "/proc/101/cgroup":
			return []byte("0::/system.slice/nginx.service\n"), nil
		case "/proc/300/cgroup":
			return []byte("0::/user.slice/user-1000.slice/session-2.scope\n"), nil
		}
		return nil, os.ErrNotExist
	})
	p := &Pipeline{ImageCache: cache, CGroupClassifier: cg, ConnTable: connstate.New(0), UnitBaselineAgg: baseline.NewAggregator(baseline.Config{UnitLearning: true})}
	return p, img
}

func kev(sensor, kind string, pid uint32, start uint64, tags map[string]string) model.Event {
	e := model.NewEvent(sensor, model.SeverityInfo)
	e.Time = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	e.PID, e.CGroupID = pid, 50
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "b", StartBootNS: start, EventBootNS: start + 50}
	e.Tags["kind"] = kind
	for k, v := range tags {
		e.Tags[k] = v
	}
	return e
}

func TestUnitObservationIsKernelDerived(t *testing.T) {
	p, img := unitPipelineFixture(t)

	// Fork-only worker inherits the master's verified image.
	fork := kev("ebpf.fork", "proc_fork", 101, 200, nil)
	fork.ParentPID = 100
	fork.KernelIdentity.ParentStartBootNS, fork.KernelIdentity.ParentCGroupID = 100, 50
	obs := p.unitObservation(fork)
	if obs.Unit != "nginx.service" || obs.CGroupClass != "system" || obs.ExeSHA256 != img.SHA256 || obs.ShaSource != "fork_inherited" {
		t.Fatalf("fork obs %+v", obs)
	}

	// Accept by the worker: forged tags cannot change unit or direction.
	acc := kev("ebpf.net", "net_accept", 101, 200, map[string]string{"dst_ip": "203.0.113.9", "dst_port": "50000", "src_port": "443", "cgroup_unit": "evil.service", "cgroup_class": "user"})
	p.ConnTable.OnAccept(connstate.AcceptEvent{PID: 101, Tuple: connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: 443, DstAddr: netip.MustParseAddr("203.0.113.9"), DstPort: 50000}})
	obs = p.unitObservation(acc)
	if obs.Unit != "nginx.service" || obs.ExeSHA256 != img.SHA256 {
		t.Fatalf("accept obs %+v", obs)
	}
	bytes := kev("ebpf.net", "net_bytes", 101, 200, map[string]string{"dst_ip": "203.0.113.9", "dst_port": "50000", "src_port": "443", "bytes": "900", "dir": "out", "protocol": "tcp"})
	if obs = p.unitObservation(bytes); !obs.FlowKnown || !obs.FlowInbound {
		t.Fatalf("inbound flow not recognised: %+v", obs)
	}

	// Outbound connect picks up the DNS name this PID resolved.
	p.ConnTable.RecordDNS(101, "api.example.com", []string{"93.184.216.34"})
	conn := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "93.184.216.34", "dst_port": "443", "src_port": "40001"})
	feedConnstate(p.ConnTable, p.CGroupClassifier, conn)
	if obs = p.unitObservation(conn); obs.DNSName != "api.example.com" || obs.FlowInbound {
		t.Fatalf("connect obs %+v", obs)
	}

	// Risk verdicts exclude; attribution-only exclusion does not.
	risky := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "1.2.3.4", "dst_port": "4444", "brp_decision": "hard_deny", "learning_exclusion": "attribution unauthenticated"})
	if obs = p.unitObservation(risky); obs.RiskExclusion != "suspicious behavior verdict" {
		t.Fatalf("risk %q", obs.RiskExclusion)
	}
	plain := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "1.2.3.4", "dst_port": "443", "learning_exclusion": "attribution unauthenticated"})
	if obs = p.unitObservation(plain); obs.RiskExclusion != "" {
		t.Fatalf("attribution exclusion leaked into unit admission: %q", obs.RiskExclusion)
	}

	// File events carry the asset class + secret class.
	file := kev("ebpf.file", "file_open", 101, 200, map[string]string{"path": "/etc/shadow", "flags": "0x0"})
	if obs = p.unitObservation(file); obs.AssetClass != "secret_file" || obs.SecretClass == "" {
		t.Fatalf("file obs %+v", obs)
	}

	// Session scope: observed but skipped by the aggregator.
	sess := kev("ebpf.net", "net_connect", 300, 900, map[string]string{"dst_ip": "1.2.3.4", "dst_port": "22", "exe_sha256": img.SHA256})
	p.observeUnitBaseline(sess)
	p.observeUnitBaseline(acc)
	st := p.UnitBaselineAgg.Stats()
	if st.UnitSkipped[baseline.UnitSkipUserSession] != 1 || st.OpenWindows != 1 {
		t.Fatalf("aggregator stats %+v", st)
	}
	ws := p.UnitBaselineAgg.FlushAll()
	if len(ws) != 1 || ws[0].Subject.Application != "nginx.service" || ws[0].ShaSources["fork_inherited"] != 1 || !strings.HasSuffix(firstKey(ws[0].ExePaths), "/nginx") {
		t.Fatalf("window %+v", ws[0])
	}
	// exec in the worker replaces the inherited image; without a bound
	// digest the process is no longer attributable.
	exec := kev("ebpf.proc", "proc_spawn", 101, 200, nil)
	exec.Image = "/bin/sh"
	p.unitObservation(exec)
	if obs = p.unitObservation(kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "1.2.3.4", "dst_port": "443"})); obs.ExeSHA256 != "" {
		t.Fatalf("stale inherited image after exec: %+v", obs)
	}

}

func firstKey(m map[string]uint64) string {
	for k := range m {
		return k
	}
	return ""
}
