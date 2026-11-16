package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"

	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/model"
	"testing"
)

func TestIOCRejectedEvidenceRemainsVisibleButCannotTrainHourlyBaseline(t *testing.T) {
	alerts := 0
	m, err := autobaseline.New(autobaseline.Options{IOCCheck: func(_ string, ip string) bool { return ip == "203.0.113.7" }, PoisonAlert: func(string, string, string) { alerts++ }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	agg := baseline.NewAggregator(baseline.Config{})
	p := &Pipeline{AutoBaseline: m, BaselineAgg: agg, Emit: func(model.Alert) {}}
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Image = "/usr/sbin/nginx"
	e.Tags = map[string]string{"kind": "net_connect", "dst_ip": "203.0.113.7", "dst_port": "443", "protocol": "tcp"}
	p.Handle(context.Background(), e)
	ws := agg.FlushAll()
	if alerts != 1 || len(ws) != 1 || !ws[0].LearningExcluded || ws[0].Events != 1 {
		t.Fatal("IOC evidence lost or treated as normal", alerts, len(ws))
	}
	if err := m.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := autobaseline.EventToBehavior(e)
	if m.IsKnown(autobaseline.ImageKey(e), b) {
		t.Fatal("IOC evidence trained legacy familiarity")
	}
}

func TestKnownMaliciousHashCannotTrainWhenLegacyManagerUnavailable(t *testing.T) {
	bytes := []byte("known malicious executable fixture")
	sum := sha256.Sum256(bytes)
	hash := hex.EncodeToString(sum[:])
	manager := intel.NewManager(nil, "", nil)
	if _, err := manager.AddApprovedSHA256([]string{hash}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "app")
	if err := os.WriteFile(path, bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	cache, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	agg := baseline.NewAggregator(baseline.Config{})
	alerts := 0
	p := &Pipeline{IntelMgr: manager, ImageCache: cache, BaselineAgg: agg, Emit: func(a model.Alert) {
		if a.RuleID == "baseline.poison_attempt" && a.Class == 1 {
			alerts++
		}
	}}
	e := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	e.PID, e.CGroupID = 42, 7
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: 100, EventBootNS: 200}
	e.Image = path
	e.Tags["path"] = path
	p.Handle(context.Background(), e)
	ws := agg.FlushAll()
	if alerts != 1 || len(ws) != 1 || !ws[0].LearningExcluded {
		t.Fatal("disabled legacy manager bypassed negative intelligence")
	}
}
