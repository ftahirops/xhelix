package sbom

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestToEventsSeverityAndTags(t *testing.T) {
	d := &DiffResult{
		NewPackages:      []Package{{Name: "evil", Version: "1.0", Manager: "dpkg"}},
		ModifiedPackages: []PackageChange{{Name: "xz-utils", Expected: Package{Version: "5.4.5"}, Actual: Package{Version: "5.6.0"}}},
		ModifiedBinaries: []BinaryChange{{Path: "/usr/sbin/sshd", Expected: "aa", Actual: "bb"}},
		// removals are deliberately not alerting today; pin that behaviour
		RemovedPackages: []Package{{Name: "gone"}},
		NewBinaries:     []Binary{{Path: "/x"}},
	}
	evs := d.ToEvents("h1")
	if len(evs) != 3 {
		t.Fatalf("events = %d, want 3", len(evs))
	}
	want := []struct {
		typ string
		sev model.Severity
	}{{"new_package", model.SeverityWarn}, {"modified_package", model.SeverityHigh}, {"modified_binary", model.SeverityCritical}}
	for i, w := range want {
		if evs[i].Tags["type"] != w.typ || evs[i].Severity != w.sev || evs[i].Host != "h1" || evs[i].Sensor != "sbom.drift" {
			t.Errorf("event %d = %+v", i, evs[i])
		}
	}
	if evs[2].Tags["expected_hash"] != "aa" || evs[2].Tags["actual_hash"] != "bb" || evs[2].Tags["path"] != "/usr/sbin/sshd" {
		t.Errorf("binary tags: %v", evs[2].Tags)
	}
	if evs[1].Tags["expected_version"] != "5.4.5" || evs[1].Tags["actual_version"] != "5.6.0" {
		t.Errorf("pkg tags: %v", evs[1].Tags)
	}
	if got := (&DiffResult{}).ToEvents("h"); len(got) != 0 {
		t.Errorf("empty diff produced %d events", len(got))
	}
}

func TestSaveLoadRoundTripAndPerms(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sbom.json")
	b, err := NewBaseline(p)
	if err != nil {
		t.Fatal(err)
	}
	b.packages["a"] = Package{Name: "a", Version: "1", Hash: "h"}
	b.binaries["/bin/x"] = Binary{Path: "/bin/x", Hash: "bh"}
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("baseline perms = %v, want 0600", st.Mode().Perm())
	}
	b2, _ := NewBaseline(p)
	if b2.packages["a"].Version != "1" || b2.binaries["/bin/x"].Hash != "bh" {
		t.Errorf("reload lost data: %+v %+v", b2.packages, b2.binaries)
	}
}

func TestCorruptBaselineLoadsEmptyNotPanics(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sbom.json")
	os.WriteFile(p, []byte("{not json"), 0o600)
	b, err := NewBaseline(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.packages) != 0 || len(b.binaries) != 0 {
		t.Error("corrupt baseline produced data")
	}
	if err := b.load(); err == nil {
		t.Error("load of corrupt file must return an error")
	}
}

// Scan + Diff against the real host (read-only: dpkg-query and hashing a
// few system binaries). Right after a scan there must be no drift; each
// kind of tampering with the saved baseline must then be reported.
func TestScanThenDiffDetectsDrift(t *testing.T) {
	b, _ := NewBaseline(filepath.Join(t.TempDir(), "sbom.json"))
	if err := b.Scan(); err != nil {
		t.Fatal(err)
	}
	if len(b.packages) == 0 && len(b.binaries) == 0 {
		t.Skip("no package manager or critical binaries on this host")
	}
	d, err := b.Diff()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(d.NewPackages) + len(d.ModifiedPackages) + len(d.RemovedPackages) + len(d.NewBinaries) + len(d.ModifiedBinaries) + len(d.RemovedBinaries); n != 0 {
		t.Fatalf("drift right after scan: %+v", d)
	}

	b.mu.Lock()
	var pkgName, binPath string
	for k := range b.packages {
		pkgName = k
		break
	}
	for k := range b.binaries {
		binPath = k
		break
	}
	if pkgName != "" {
		p := b.packages[pkgName]
		p.Version = "0.0-tampered"
		b.packages[pkgName] = p
		b.packages["ghost-package"] = Package{Name: "ghost-package", Version: "1", Hash: "x"}
	}
	if binPath != "" {
		bn := b.binaries[binPath]
		bn.Hash = "deadbeef"
		b.binaries[binPath] = bn
	}
	b.mu.Unlock()

	d, err = b.Diff()
	if err != nil {
		t.Fatal(err)
	}
	if pkgName != "" {
		if len(d.ModifiedPackages) != 1 || d.ModifiedPackages[0].Name != pkgName {
			t.Errorf("modified package not reported: %+v", d.ModifiedPackages)
		}
		if len(d.RemovedPackages) != 1 || d.RemovedPackages[0].Name != "ghost-package" {
			t.Errorf("removed package not reported: %+v", d.RemovedPackages)
		}
	}
	if binPath != "" {
		if len(d.ModifiedBinaries) != 1 || d.ModifiedBinaries[0].Path != binPath || d.ModifiedBinaries[0].Expected != "deadbeef" {
			t.Errorf("modified binary not reported: %+v", d.ModifiedBinaries)
		}
	}
}
