package memhardening

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func wr(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakeRoot(t *testing.T, hostMB int64, cgroupLine string) string {
	t.Helper()
	r := t.TempDir()
	wr(t, r, "proc/meminfo", fmt.Sprintf("MemTotal:       %d kB\nMemFree: 1 kB\n", hostMB*1024))
	if cgroupLine != "" {
		wr(t, r, "proc/self/cgroup", cgroupLine+"\n")
	}
	return r
}

func TestDerived_2GBHost(t *testing.T) {
	r := fakeRoot(t, 2000, "0::/system.slice/xhelix.service")
	mb, src, err := EffectiveLimitMB(0, r)
	if err != nil || src != SourceHost || mb != 1300 {
		t.Fatalf("got %d %q %v want 1300 host", mb, src, err)
	}
}

func TestDerived_64GBHost(t *testing.T) {
	r := fakeRoot(t, 65536, "0::/")
	mb, _, err := EffectiveLimitMB(0, r)
	if err != nil || mb != 65536*65/100 {
		t.Fatalf("got %d %v", mb, err)
	}
}

func TestDerived_CgroupSmallerWins(t *testing.T) {
	r := fakeRoot(t, 8000, "0::/system.slice/xhelix.service")
	wr(t, r, "sys/fs/cgroup/system.slice/xhelix.service/memory.max", "1073741824\n")
	mb, src, err := EffectiveLimitMB(0, r)
	if err != nil || src != SourceCgroup || mb != 1024*65/100 {
		t.Fatalf("got %d %q %v", mb, src, err)
	}
}

func TestDerived_CgroupMaxHostWins(t *testing.T) {
	r := fakeRoot(t, 2000, "0::/system.slice/xhelix.service")
	wr(t, r, "sys/fs/cgroup/system.slice/xhelix.service/memory.max", "max\n")
	mb, src, err := EffectiveLimitMB(0, r)
	if err != nil || src != SourceHost || mb != 1300 {
		t.Fatalf("got %d %q %v", mb, src, err)
	}
}

func TestDerived_AncestorTighterWins(t *testing.T) {
	r := fakeRoot(t, 8000, "0::/a/b/xhelix.service")
	wr(t, r, "sys/fs/cgroup/a/b/xhelix.service/memory.max", "4294967296\n")
	wr(t, r, "sys/fs/cgroup/a/memory.max", "2147483648\n")
	wr(t, r, "sys/fs/cgroup/a/b/memory.max", "max\n")
	mb, src, err := EffectiveLimitMB(0, r)
	if err != nil || src != SourceCgroup || mb != 2048*65/100 {
		t.Fatalf("got %d %q %v", mb, src, err)
	}
}

func TestDerived_V1Cgroup(t *testing.T) {
	r := fakeRoot(t, 8000, "4:memory:/system.slice/xhelix.service")
	wr(t, r, "sys/fs/cgroup/memory/system.slice/xhelix.service/memory.limit_in_bytes", "1073741824\n")
	mb, src, err := EffectiveLimitMB(0, r)
	if err != nil || src != SourceCgroup || mb != 1024*65/100 {
		t.Fatalf("got %d %q %v", mb, src, err)
	}
}

func TestDerived_FloorOnTinyHost(t *testing.T) {
	r := fakeRoot(t, 128, "0::/")
	mb, _, err := EffectiveLimitMB(0, r)
	if err != nil || mb != 256 {
		t.Fatalf("got %d %v want 256", mb, err)
	}
}

func TestExplicitPositiveWins(t *testing.T) {
	r := fakeRoot(t, 2000, "0::/")
	mb, src, err := EffectiveLimitMB(4000, r)
	if err != nil || src != SourceExplicit || mb != 4000 {
		t.Fatalf("got %d %q %v", mb, src, err)
	}
}

func TestNegativeDisables(t *testing.T) {
	r := fakeRoot(t, 2000, "0::/")
	mb, src, err := EffectiveLimitMB(-1, r)
	if err != nil || src != SourceDisabled || mb != 0 {
		t.Fatalf("got %d %q %v", mb, src, err)
	}
}

func TestUnreadableMeminfoNoLimit(t *testing.T) {
	mb, _, err := EffectiveLimitMB(0, t.TempDir())
	if err == nil || mb != 0 {
		t.Fatalf("got %d %v want 0 + error", mb, err)
	}
}

func TestMalformedFilesNoLimit(t *testing.T) {
	cases := map[string]func(r string){
		"meminfo":    func(r string) { wr(t, r, "proc/meminfo", "MemTotal: abc kB\n") },
		"cgroupline": func(r string) { wr(t, r, "proc/self/cgroup", "garbage\n") },
		"memorymax": func(r string) {
			wr(t, r, "proc/self/cgroup", "0::/x\n")
			wr(t, r, "sys/fs/cgroup/x/memory.max", "banana\n")
		},
		"negative": func(r string) {
			wr(t, r, "proc/self/cgroup", "0::/x\n")
			wr(t, r, "sys/fs/cgroup/x/memory.max", "-5\n")
		},
	}
	for name, fn := range cases {
		r := fakeRoot(t, 2000, "")
		fn(r)
		mb, _, err := EffectiveLimitMB(0, r)
		if err == nil || mb != 0 {
			t.Errorf("%s: got %d %v want 0 + error", name, mb, err)
		}
	}
}

func TestApply_BadRootDoesNotPanic(t *testing.T) {
	Apply(Config{Root: t.TempDir()}, nil)
}
