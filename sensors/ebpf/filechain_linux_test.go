//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/sensors"
)

func TestFCResolveClassDirs(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a")
	b1 := filepath.Join(root, "users", "u1")
	b2 := filepath.Join(root, "users", "u2")
	file := filepath.Join(root, "afile")
	for _, d := range []string{a, b1, b2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	pats := []string{a, filepath.Join(root, "users", "*"), file, filepath.Join(root, "missing"), a /* dup dir under a new class */}
	want, classes := fcResolve(pats)
	if len(classes) != 5 {
		t.Fatalf("classes: %+v", classes)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(a, &st); err != nil {
		t.Fatal(err)
	}
	d := uint64(st.Dev)
	k := fcKey{Ino: st.Ino, Dev: uint32(unix.Major(d))<<20 | uint32(unix.Minor(d))&0xfffff}
	if cls, ok := want[k]; !ok || cls != 0 {
		t.Fatalf("a must map to class 0 (kernel dev encoding major<<20|minor): %v %v", want, k)
	}
	if len(classes[1].Dirs) != 2 {
		t.Fatalf("glob class dirs: %+v", classes[1])
	}
	if len(classes[2].Dirs) != 0 || len(classes[3].Dirs) != 0 {
		t.Fatalf("a regular file / a missing path must not become a class dir: %+v %+v", classes[2], classes[3])
	}
	if len(classes[4].Dirs) != 0 {
		t.Fatalf("an already-armed directory is not re-armed under another class: %+v", classes[4])
	}
	if len(want) != 3 {
		t.Fatalf("armed dirs: %d want 3", len(want))
	}
}

func TestFCResolveBoundsPatterns(t *testing.T) {
	var pats []string
	for i := 0; i < 40; i++ {
		pats = append(pats, t.TempDir())
	}
	want, classes := fcResolve(pats)
	if len(classes) != fcMaxClasses || len(want) != fcMaxClasses {
		t.Fatalf("pattern bound: classes=%d dirs=%d want %d", len(classes), len(want), fcMaxClasses)
	}
}

func TestIsFCSection(t *testing.T) {
	for _, s := range []string{"fentry/security_file_open", "fentry/security_mmap_file", "fentry/security_path_chmod"} {
		if !isFCSection(s) {
			t.Fatalf("%s must be a file-chain section", s)
		}
	}
	if isFCSection("kprobe/tcp_connect") || isFCSection("fentry/other") {
		t.Fatal("unrelated section classified as file-chain")
	}
}

func TestFCHookStatesArmedOnlyWhenOpenHookAttached(t *testing.T) {
	all := map[string]string{"fentry/security_file_open": "attached", "fentry/security_mmap_file": "attached", "fentry/security_path_chmod": "attached"}
	if armed, deg, why := fcHookStates(all); !armed || deg || why != "" {
		t.Fatalf("all attached: %v %v %q", armed, deg, why)
	}
	// no BTF / strip-and-retry: every hook skipped -> NOT armed (the old code
	// armed as soon as xh_fc_cfg was written)
	none := map[string]string{"fentry/security_file_open": "skipped: no kernel BTF", "fentry/security_mmap_file": "skipped: no kernel BTF", "fentry/security_path_chmod": "skipped: no kernel BTF"}
	if armed, deg, why := fcHookStates(none); armed || !deg || !strings.Contains(why, "records nothing") {
		t.Fatalf("none attached: %v %v %q", armed, deg, why)
	}
	if armed, deg, _ := fcHookStates(nil); armed || !deg {
		t.Fatalf("no hook state at all: %v %v", armed, deg)
	}
	// partial attach: armed but degraded, naming the blind spot
	noChmod := map[string]string{"fentry/security_file_open": "attached", "fentry/security_mmap_file": "attached", "fentry/security_path_chmod": "skipped: symbol not found"}
	armed, deg, why := fcHookStates(noChmod)
	if !armed || !deg || !strings.Contains(why, "chmod-only blind spot") || strings.Contains(why, "mmap-exec hits blind") {
		t.Fatalf("chmod missing: %v %v %q", armed, deg, why)
	}
	noMmap := map[string]string{"fentry/security_file_open": "attached", "fentry/security_path_chmod": "attached"}
	if armed, deg, why := fcHookStates(noMmap); !armed || !deg || !strings.Contains(why, "mmap-exec hits blind") {
		t.Fatalf("mmap missing: %v %v %q", armed, deg, why)
	}
	noOpen := map[string]string{"fentry/security_mmap_file": "attached", "fentry/security_path_chmod": "attached"}
	if armed, deg, _ := fcHookStates(noOpen); armed || !deg {
		t.Fatalf("open missing must not arm: %v %v", armed, deg)
	}
}

func TestFCParseMountinfoAndMountRoots(t *testing.T) {
	mi := `22 1 8:1 / / rw - ext4 /dev/sda1 rw
30 22 0:26 / /srv/data rw,relatime - ext4 /dev/sdb rw
31 22 0:27 / /srv/a\040b/deep rw - tmpfs tmpfs rw
32 22 0:28 / /srv/proc rw - proc proc rw
33 22 0:29 / /opt/app rw - ext4 /dev/sdc rw
34 22 0:30 / /srv/data/inner rw - nfs4 host:/x rw
garbage line
`
	ms := fcParseMountinfo(strings.NewReader(mi))
	if len(ms) != 6 || ms[2].Point != "/srv/a b/deep" || ms[0].FS != "ext4" {
		t.Fatalf("parsed: %+v", ms)
	}
	classes := []sensors.FileChainClass{{Index: 3, Pattern: "/srv", Dirs: []string{"/srv"}}}
	out := map[fcKey]uint32{{Ino: 2, Dev: 1}: 3}
	next := uint64(100)
	stat := func(p string) (fcKey, bool) {
		next++
		return fcKey{Ino: next, Dev: 9}, true
	}
	n := fcAddMounts(out, classes, ms, stat)
	// /srv/data, /srv/a b/deep, /srv/data/inner qualify; /srv/proc is a pseudo fs; /opt/app is not under a class
	if n != 3 || len(out) != 4 {
		t.Fatalf("mount roots under /srv: added=%d out=%v", n, out)
	}
	for k, cls := range out {
		if cls != 3 {
			t.Fatalf("a mount root inherits its class dir's index: %v=%d", k, cls)
		}
	}
	// a class dir that IS a mount point is not re-added
	out2 := map[fcKey]uint32{}
	if n := fcAddMounts(out2, []sensors.FileChainClass{{Index: 0, Dirs: []string{"/srv/data"}}}, ms, stat); n != 1 {
		t.Fatalf("only the nested mount: %d", n)
	}
}
