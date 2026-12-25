package cageworkload

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func sys(name, unit string) Workload { return Workload{Name: name, Kind: KindSystemd, Unit: unit} }
func launch(name, user string) Workload {
	return Workload{Name: name, Kind: KindLauncher, User: user}
}

func TestValidate(t *testing.T) {
	good := []Workload{
		sys("project1", "php-fpm@project1.service"),
		sys("node_2", "node2.service"),
		sys("a", "a.service"),
		launch("worker", "node2"),
		sys(strings.Repeat("a", 48), "x.service"),
		sys("longest", strings.Repeat("a", 247)+".service"), // 255 bytes: systemd's limit
	}
	for _, w := range good {
		if err := w.Validate(); err != nil {
			t.Errorf("valid workload %+v rejected: %v", w, err)
		}
	}
	bad := map[string]Workload{
		"empty name":             sys("", "a.service"),
		"dash nests slices":      sys("app-one", "a.service"),
		"uppercase":              sys("App", "a.service"),
		"leading underscore":     sys("_a", "a.service"),
		"too long":               sys(strings.Repeat("a", 49), "a.service"),
		"dot":                    sys("a.b", "a.service"),
		"slash":                  sys("a/b", "a.service"),
		"unknown kind":           {Name: "a", Kind: "docker", Unit: "a.service"},
		"no kind":                {Name: "a", Unit: "a.service"},
		"systemd without unit":   sys("a", ""),
		"not a service":          sys("a", "a.socket"),
		"unit with slash":        sys("a", "../etc/a.service"),
		"unit with space":        sys("a", "a b.service"),
		"unit with newline":      sys("a", "a\n.service"),
		"user manager":           sys("a", "user@1000.service"),
		"transient":              sys("a", "run-r123.service"),
		"the daemon itself":      sys("a", "xhelix.service"),
		"template unit":          sys("a", "php-fpm@.service"),
		"unit leading dash":      sys("a", "-x.service"),
		"unit leading at":        sys("a", "@x.service"),
		"unit backslash escape":  sys("a", `foo\x2dbar.service`),
		"unit percent":           sys("a", "a%i.service"),
		"unit quote":             sys("a", "a'b.service"),
		"unit 256 bytes":         sys("a", strings.Repeat("a", 248)+".service"),
		"unit trailing newline":  sys("a", "a.service\n"),
		"name trailing newline":  sys("a\n", "a.service"),
		"systemd with user":      {Name: "a", Kind: KindSystemd, Unit: "a.service", User: "bob"},
		"launcher with unit":     {Name: "a", Kind: KindLauncher, Unit: "a.service", User: "bob"},
		"launcher without user":  launch("a", ""),
		"launcher as root":       launch("a", "root"),
		"launcher numeric user":  launch("a", "0"),
		"launcher user metachar": launch("a", "bob;id"),
	}
	for label, w := range bad {
		if err := w.Validate(); err == nil {
			t.Errorf("%s: %+v accepted", label, w)
		}
	}
}

func TestNewRejectsDuplicatesAndBounds(t *testing.T) {
	if _, err := New([]Workload{sys("a", "a.service"), sys("a", "b.service")}); err == nil {
		t.Error("duplicate name accepted")
	}
	if _, err := New([]Workload{sys("a", "a.service"), sys("b", "a.service")}); err == nil {
		t.Error("one unit in two workloads accepted")
	}
	var many []Workload
	for i := 0; i <= MaxWorkloads; i++ {
		many = append(many, sys(fmt.Sprintf("w%d", i), fmt.Sprintf("w%d.service", i)))
	}
	if _, err := New(many); err == nil {
		t.Errorf("%d workloads accepted, limit %d", len(many), MaxWorkloads)
	}
	if r, err := New(many[:MaxWorkloads]); err != nil || r.Len() != MaxWorkloads {
		t.Errorf("exactly the limit rejected: %v", err)
	}
}

// Two instances of ONE template unit are two workloads with two learning keys
// and two slices (design fact F5: they must not share a profile).
func TestTemplateInstancesAreSeparateWorkloads(t *testing.T) {
	r, err := New([]Workload{sys("project1", "php-fpm@project1.service"), sys("project2", "php-fpm@project2.service")})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := r.ByUnit("php-fpm@project1.service")
	b, _ := r.ByUnit("php-fpm@project2.service")
	if a.Name != "project1" || b.Name != "project2" || a.LearningKey() == b.LearningKey() || a.SlicePath() == b.SlicePath() {
		t.Fatalf("instances not separated: %+v %+v", a, b)
	}
	if a.LearningKey() != "workload:project1" || a.SliceUnit() != "xhelix-project1.slice" || a.SlicePath() != "/xhelix.slice/xhelix-project1.slice" {
		t.Fatalf("unexpected identity: key=%s unit=%s path=%s", a.LearningKey(), a.SliceUnit(), a.SlicePath())
	}
	if _, ok := r.ByUnit("php-fpm@.service"); ok {
		t.Error("template unit resolved to an instance workload")
	}
}

func TestResolveCgroup(t *testing.T) {
	r, err := New([]Workload{sys("app1", "app1.service"), launch("node2", "node2"), sys("a", "a.service"), sys("app10", "app10.service"), sys("a_b", "ab.service")})
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]string{
		"/xhelix.slice/xhelix-app1.slice":                                "app1",
		"/xhelix.slice/xhelix-app1.slice/app1.service":                   "app1",
		"/xhelix.slice/xhelix-app1.slice/app1.service/sub/deeper":        "app1",
		"/xhelix.slice/xhelix-node2.slice/run-r4e44dba0d52a441.scope":    "node2",
		"/xhelix.slice/xhelix-a.slice/a.service":                         "a",
		"/xhelix.slice/xhelix-app10.slice/x.service":                     "app10", // not its prefix "app1"
		"/xhelix.slice/xhelix-a_b.slice/x.service":                       "a_b",   // not its prefix "a"
		"/xhelix.slice/xhelix-app1.slice/xhelix-node2.slice/x.service":   "app1",  // only the FIRST segment selects
		"/xhelix.slice/xhelix-app1.slice/system.slice/sshd.service":      "app1",
		"/xhelix.slice/xhelix-app1.slice/docker-0123456789abcdef.scope":  "app1",
		"/xhelix.slice/xhelix-app1.slice/app1.service/xhelix-a.slice/zz": "app1",
	}
	for path, want := range hit {
		w, ok := r.ResolveCgroup(path)
		if !ok || w.Name != want {
			t.Errorf("ResolveCgroup(%q) = %q,%v want %q", path, w.Name, ok, want)
		}
	}
	miss := []string{
		"",
		"/",
		"/xhelix.slice",
		"/xhelix.slice/",
		"/system.slice/app1.service",
		"/system.slice/xhelix.slice/xhelix-app1.slice/app1.service", // not at the root
		"/xhelix.slice/xhelix-unknown.slice/x.service",              // not registered
		"/xhelix.slice/xhelix-app1.slicex/x.service",                // lookalike
		"/xhelix.slice/xhelix-app1.slice.evil/x.service",
		"/xhelix.slice/xxhelix-app1.slice/x.service",
		"/xhelix.slice/xhelix-app1/x.service",
		"/xhelix.slice/xhelix-.slice/x.service",
		"/xhelix.slice/app1.service",
		"/xhelix.slicex/xhelix-app1.slice/x.service",
		"xhelix.slice/xhelix-app1.slice",                               // relative
		"/xhelix.slice/xhelix-app1.slice/../xhelix-a.slice/x",          // non-canonical
		"/xhelix.slice//xhelix-app1.slice/x",                           // non-canonical
		"/xhelix.slice/xhelix-app1.slice/",                             // trailing slash
		"/xhelix.slice/xhelix-app1.slice/x\x00",                        // NUL
		"/xhelix.slice/xhelix-app1.slice/x\n",                          // newline
		"/xhelix.slice/xhelix-APP1.slice/x.service",                    // case
		"/xhelix.slice/xhelix-app1.slice" + strings.Repeat("/a", 2100), // oversized
	}
	for _, path := range miss {
		if w, ok := r.ResolveCgroup(path); ok {
			t.Errorf("ResolveCgroup(%q) resolved to %q", path, w.Name)
		}
	}
	var nilReg *Registry
	if _, ok := nilReg.ResolveCgroup("/xhelix.slice/xhelix-app1.slice"); ok || nilReg.Len() != 0 || nilReg.All() != nil {
		t.Error("nil registry is not empty")
	}
}

func write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func regDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "workloads.d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoad(t *testing.T) {
	if r, err := Load(filepath.Join(t.TempDir(), "absent")); err != nil || r.Len() != 0 {
		t.Fatalf("missing dir: %v len=%d", err, r.Len())
	}
	dir := regDir(t)
	write(t, filepath.Join(dir, "10-web.yaml"), "workloads:\n  - name: project1\n    kind: systemd\n    unit: php-fpm@project1.service\n  - name: project2\n    kind: systemd\n    unit: php-fpm@project2.service\n", 0o644)
	write(t, filepath.Join(dir, "20-node.yaml"), "workloads:\n  - {name: node2, kind: launcher, user: node2}\n", 0o600)
	write(t, filepath.Join(dir, "README.txt"), "not yaml", 0o644)
	write(t, filepath.Join(dir, ".hidden.yaml"), "garbage: [", 0o644)
	write(t, filepath.Join(dir, "empty.yaml"), "", 0o644)
	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, w := range r.All() {
		names = append(names, w.Name)
	}
	if strings.Join(names, ",") != "node2,project1,project2" {
		t.Fatalf("loaded %v", names)
	}
}

func TestLoadRejects(t *testing.T) {
	type tc struct {
		want  string // substring the error must contain
		setup func(dir string)
	}
	valid := "workloads:\n  - {name: a, kind: systemd, unit: a.service}\n"
	cases := map[string]tc{
		"unknown field": {"allow_all", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads:\n  - {name: a, kind: systemd, unit: a.service, allow_all: true}\n", 0o644)
		}},
		"unknown top-level key": {"policy", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads: []\npolicy: open\n", 0o644)
		}},
		"invalid workload": {"systemd nests slices", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads:\n  - {name: app-one, kind: systemd, unit: a.service}\n", 0o644)
		}},
		"template unit": {"is a template", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads:\n  - {name: a, kind: systemd, unit: 'php-fpm@.service'}\n", 0o644)
		}},
		"duplicate across files": {"defined more than once", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), valid, 0o644)
			write(t, filepath.Join(d, "b.yaml"), "workloads:\n  - {name: a, kind: systemd, unit: b.service}\n", 0o644)
		}},
		"duplicate key": {"already defined", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads:\n  - {name: a, name: b, kind: systemd, unit: a.service}\n", 0o644)
		}},
		"two documents": {"more than one YAML document", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads: []\n---\n"+valid, 0o644)
		}},
		"group writable file": {"writable by group or others", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), valid, 0o664)
		}},
		"world writable file": {"writable by group or others", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), valid, 0o646)
		}},
		"world writable dir": {"writable by group or others", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), valid, 0o644)
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
		}},
		"symlinked file": {"symlinks are not followed", func(d string) {
			target := filepath.Join(filepath.Dir(d), "elsewhere.yaml")
			write(t, target, valid, 0o644)
			if err := os.Symlink(target, filepath.Join(d, "a.yaml")); err != nil {
				t.Fatal(err)
			}
		}},
		"fifo instead of file": {"not a regular file", func(d string) {
			if err := syscall.Mkfifo(filepath.Join(d, "a.yaml"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		"oversized file": {"larger than", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads: []\n#"+strings.Repeat("x", MaxFileBytes), 0o644)
		}},
		"malformed yaml": {"parse", func(d string) {
			write(t, filepath.Join(d, "a.yaml"), "workloads: [\n", 0o644)
		}},
		"yml extension": {"would be ignored", func(d string) {
			write(t, filepath.Join(d, "web.yml"), valid, 0o644)
		}},
		"uppercase extension": {"would be ignored", func(d string) {
			write(t, filepath.Join(d, "web.YAML"), valid, 0o644)
		}},
	}
	for label, c := range cases {
		dir := regDir(t)
		c.setup(dir)
		r, err := Load(dir)
		if err == nil {
			t.Errorf("%s: loaded %d workloads, want an error", label, r.Len())
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q (rejected for the wrong reason?)", label, err, c.want)
		}
	}
}

// A symlinked registry directory is refused with or without a trailing slash.
func TestLoadRefusesSymlinkedDir(t *testing.T) {
	dir := regDir(t)
	write(t, filepath.Join(dir, "a.yaml"), "workloads:\n  - {name: a, kind: systemd, unit: a.service}\n", 0o644)
	link := filepath.Join(filepath.Dir(dir), "link.d")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, link + "/", link + "/."} {
		if r, err := Load(p); err == nil {
			t.Errorf("Load(%q) followed a symlinked directory and loaded %d workloads", p, r.Len())
		}
	}
}

// Files or a directory owned by another user are refused (needs root to chown).
func TestLoadRefusesForeignOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to change ownership")
	}
	dir := regDir(t)
	path := filepath.Join(dir, "a.yaml")
	write(t, path, "workloads:\n  - {name: a, kind: systemd, unit: a.service}\n", 0o644)
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "owned by uid 65534") {
		t.Fatalf("foreign-owned file: %v", err)
	}
	if err := os.Chown(path, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "owned by uid 65534") {
		t.Fatalf("foreign-owned directory: %v", err)
	}
}

// Two processes adding conflicting workloads at once: exactly one wins and
// the registry always still loads (review finding: without the lock both
// succeeded and the registry became unloadable).
func TestConcurrentAddNeverCorruptsRegistry(t *testing.T) {
	for round := 0; round < 40; round++ {
		dir := filepath.Join(t.TempDir(), "workloads.d")
		errs := make(chan error, 3)
		start := make(chan struct{})
		for _, w := range []Workload{sys("w0", "same.service"), sys("w1", "same.service"), sys("w0", "other.service")} {
			go func(w Workload) {
				<-start
				errs <- Add(dir, w)
			}(w)
		}
		close(start)
		ok := 0
		for i := 0; i < 3; i++ {
			if <-errs == nil {
				ok++
			}
		}
		r, err := Load(dir)
		if err != nil {
			t.Fatalf("round %d: registry unloadable after concurrent Add: %v", round, err)
		}
		// w0/same + w1/same conflict on the unit; w0/same + w0/other on the
		// name; w1/same + w0/other are compatible. So 1 or 2 succeed.
		if ok < 1 || ok > 2 || r.Len() != ok {
			t.Fatalf("round %d: %d Adds succeeded, registry holds %d", round, ok, r.Len())
		}
	}
}

// A crashed Add (leftover temp file) does not wedge the name.
func TestAddRecoversFromLeftoverTemp(t *testing.T) {
	dir := regDir(t)
	write(t, filepath.Join(dir, ".a.yaml.tmp"), "", 0o644)
	if err := Add(dir, sys("a", "a.service")); err != nil {
		t.Fatalf("Add after a leftover temp file: %v", err)
	}
	if r, err := Load(dir); err != nil || r.Len() != 1 {
		t.Fatalf("len=%d err=%v", r.Len(), err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".a.yaml.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind: %v", err)
	}
}

func TestAddAndRemove(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d") // Add creates it
	if err := Add(dir, sys("project1", "php-fpm@project1.service")); err != nil {
		t.Fatal(err)
	}
	if err := Add(dir, launch("node2", "node2")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "project1.yaml"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("file mode %v err %v", info.Mode().Perm(), err)
	}
	r, err := Load(dir)
	if err != nil || r.Len() != 2 {
		t.Fatalf("after add: len=%d err=%v", r.Len(), err)
	}
	for label, w := range map[string]Workload{
		"duplicate name":  sys("project1", "other.service"),
		"duplicate unit":  sys("other", "php-fpm@project1.service"),
		"invalid":         sys("bad-name", "x.service"),
		"launcher root":   launch("r", "root"),
		"duplicate again": launch("node2", "someone"),
	} {
		if err := Add(dir, w); err == nil {
			t.Errorf("%s: Add(%+v) accepted", label, w)
		}
	}
	if r, _ := Load(dir); r.Len() != 2 {
		t.Fatalf("a refused Add changed the registry: len=%d", r.Len())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != ".lock,node2.yaml,project1.yaml" {
		t.Fatalf("refused Adds left stray files: %v", names)
	}
	if err := Remove(dir, "node2"); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir, "node2"); err == nil {
		t.Error("removing an unregistered workload succeeded")
	}
	if err := Remove(dir, "../project1"); err == nil {
		t.Error("path-shaped name accepted by Remove")
	}
	if r, _ := Load(dir); r.Len() != 1 {
		t.Fatalf("after remove: len=%d", r.Len())
	}
}

// Remove never edits a hand-written file that holds several workloads.
func TestRemoveRefusesSharedFile(t *testing.T) {
	dir := regDir(t)
	write(t, filepath.Join(dir, "all.yaml"), "workloads:\n  - {name: a, kind: systemd, unit: a.service}\n  - {name: b, kind: systemd, unit: b.service}\n", 0o644)
	if err := Remove(dir, "a"); err == nil {
		t.Fatal("removed a workload out of a shared file")
	}
	// A file named after one workload but defining another is not deleted.
	write(t, filepath.Join(dir, "c.yaml"), "workloads:\n  - {name: d, kind: systemd, unit: d.service}\n", 0o644)
	if err := Remove(dir, "d"); err == nil {
		t.Fatal("removed a workload that is not in its own file")
	}
	if r, err := Load(dir); err != nil || r.Len() != 3 {
		t.Fatalf("registry changed: len=%d err=%v", r.Len(), err)
	}
}

func TestRender(t *testing.T) {
	w := sys("project1", "php-fpm@project1.service")
	slice := RenderSliceUnit(w)
	if !strings.Contains(slice, "RefuseManualStop=yes") || !strings.Contains(slice, "[Unit]") {
		t.Fatalf("slice unit lacks the stop guard:\n%s", slice)
	}
	drop, err := RenderDropIn(w)
	if err != nil || !strings.Contains(drop, "[Service]\nSlice=xhelix-project1.slice\n") {
		t.Fatalf("drop-in: %v\n%s", err, drop)
	}
	if strings.Contains(drop, "ExecCondition") {
		t.Fatal("enrollment drop-in must not carry the start gate before the gate command exists")
	}
	if SliceUnitPath("project1") != "/etc/systemd/system/xhelix-project1.slice" || DropInPath(w) != "/etc/systemd/system/php-fpm@project1.service.d/10-xhelix-cage.conf" {
		t.Fatalf("paths: %s %s", SliceUnitPath("project1"), DropInPath(w))
	}
	if _, err := RenderDropIn(launch("node2", "node2")); err == nil {
		t.Fatal("launcher workload rendered a drop-in")
	}
}

func TestStrayUnit(t *testing.T) {
	r, err := New([]Workload{sys("project1", "php-fpm@project1.service"), sys("api", "api.service"), launch("node2", "node2")})
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]string{
		"/system.slice/api.service":                                       "api",
		"/system.slice/api.service/sub/worker":                            "api",
		"/system.slice/system-php\\x2dfpm.slice/php-fpm@project1.service": "project1",
		"/system.slice/a.slice/b.slice/api.service":                       "api",
	}
	for path, want := range hit {
		if w, ok := r.StrayUnit(path); !ok || w.Name != want {
			t.Errorf("StrayUnit(%q) = %q,%v want %q", path, w.Name, ok, want)
		}
	}
	miss := []string{
		"",
		"/system.slice/other.service",
		"/system.slice/system-php.slice/php-fpm@project2.service", // another instance
		"/system.slice/php-fpm@.service",                          // the template itself
		"/system.slice/docker.service/api.service",                // only the FIRST unit segment counts
		"/xhelix.slice/xhelix-api.slice/api.service",              // in its slice: not a stray
		"/user.slice/user-1000.slice/api.service",
		"/system.slice//api.service",
		"/system.slice/a.slice",
		"api.service",
	}
	for _, path := range miss {
		if w, ok := r.StrayUnit(path); ok {
			t.Errorf("StrayUnit(%q) resolved to %q", path, w.Name)
		}
	}
	var nilReg *Registry
	if _, ok := nilReg.StrayUnit("/system.slice/api.service"); ok {
		t.Error("nil registry found a stray")
	}
	empty, _ := New(nil)
	if _, ok := empty.StrayUnit("/system.slice/api.service"); ok {
		t.Error("empty registry found a stray")
	}
}

func TestRenderGatedDropIn(t *testing.T) {
	w := sys("project1", "php-fpm@project1.service")
	got, err := RenderGatedDropIn(w)
	if err != nil {
		t.Fatal(err)
	}
	want := "[Unit]\nAfter=xhelix.service\n\n[Service]\nSlice=xhelix-project1.slice\nExecCondition=+/usr/local/bin/xhelixctl cage verify --require-caged project1\n"
	if !strings.Contains(got, want) {
		t.Fatalf("gated drop-in:\n%s", got)
	}
	if _, err := RenderGatedDropIn(launch("node2", "node2")); err == nil {
		t.Fatal("launcher workload rendered a drop-in")
	}
}

func TestRenderHardeningDropIn(t *testing.T) {
	w := sys("project1", "php-fpm@project1.service")
	got, err := RenderHardeningDropIn(w)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[Service]\n", "NoNewPrivileges=yes\n", "ProtectSystem=strict\n", "CapabilityBoundingSet=\n",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n", "SystemCallFilter=@system-service\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("hardening drop-in lacks %q:\n%s", want, got)
		}
	}
	// Directives that break ordinary apps must stay out of the default profile.
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "#") {
			continue // comments may mention them
		}
		for _, never := range []string{"MemoryDenyWriteExecute=", "PrivateNetwork=", "ReadWritePaths="} {
			if strings.HasPrefix(line, never) {
				t.Errorf("the default profile must not set %s", never)
			}
		}
	}
	if _, err := RenderHardeningDropIn(launch("node2", "node2")); err == nil {
		t.Error("a launcher workload rendered a systemd drop-in")
	}
	// The returned list is a copy: callers cannot weaken the shared profile.
	d := HardeningDirectives()
	d[0] = "NoNewPrivileges=no"
	if HardeningDirectives()[0] != "NoNewPrivileges=yes" {
		t.Error("HardeningDirectives exposes the shared slice")
	}
	if HardeningDropInPath(w) != "/etc/systemd/system/php-fpm@project1.service.d/20-xhelix-hardening.conf" {
		t.Errorf("path %s", HardeningDropInPath(w))
	}
}
