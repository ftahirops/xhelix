package cagearm

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

func fakeResolver(m map[string]uint32) UIDResolver {
	return func(n string) (uint32, bool) { v, ok := m[n]; return v, ok }
}

func TestParseSystemctlShow(t *testing.T) {
	cases := []struct {
		name, out string
		want      UnitIdentity
		err       bool
	}{
		{"empty user, not started", "User=\nUID=[not set]\nDynamicUser=no\n", UnitIdentity{UID: "[not set]"}, false},
		{"named user", "User=www-data\nUID=33\nDynamicUser=no\n", UnitIdentity{User: "www-data", UID: "33"}, false},
		{"numeric", "User=0\nUID=[not set]\nDynamicUser=no", UnitIdentity{User: "0", UID: "[not set]"}, false},
		{"dynamic", "User=\nUID=[not set]\nDynamicUser=yes\n", UnitIdentity{UID: "[not set]", DynamicUser: true}, false},
		{"crlf and order", "DynamicUser=no\r\nUID=1001\r\nUser=app\r\n", UnitIdentity{User: "app", UID: "1001"}, false},
		{"no User line", "UID=33\nDynamicUser=no\n", UnitIdentity{}, true},
		{"empty output", "", UnitIdentity{}, true},
	}
	for _, c := range cases {
		got, err := ParseSystemctlShow(c.out)
		if (err != nil) != c.err || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v err=%v, want %+v err=%v", c.name, got, err, c.want, c.err)
		}
	}
}

func TestDecideRoot(t *testing.T) {
	res := fakeResolver(map[string]uint32{"root": 0, "toor": 0, "www-data": 33, "app": 1001})
	cases := []struct {
		name       string
		id         UnitIdentity
		refuse     bool
		root       bool
		wantReason string
	}{
		{"no User=, not started", UnitIdentity{UID: "[not set]"}, true, true, "no User="},
		{"no User=, no uid line", UnitIdentity{}, true, true, "no User="},
		{"User=root", UnitIdentity{User: "root"}, true, true, "uid 0"},
		{"numeric 0", UnitIdentity{User: "0"}, true, true, "uid 0"},
		{"numeric 000", UnitIdentity{User: "000"}, true, true, "uid 0"},
		{"alias of root", UnitIdentity{User: "toor"}, true, true, "uid 0"},
		{"running as 0 despite a name", UnitIdentity{User: "app", UID: "0"}, true, true, "running uid is 0"},
		{"empty User but running as 0", UnitIdentity{UID: "0"}, true, true, "running uid is 0"},
		{"unknown name", UnitIdentity{User: "ghost"}, true, false, "does not resolve"},
		{"huge numeric", UnitIdentity{User: "99999999999"}, true, false, "not a valid uid"},
		{"garbage UID", UnitIdentity{User: "app", UID: "x"}, true, false, "unparseable"},
		{"dynamic user root", UnitIdentity{User: "root", DynamicUser: true}, true, true, "uid 0"},
		{"dynamic, numeric 0", UnitIdentity{User: "0", DynamicUser: true}, true, true, "uid 0"},
		{"dynamic, running as 0", UnitIdentity{DynamicUser: true, UID: "0"}, true, true, "running uid is 0"},
		{"named non-root", UnitIdentity{User: "www-data", UID: "[not set]"}, false, false, ""},
		{"numeric non-root", UnitIdentity{User: "1001"}, false, false, ""},
		{"dynamic", UnitIdentity{DynamicUser: true, UID: "[not set]"}, false, false, ""},
		{"dynamic named, not in passwd", UnitIdentity{User: "myapp", DynamicUser: true}, false, false, ""},
		{"running non-root, empty User (systemd reported uid)", UnitIdentity{UID: "61184"}, false, false, ""},
		{"running non-root, unresolvable name", UnitIdentity{User: "ghost", UID: "5000"}, false, false, ""},
	}
	for _, c := range cases {
		v := DecideRoot(c.id, res)
		if v.Refuse != c.refuse || v.Root != c.root || (c.wantReason != "" && !strings.Contains(v.Reason, c.wantReason)) {
			t.Errorf("%s: got %+v, want refuse=%v root=%v reason~%q", c.name, v, c.refuse, c.root, c.wantReason)
		}
		if c.root && !strings.HasPrefix(v.Reason, RootReasonPrefix) {
			t.Errorf("%s: root reason %q lacks the prefix the start gate keys on", c.name, v.Reason)
		}
	}
}

func TestCheckWorkloadRootFailsClosed(t *testing.T) {
	w := cageworkload.Workload{Name: "a", Kind: cageworkload.KindSystemd, Unit: "a.service"}
	if v := CheckWorkloadRoot(w, nil, nil); !v.Refuse {
		t.Error("no identity source must refuse")
	}
	bad := func(cageworkload.Workload) (UnitIdentity, error) { return UnitIdentity{}, os.ErrNotExist }
	if v := CheckWorkloadRoot(w, bad, nil); !v.Refuse {
		t.Error("an identity error must refuse")
	}
	ok := func(cageworkload.Workload) (UnitIdentity, error) { return UnitIdentity{User: "1001", Props: SafeSandbox()}, nil }
	if v := CheckWorkloadRoot(w, ok, nil); v.Refuse {
		t.Errorf("a non-root unit was refused: %+v", v)
	}
}

func TestParseStatusRoot(t *testing.T) {
	st := func(uid string) string { return "Name:\tsleep\nUmask:\t0022\nUid:\t" + uid + "\nGid:\t0\t0\t0\t0\n" }
	for _, c := range []struct {
		uid  string
		root bool
	}{{"1001\t1001\t1001\t1001", false}, {"0\t0\t0\t0", true}, {"1001\t1001\t0\t1001", true}, {"1001\t1001\t1001\t0", true}} {
		comm, _, root, err := ParseStatusRoot(st(c.uid))
		if err != nil || root != c.root || comm != "sleep" {
			t.Errorf("%q: comm=%q root=%v err=%v", c.uid, comm, root, err)
		}
	}
	for _, bad := range []string{"", "Name:\tx\n", "Name:\tx\nUid:\t1\t2\n", "Name:\tx\nUid:\ta\tb\tc\td\n"} {
		if _, _, _, err := ParseStatusRoot(bad); err == nil {
			t.Errorf("%q parsed without error", bad)
		}
	}
}

func TestFindRootProcs(t *testing.T) {
	cg, proc := t.TempDir(), t.TempDir()
	mk := func(dir, procs string) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(procs), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pstat := func(pid, comm, uid string) {
		d := filepath.Join(proc, pid)
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "status"), []byte("Name:\t"+comm+"\nUid:\t"+uid+"\n"), 0o644)
	}
	mk(cg, "100\n")
	mk(filepath.Join(cg, "app.service"), "101\n102\n999\n") // 999 exited: no /proc entry
	pstat("100", "ok", "1001 1001 1001 1001")
	pstat("101", "worker", "1001 1001 1001 1001")
	pstat("102", "sleep", "0 0 0 0")
	got, err := FindRootProcs(cg, proc)
	if err != nil || len(got) != 1 || got[0].PID != 102 || got[0].Comm != "sleep" {
		t.Fatalf("got %+v err=%v, want pid 102 sleep", got, err)
	}
	// a slice that cannot be read is an error, never "no root processes"
	if _, err := FindRootProcs(filepath.Join(cg, "missing"), proc); err == nil {
		t.Error("an unreadable slice reported no error")
	}
	// a malformed status is an error
	pstat("101", "worker", "garbage")
	if _, err := FindRootProcs(cg, proc); err == nil {
		t.Error("a malformed status reported no error")
	}
}

func TestFindRootProcsBounds(t *testing.T) {
	cg, proc := t.TempDir(), t.TempDir()
	var b strings.Builder
	for i := 1; i <= maxScanPIDs+1; i++ {
		b.WriteString("1\n") // bounded by count, status need not exist
	}
	_ = os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(b.String()), 0o644)
	if _, err := FindRootProcs(cg, proc); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("pid bound: %v", err)
	}
}
