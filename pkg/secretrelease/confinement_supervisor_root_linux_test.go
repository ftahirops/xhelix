//go:build linux

package secretrelease

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSupervisorHierarchyRootTypeExceptionIsNarrow(t *testing.T) {
	for _, tc := range []struct {
		name, path, kind            string
		err                         error
		supervisor, allowed, proves bool
	}{
		{"root-supervisor", ".", "", unix.ENOENT, true, true, true},
		{"root-application", ".", "", unix.ENOENT, false, false, false},
		{"child-missing-type", "child", "", unix.ENOENT, true, false, false},
		{"root-alias", "./", "", unix.ENOENT, true, false, false},
		{"permission-error", ".", "", unix.EACCES, true, false, false},
		{"mount-error", ".", "", unix.EXDEV, true, false, false},
		{"empty-file", ".", "", nil, true, false, false},
		{"threaded", ".", "threaded", nil, true, false, false},
		{"domain-threaded", ".", "domain threaded", nil, true, false, false},
		{"malformed-error", ".", "domain", unix.ENOENT, true, false, false},
		{"ordinary-domain", "child", "domain\n", nil, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			err := validatePeerCgroupDomain(tc.path, tc.kind, tc.err, tc.supervisor, func() error { called = true; return nil })
			if (err == nil) != tc.allowed || called != tc.proves {
				t.Fatalf("allowed=%v root-proof=%v: %v", err == nil, called, err)
			}
		})
	}
	want := errors.New("unqualified root")
	if err := validatePeerCgroupDomain(".", "", unix.ENOENT, true, func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("root proof ignored: %v", err)
	}
	if validatePeerCgroupDomain(".", "", unix.ENOENT, true, nil) == nil {
		t.Fatal("missing root proof accepted")
	}
}

func TestSupervisorHierarchyRootRequiresActualKernelFilesystem(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership fixture")
	}
	dir := t.TempDir()
	for _, name := range []string{"cgroup.procs", "cgroup.threads"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	proc, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(proc)
	o := &PeerObserver{cgroup: root, proc: proc, expected: testHostView(t)}
	if err := o.checkNamespaces(); err != nil {
		t.Fatal(err)
	}
	if _, err := o.supervisorCgroupID("."); err == nil || !strings.Contains(err.Error(), "verified protected cgroup2") {
		t.Fatalf("ordinary fs supplied hierarchy authority: %v", err)
	}
	if _, err := o.cgroupID("."); err == nil {
		t.Fatal("application accepted hierarchy-root exception")
	}
	if err := os.Mkdir(filepath.Join(dir, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cgroup.procs", "cgroup.threads"} {
		if err := os.WriteFile(filepath.Join(dir, "child", name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.supervisorCgroupID("child"); err == nil {
		t.Fatal("descendant missing type accepted")
	}
	if err := os.Chmod(filepath.Join(dir, "cgroup.procs"), 0622); err != nil {
		t.Fatal(err)
	}
	if _, err := o.supervisorCgroupID("."); err == nil || !strings.Contains(err.Error(), "membership controls") {
		t.Fatalf("insecure controls reached root exception: %v", err)
	}
}
