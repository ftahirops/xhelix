package ebpf

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeIDMap struct {
	set     map[uint64]bool
	failPut bool
	enabled bool
	flips   int
	ids     map[UnixID]bool
}

func (f *fakeIDMap) Put(i UnixID) error {
	if f.failPut {
		return os.ErrPermission
	}
	f.set[i.Ino] = true
	if f.ids == nil {
		f.ids = map[UnixID]bool{}
	}
	f.ids[i] = true
	return nil
}
func (f *fakeIDMap) Delete(i UnixID) error { delete(f.set, i.Ino); delete(f.ids, i); return nil }
func (f *fakeIDMap) SetEnabled(on bool) error {
	f.enabled = on
	f.flips++
	return nil
}

func TestUnixIDSetResolvesGlobsAndFollowsRestarts(t *testing.T) {
	dir := t.TempDir()
	inodes := map[string]uint64{}
	s := NewUnixIDSet([]string{filepath.Join(dir, "*.sock"), filepath.Join(dir, "missing", "*.sock")}, nil)
	m := &fakeIDMap{set: map[uint64]bool{}}
	s.m = m
	s.stat = func(p string) (UnixID, bool, error) {
		if ino, ok := inodes[p]; ok {
			return UnixID{Ino: ino}, ino != 999, nil
		}
		return UnixID{}, false, os.ErrNotExist
	}
	touch := func(n string) string {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p1 := touch("php8.3-fpm.sock")
	inodes[p1] = 11
	if a, r := s.Refresh(); a != 1 || r != 0 || !m.set[11] {
		t.Fatalf("add: a=%d r=%d set=%v", a, r, m.set)
	}
	// php-fpm restarts: same path, new inode
	inodes[p1] = 12
	if a, r := s.Refresh(); a != 1 || r != 1 || m.set[11] || !m.set[12] {
		t.Fatalf("restart: a=%d r=%d set=%v", a, r, m.set)
	}
	// a non-socket file matching the glob is reported unbound, never armed
	p2 := touch("other.sock")
	inodes[p2] = 999
	s.Refresh()
	paths, _, refreshes := s.Status()
	var armed, unbound int
	for _, u := range paths {
		if u.Armed {
			armed++
		} else if u.Path != "" {
			unbound++
		}
	}
	if armed != 1 || unbound != 1 || refreshes != 3 || len(m.set) != 1 {
		t.Fatalf("status=%+v set=%v", paths, m.set)
	}
	// socket removed -> disarmed
	delete(inodes, p1)
	if _, r := s.Refresh(); r != 1 || len(m.set) != 0 {
		t.Fatalf("removal: r=%d set=%v", r, m.set)
	}
}

func TestUnixIDSetMapFailureIsReportedNotArmed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.sock")
	_ = os.WriteFile(p, nil, 0o600)
	m := &fakeIDMap{set: map[uint64]bool{}, failPut: true}
	s := NewUnixIDSet([]string{p}, m)
	s.stat = func(string) (UnixID, bool, error) { return UnixID{Ino: 5}, true, nil }
	s.Refresh()
	paths, errs, _ := s.Status()
	if errs != 1 || len(paths) != 1 || paths[0].Armed {
		t.Fatalf("paths=%+v errs=%d", paths, errs)
	}
}

// The kernel flag follows the allow set: set only while it is non-empty, and
// the deferred-probe hook runs (once successful) BEFORE the flag is raised.
func TestUnixEnabledFlagAndLazyArm(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "fpm.sock")
	_ = os.WriteFile(p, nil, 0o600)
	m := &fakeIDMap{set: map[uint64]bool{}}
	s := NewUnixIDSet([]string{p}, m)
	present := false
	s.stat = func(string) (UnixID, bool, error) {
		if !present {
			return UnixID{}, false, os.ErrNotExist
		}
		return UnixID{Ino: 5, Dev: 3}, true, nil
	}
	var order []string
	s.onArm = func() error {
		order = append(order, "attach")
		if m.enabled {
			t.Error("flag raised before the probes were attached")
		}
		return nil
	}
	s.Refresh()
	if m.enabled || m.flips != 0 || len(order) != 0 {
		t.Fatalf("empty set must leave the flag off and attach nothing: enabled=%v attach=%v", m.enabled, order)
	}
	present = true
	s.Refresh()
	if !m.enabled || len(order) != 1 || s.Armed() != 1 {
		t.Fatalf("first listener: enabled=%v attach=%v armed=%d", m.enabled, order, s.Armed())
	}
	s.Refresh() // steady state: no second attach, no flag churn
	if len(order) != 1 || m.flips != 1 {
		t.Fatalf("attach=%v flips=%d", order, m.flips)
	}
	present = false
	s.Refresh()
	if m.enabled || len(order) != 1 {
		t.Fatalf("set emptied: enabled=%v attach=%v (probes stay attached)", m.enabled, order)
	}
}

// A failed deferred attach is retried on the next refresh, never assumed.
func TestUnixLazyAttachRetriesOnFailure(t *testing.T) {
	m := &fakeIDMap{set: map[uint64]bool{}}
	dir := t.TempDir()
	p := filepath.Join(dir, "a.sock")
	_ = os.WriteFile(p, nil, 0o600)
	s := NewUnixIDSet([]string{p}, m)
	s.stat = func(string) (UnixID, bool, error) { return UnixID{Ino: 9}, true, nil }
	n := 0
	s.onArm = func() error {
		n++
		if n == 1 {
			return os.ErrPermission
		}
		return nil
	}
	s.Refresh()
	s.Refresh()
	s.Refresh()
	if n != 2 {
		t.Fatalf("onArm called %d times, want 2 (fail, retry, then stop)", n)
	}
}

// Same inode number on two devices are two different listeners.
func TestUnixSetKeysOnDeviceAndInode(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.sock"), filepath.Join(dir, "b.sock")
	_ = os.WriteFile(a, nil, 0o600)
	_ = os.WriteFile(b, nil, 0o600)
	m := &fakeIDMap{set: map[uint64]bool{}}
	s := NewUnixIDSet([]string{a, b}, m)
	s.stat = func(p string) (UnixID, bool, error) {
		if p == a {
			return UnixID{Ino: 7, Dev: 1}, true, nil
		}
		return UnixID{Ino: 7, Dev: 2}, true, nil
	}
	s.Refresh()
	if len(m.ids) != 2 || !m.ids[UnixID{7, 1}] || !m.ids[UnixID{7, 2}] {
		t.Fatalf("ids=%v", m.ids)
	}
}

func TestKernelDevEncoding(t *testing.T) {
	if got := kernelDev(0, 25); got != 25 {
		t.Fatalf("anonymous dev 0:25 -> %d", got)
	}
	if got := kernelDev(8, 1); got != 8<<20|1 {
		t.Fatalf("8:1 -> %d", got)
	}
}

// Exec of a configured worker exe requests an immediate refresh; the request is
// rate-limited and counted. A copied binary with the right basename elsewhere,
// or a non-absolute path, does not.
func TestUnixExecTrigger(t *testing.T) {
	s := NewUnixIDSet(nil, &fakeIDMap{set: map[uint64]bool{}})
	s.SetWorkerExes([]string{"/usr/sbin/php-fpm*", "/usr/bin/php-cgi*"})
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	if s.NoteExec("/tmp/php-fpm8.3") || s.NoteExec("php-fpm8.3") || s.NoteExec("/usr/sbin/nginx") {
		t.Fatal("non-worker exec triggered")
	}
	if !s.NoteExec("/usr/sbin/php-fpm8.3") {
		t.Fatal("php-fpm exec did not trigger")
	}
	select {
	case <-s.Kick():
	default:
		t.Fatal("no kick delivered")
	}
	now = now.Add(500 * time.Millisecond)
	if s.NoteExec("/usr/sbin/php-fpm8.3") {
		t.Fatal("second trigger inside the rate limit was accepted")
	}
	now = now.Add(3 * time.Second)
	if !s.NoteExec("/usr/bin/php-cgi8.2") {
		t.Fatal("trigger after the interval was refused")
	}
	if acc, sup := s.Triggers(); acc != 2 || sup != 1 {
		t.Fatalf("triggers=%d suppressed=%d", acc, sup)
	}
}
