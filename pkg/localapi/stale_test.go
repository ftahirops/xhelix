package localapi

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A socket file left behind by a process that died: nothing accepts on it.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("fixture is not a socket file: %v", err)
	}
}

func TestRemoveStaleSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api.sock")
	if removed, err := RemoveStaleSocket(path); removed || err != nil {
		t.Fatalf("absent path: removed=%v err=%v", removed, err)
	}
	staleSocket(t, path)
	// Without the fix the daemon cannot bind: the reported failure.
	srv := NewServer(path)
	if err := srv.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("Start over a stale socket: %v", err)
	}
	removed, err := RemoveStaleSocket(path)
	if !removed || err != nil {
		t.Fatalf("stale socket: removed=%v err=%v", removed, err)
	}
	srv = NewServer(path)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start after cleanup: %v", err)
	}
	defer srv.Shutdown(context.Background())
	// A LIVE server's socket is never removed.
	removed, err = RemoveStaleSocket(path)
	if removed || err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("live server: removed=%v err=%v", removed, err)
	}
	if _, err := net.Dial("unix", path); err != nil {
		t.Fatalf("the live server was disturbed: %v", err)
	}
}

func TestRemoveStaleSocketOnlyRemovesSockets(t *testing.T) {
	dir := t.TempDir()
	for name, make := range map[string]func(string) error{
		"regular": func(p string) error { return os.WriteFile(p, []byte("x"), 0o600) },
		"dir":     func(p string) error { return os.Mkdir(p, 0o700) },
		"symlink": func(p string) error { return os.Symlink("/etc/passwd", p) },
	} {
		path := filepath.Join(dir, name)
		if err := make(path); err != nil {
			t.Fatal(err)
		}
		removed, err := RemoveStaleSocket(path)
		if removed || err == nil {
			t.Errorf("%s: removed=%v err=%v; a non-socket must be left alone with an error", name, removed, err)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s was removed: %v", name, err)
		}
	}
	// a symlink pointing at a stale socket is still not removed (Lstat sees a symlink)
	target := filepath.Join(dir, "real.sock")
	staleSocket(t, target)
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveStaleSocket(link); removed || err == nil {
		t.Errorf("symlink to a socket: removed=%v err=%v", removed, err)
	}
	if _, err := os.Lstat(target); err != nil {
		t.Errorf("the symlink target was removed: %v", err)
	}
}
