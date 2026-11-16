//go:build linux

package secretrelease

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/credbroker"
)

func socketControlFixture(t *testing.T) (*fixture, *PeerObserver, *Catalog) {
	t.Helper()
	f := newFixture(t)
	observer, probe, _ := livePeerFixture(t)
	snapshot, err := probe.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	probe.Close()
	f.engine.cfg.BootID = snapshot.BootID
	for name, a := range f.engine.cfg.Policy.Authorities {
		for i := range a.Floors {
			a.Floors[i].BootID = snapshot.BootID
		}
		f.engine.cfg.Policy.Authorities[name] = a
	}
	catalog, err := NewCatalog(map[string]*credbroker.SealedFile{f.signed.Grant.Binding.SecretID: f.sf})
	if err != nil {
		t.Fatal(err)
	}
	return f, observer, catalog
}
func TestSocketLifecyclePreservesExistingAndReplacementFiles(t *testing.T) {
	for _, mode := range []string{"existing", "replacement", "normal", "before-start"} {
		t.Run(mode, func(t *testing.T) {
			f, observer, catalog := socketControlFixture(t)
			path := filepath.Join(socketTestDir(t), "native.sock")
			server, err := NewSocketServer(SocketConfig{Path: path, TaskProbe: &socketTestProbe{boot: f.engine.cfg.BootID}}, f.engine, observer, catalog)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Close(context.Background()) })
			if mode == "existing" {
				if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "before-start" {
				err := server.Start(context.Background())
				if mode == "existing" {
					if err == nil {
						t.Fatal("existing socket path overwritten")
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "replacement" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			results := make(chan error, 8)
			for i := 0; i < 8; i++ {
				go func() { results <- server.Close(ctx) }()
			}
			for i := 0; i < 8; i++ {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
			if mode == "existing" || mode == "replacement" {
				raw, err := os.ReadFile(path)
				if err != nil || string(raw) != mode {
					t.Fatal("shutdown removed a path it did not own", err)
				}
			} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("owned native socket was not removed", err)
			}
			if err := server.Start(context.Background()); err == nil {
				t.Fatal("stopped socket server restarted")
			}
		})
	}
}
func TestNativeCatalogAndConstructorRejectUnsafeDependencies(t *testing.T) {
	f, observer, catalog := socketControlFixture(t)
	if _, err := NewSocketServer(SocketConfig{Path: "/unused", MaxConnections: 65, TaskProbe: &socketTestProbe{boot: f.engine.cfg.BootID}}, f.engine, observer, catalog); err == nil {
		t.Fatal("unbounded native connections accepted")
	}
	if _, err := NewSocketServer(SocketConfig{Path: "/unused", PerUID: 9, TaskProbe: &socketTestProbe{boot: f.engine.cfg.BootID}}, f.engine, observer, catalog); err == nil {
		t.Fatal("unbounded per-UID connections accepted")
	}
	wrong := f.engine.cfg.BootID
	f.engine.cfg.BootID = "01234567-89ab-cdef-0123-456789abcdef"
	if f.engine.cfg.BootID == wrong {
		f.engine.cfg.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	}
	if _, err := NewSocketServer(SocketConfig{Path: "/unused", TaskProbe: &socketTestProbe{boot: observer.bootID}}, f.engine, observer, catalog); err == nil {
		t.Fatal("wrong boot view accepted")
	}
	f.engine.cfg.BootID = wrong
	if _, err := NewCatalog(nil); err == nil {
		t.Fatal("implicit catalog accepted")
	}
	if _, err := NewSocketServer(SocketConfig{Path: "/unused", TaskProbe: &socketTestProbe{boot: observer.bootID}}, f.engine, observer, &Catalog{objects: map[string]credbroker.SealedFile{"other": *f.sf}}); err == nil {
		t.Fatal("catalog that misses an authority floor accepted")
	}
	original := f.sf.Ciphertext[0]
	f.sf.Ciphertext[0] ^= 1
	saved := catalog.objects[f.signed.Grant.Binding.SecretID]
	if saved.Ciphertext[0] != original {
		t.Fatal("catalog changed with caller's ciphertext")
	}
	legacy := saved
	legacy.Meta.Version = 1
	if _, err := NewCatalog(map[string]*credbroker.SealedFile{"legacy": &legacy}); err == nil {
		t.Fatal("legacy envelope accepted for native service")
	}
}

func TestZeroSocketCloseAndPreAuthBudgetsAreBounded(t *testing.T) {
	var zero SocketServer
	if err := zero.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	server := &SocketServer{now: func() time.Time { return at }, cfg: SocketConfig{MaxConnections: 2, PerUID: 1}, allowed: map[uint32]bool{1000: true, 1001: true}, conns: map[*net.UnixConn]uint32{}, perUID: map[uint32]int{}, buckets: map[uint32]socketBucket{}}
	first, second, third := &net.UnixConn{}, &net.UnixConn{}, &net.UnixConn{}
	if !server.reserve(first, 1000) || server.reserve(second, 1000) || !server.reserve(second, 1001) || server.reserve(third, 1001) {
		t.Fatal("pre-auth connection limits failed")
	}
	server.finish(first)
	server.finish(second)
	// Unknown UIDs must never allocate token/quota histories.
	if server.reserve(third, 9999) || len(server.buckets) != 2 {
		t.Fatal("unknown UIDs allocated admission state")
	}
	for i := 0; i < 7; i++ {
		c := &net.UnixConn{}
		if !server.reserve(c, 1000) {
			t.Fatal("burst capacity unexpectedly exhausted")
		}
		server.finish(c)
	}
	if server.reserve(third, 1000) {
		server.finish(third)
		t.Fatal("unbounded authentication attempts admitted")
	}
	at = at.Add(time.Second)
	if !server.reserve(third, 1000) {
		t.Fatal("completed rate interval did not restore admission")
	}
	server.finish(third)
	if len(server.conns) != 0 || len(server.perUID) != 0 {
		t.Fatal("finished admission did not release capacity")
	}
}

func TestNativeSocketCannotStartWithoutHealthyTaskSource(t *testing.T) {
	f, observer, catalog := socketControlFixture(t)
	path := filepath.Join(socketTestDir(t), "native.sock")
	if _, err := NewSocketServer(SocketConfig{Path: path}, f.engine, observer, catalog); err == nil {
		t.Fatal("missing kernel source accepted")
	}
	source := &socketTestProbe{boot: observer.bootID}
	server, err := NewSocketServer(SocketConfig{Path: path, TaskProbe: source}, f.engine, observer, catalog)
	if err != nil {
		t.Fatal(err)
	}
	source.setMode("source-loss")
	if err := server.Start(context.Background()); err == nil {
		server.Close(context.Background())
		t.Fatal("failed kernel source started native endpoint")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("failed readiness exposed a socket", err)
	}
	if err := server.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
