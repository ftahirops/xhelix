//go:build linux

package workloadidentity

import (
	"context"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReplicaLegacyCloseSyncFailureRestoresUncleanMarkerAndJoins(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		label := "legacy_schema"
		if upgrade {
			label = "withdrawn_schema"
		}
		t.Run(label, func(t *testing.T) {
			r, cfg, ledger, key, _, intent, _ := legacyModeFixture(t)
			if upgrade {
				approval := modeApproval(t, r, ledger, key, intent.Manifest.Scope, "")
				if _, e := r.StageReplicaMigration(context.Background(), approval, ledger); e != nil {
					t.Fatal(e)
				}
			}
			custody := r.replicaCustody
			dirFD, lockFD := custody.disk.dir, custody.lock
			marker := cfg.Path + ".replica-active"
			calls := 0
			custody.syncDirectory = func() error {
				calls++
				if calls != 1 {
					t.Fatal("marker restoration reused the injected sync hook")
				}
				if _, e := os.Lstat(marker); !os.IsNotExist(e) {
					t.Fatal("close sync hook ran before active marker unlink")
				}
				// The original actual writer lock must still protect restoration, rather
				// than releasing custody and attempting a later path-based repair.
				fd, e := unix.Open(cfg.Path+".lock", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
				if e != nil {
					t.Fatal(e)
				}
				e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
				unix.Close(fd)
				if !errors.Is(e, unix.EWOULDBLOCK) {
					t.Fatalf("writer custody lost before marker restoration: %v", e)
				}
				return unix.EIO
			}
			closeErr := r.Close()
			if !errors.Is(closeErr, unix.EIO) {
				t.Fatalf("close lost original sync failure: %v", closeErr)
			}
			if calls != 1 {
				t.Fatalf("close sync calls=%d", calls)
			}
			raw, e := os.ReadFile(marker)
			if e != nil || string(raw) != replicaStoreMarker {
				t.Fatalf("uncertain close did not restore valid active marker: %v", e)
			}
			if !custody.failed {
				t.Fatal("uncertain close did not latch failure")
			}
			if e = r.Close(); e != closeErr {
				t.Fatalf("repeated close lost stable error: %v", e)
			}
			var st unix.Stat_t
			if e = unix.Fstat(dirFD, &st); !errors.Is(e, unix.EBADF) {
				t.Fatalf("owned directory descriptor not joined: %v", e)
			}
			if e = unix.Fstat(lockFD, &st); !errors.Is(e, unix.EBADF) {
				t.Fatalf("owned writer lock descriptor not joined: %v", e)
			}
			unlock, _, e := lockRegistry(cfg.Path)
			if e != nil {
				t.Fatalf("actual writer lock not released after close: %v", e)
			}
			unlock()
			if opened, e := Open(cfg); e == nil {
				_ = opened.Close()
				t.Fatal("trusted config reopened unclean close automatically")
			}
			defaultCfg := cfg
			defaultCfg.ReplicaTrust = nil
			if opened, e := Open(defaultCfg); e == nil {
				_ = opened.Close()
				t.Fatal("default config bypassed retained unclean marker")
			}
		})
	}
}

func TestReplicaLegacyClosePreservesSyncAndMarkerRestoreFailures(t *testing.T) {
	r, cfg, _, _, _, _, _ := legacyModeFixture(t)
	custody := r.replicaCustody
	dirFD, lockFD := custody.disk.dir, custody.lock
	marker := cfg.Path + ".replica-active"
	custody.syncDirectory = func() error {
		// A conflicting unsafe entry must never be removed/overwritten as part of
		// best-effort recovery; retain both uncertainty causes for the operator.
		if e := os.Symlink("unexpected-entry", marker); e != nil {
			t.Fatal(e)
		}
		return unix.EIO
	}
	e := r.Close()
	if !errors.Is(e, unix.EIO) || !errors.Is(e, unix.EEXIST) {
		t.Fatalf("close failed to retain both durability and marker errors: %v", e)
	}
	if !custody.failed {
		t.Fatal("marker restore failure did not latch")
	}
	if target, e := os.Readlink(marker); e != nil || target != "unexpected-entry" {
		t.Fatal("recovery overwrote conflicting marker entry", e)
	}
	var st unix.Stat_t
	if e = unix.Fstat(dirFD, &st); !errors.Is(e, unix.EBADF) {
		t.Fatal("directory descriptor retained after restore failure", e)
	}
	if e = unix.Fstat(lockFD, &st); !errors.Is(e, unix.EBADF) {
		t.Fatal("writer lock retained after restore failure", e)
	}
	unlock, _, e := lockRegistry(cfg.Path)
	if e != nil {
		t.Fatal("writer lock did not join after restore failure", e)
	}
	unlock()
	if opened, e := Open(cfg); e == nil {
		_ = opened.Close()
		t.Fatal("unsafe failed restoration reopened")
	}
	defaultCfg := cfg
	defaultCfg.ReplicaTrust = nil
	if opened, e := Open(defaultCfg); e == nil {
		_ = opened.Close()
		t.Fatal("default config bypassed conflicting marker")
	}
}
