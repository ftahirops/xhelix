package autobaseline

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestIncidentGateBlocksAutomaticAndForcedSeal(t *testing.T) {
	blocked := true
	m, err := New(Options{Observation: time.Nanosecond, SealGate: func() error {
		if blocked {
			return fmt.Errorf("active incident")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Tick(context.Background()) == nil || m.Mode() != ModeObserve {
		t.Fatal("automatic seal bypassed incident gate")
	}
	if m.ForceSeal(context.Background()) == nil || m.Mode() != ModeObserve {
		t.Fatal("forced seal bypassed incident gate")
	}
	blocked = false
	if err := m.ForceSeal(context.Background()); err != nil || m.Mode() != ModeDetect {
		t.Fatal("released gate did not permit sealing", err)
	}
}

func TestUnsealedRestartKeepsObservationsWithoutDoubleCounting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.db")
	b := Behavior{Action: "spawn", Detail: "worker"}
	m, err := New(Options{DBPath: path, Observation: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	m.Observe("nginx|sha:first", b)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = New(Options{DBPath: path, Observation: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.Mode() != ModeObserve {
		t.Fatal("restart unexpectedly sealed")
	}
	if err := m.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !m.IsKnown("nginx|sha:first", b) {
		t.Fatal("lost pre-restart observation")
	}
	entries, err := m.Review(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("reloaded observations counted as new: %+v", entries)
	}
}

func TestFailedCommitRetainsPendingObservations(t *testing.T) {
	m, err := New(Options{DBPath: filepath.Join(t.TempDir(), "baseline.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.db.SetMaxOpenConns(1)
	for _, sql := range []string{
		"PRAGMA foreign_keys=ON",
		"CREATE TABLE parent(id INTEGER PRIMARY KEY)",
		"CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TRIGGER fail_commit AFTER INSERT ON profile BEGIN INSERT INTO child VALUES(1); END",
	} {
		if _, err := m.db.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	b := Behavior{Action: "spawn", Detail: "worker"}
	m.Observe("nginx", b)
	if err := m.Tick(context.Background()); err == nil {
		t.Fatal("expected commit failure")
	}
	if _, err := m.db.Exec("DROP TRIGGER fail_commit"); err != nil {
		t.Fatal(err)
	}
	if err := m.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	entries, err := m.Review(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("pending observation lost: %+v", entries)
	}
}

func TestSealFailureDoesNotPublishDetectMode(t *testing.T) {
	m, err := New(Options{DBPath: filepath.Join(t.TempDir(), "baseline.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.db.Exec("CREATE TRIGGER fail_seal BEFORE INSERT ON state WHEN NEW.key='sealed_at' BEGIN SELECT RAISE(ABORT,'seal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if err := m.ForceSeal(context.Background()); err == nil {
		t.Fatal("expected failed seal")
	}
	if m.Mode() != ModeObserve || !m.Status().SealAt.IsZero() {
		t.Fatal("published unpersisted seal")
	}
}

func TestNetworkBaselineDoesNotAuthorizeAnotherDestination(t *testing.T) {
	m, _ := New(Options{})
	first := mkEvent("ebpf.net", map[string]string{"kind": "net_connect", "dst_ip": "203.0.113.1", "dst_port": "443", "protocol": "tcp"})
	b, ok := EventToBehavior(first)
	if !ok {
		t.Fatal("missing endpoint behavior")
	}
	m.Observe("nginx", b)
	if err := m.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	first.Tags["dst_ip"] = "203.0.113.2"
	changed, ok := EventToBehavior(first)
	if !ok || m.IsKnown("nginx", changed) {
		t.Fatal("new host accepted on known port")
	}
	delete(first.Tags, "dst_ip")
	if _, ok := EventToBehavior(first); ok {
		t.Fatal("missing endpoint must not be suppressible")
	}
}
