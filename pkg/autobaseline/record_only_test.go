package autobaseline

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestDiagnosticRecordsCannotSealOrRestoreLegacyFamiliarity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	b := Behavior{Action: "outbound", Detail: "v2:tcp:203.0.113.7:443"}
	old, err := New(Options{DBPath: path})
	if err != nil {
		t.Fatal(err)
	}
	old.Observe("app", b)
	if err := old.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{DBPath: path, ObservationOnly: true, Observation: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.Mode() != ModeRecord || m.IsKnown("app", b) {
		t.Fatal("old host-wide seal became scoped authority")
	}
	m.Observe("other", b)
	if m.Status().BinariesObserved != 2 {
		t.Fatal("diagnostics stopped recording")
	}
	if err := m.Tick(context.Background()); err != nil {
		t.Fatal("diagnostic tick repeatedly attempted forbidden seal", err)
	}
	if err := m.ForceSeal(context.Background()); err == nil {
		t.Fatal("diagnostic records sealed")
	}
	if m.Mode() != ModeRecord {
		t.Fatal("diagnostic authority mode changed")
	}
}
