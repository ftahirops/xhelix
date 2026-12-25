package cagepolicy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F7: the pin is written by the store itself after every append, so a root
// writer who drops the newest records AND the head consistently (removing a
// trailing deactivate, say) is caught without any operator having pinned.
func TestAutomaticPinDetectsConsistentLogRollback(t *testing.T) {
	e := twoVersions(t)
	mirror := filepath.Join(t.TempDir(), "mirror.pin")
	var heads []uint64
	open := func() error {
		s, err := Open(Config{Dir: filepath.Join(e.dir, "policy"), CandidatesRoot: e.candDir, MachineID: tMach,
			Trusted: func() map[string]ed25519.PublicKey { return e.trusted }, Gate: e.gate, PinMirror: mirror,
			OnHead: func(seq uint64, _ string) { heads = append(heads, seq) }})
		if err == nil {
			e.store = s
		}
		return err
	}
	if err := open(); err != nil {
		t.Fatal(err)
	}
	mustAct(t, e, 1, ActionActivate)
	mustAct(t, e, 0, ActionDeactivate) // the newest record
	if len(heads) == 0 || heads[len(heads)-1] != 2 {
		t.Fatalf("OnHead not called with the new heads: %v", heads)
	}
	// root drops the deactivate record and rewrites the head to match
	ld := filepath.Join(e.dir, "policy", "activation")
	raw, _ := os.ReadFile(filepath.Join(ld, logFile))
	lines := bytes.SplitAfter(bytes.TrimRight(raw, "\n"), []byte("\n"))
	var first LogRec
	if err := json.Unmarshal(lines[0], &first); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ld, logFile), append(bytes.TrimRight(lines[0], "\n"), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	hb, _ := json.Marshal(logHead{Seq: first.Seq, Hash: first.Hash})
	if err := os.WriteFile(filepath.Join(ld, logHeadFile), hb, 0o600); err != nil {
		t.Fatal(err)
	}
	// the live store refuses to serve the rolled-back state ...
	if rep, err := e.store.Active(tUnit, tSHA); err == nil && rep.Policy != nil {
		t.Fatalf("rolled-back log served a live policy: %+v", rep)
	}
	// ... and a restart refuses to open it
	if err := open(); err == nil || !strings.Contains(err.Error(), "regress") {
		t.Fatalf("reopen of a rolled-back log: %v", err)
	}
	// rewriting the primary pin does not help: the mirror still remembers
	pin := `{"seq":1,"hash":"` + first.Hash + `"}`
	if err := os.WriteFile(filepath.Join(e.dir, "policy", pinsDir, pinFile), []byte(pin), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := open(); err == nil {
		t.Fatal("a forged primary pin hid the rollback from the mirror")
	}
}
