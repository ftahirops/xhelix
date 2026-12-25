package cagepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F16(b): a same-size in-place edit with the mtime restored (`touch -r`) kept
// size, mtime, inode and mode identical, so the cached "verified" result was
// served for up to 30 s. The inode change time cannot be set from userland, so
// it is part of the cache fingerprint.
func TestActiveCacheSeesSameSizeEditWithRestoredMtime(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	if _, err := e.store.Active(tUnit, tSHA); err != nil {
		t.Fatal(err)
	}
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	f := filepath.Join(vdir, "policy-v0001.json")
	st, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	writable(t, f)
	raw, _ := os.ReadFile(f)
	edited := strings.Replace(string(raw), `"port": 5432`, `"port": 5433`, 1)
	if len(edited) != len(raw) || edited == string(raw) {
		t.Fatal("fixture: the edit must keep the size and change the content")
	}
	if err := os.WriteFile(f, []byte(edited), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, st.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(f, st.ModTime(), st.ModTime()); err != nil { // touch -r
		t.Fatal(err)
	}
	if rep, err := e.store.Active(tUnit, tSHA); err == nil && rep.Policy != nil {
		t.Fatalf("a stale cached result was served after a same-size, mtime-restored edit: %+v", rep.State)
	}
}
