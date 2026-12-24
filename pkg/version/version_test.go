package version

import "testing"

// Version and Commit are overwritten by -ldflags in release builds; a
// default build must still carry non-empty identifiers.
func TestDefaultsNonEmpty(t *testing.T) {
	if Version == "" || Commit == "" {
		t.Fatalf("Version=%q Commit=%q", Version, Commit)
	}
}
