package cagearm

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReceiptDirMustBeOwnerOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cage")
	if err := CheckReceiptDir(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing dir: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckReceiptDir(dir); err != nil {
		t.Fatalf("0700 dir refused: %v", err)
	}
	for _, mode := range []os.FileMode{0o755, 0o770, 0o707} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if err := CheckReceiptDir(dir); err == nil {
			t.Errorf("mode %o accepted", mode)
		}
	}
}

// F6: an Armer whose receipt dir became group/world accessible neither arms
// (the receipt would be deletable) nor verifies armed.
func TestArmerRefusesLooseReceiptDir(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.a.Dir, 0o777); err != nil {
		t.Fatal(err)
	}
	st := e.a.Verify("app1")
	if st.State != StateBroken || !strings.Contains(st.Reason, "receipt directory") {
		t.Fatalf("a world-writable receipt dir verified as %+v", st)
	}
}
