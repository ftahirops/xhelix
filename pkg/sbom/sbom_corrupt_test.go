package sbom

import (
	"os"
	"path/filepath"
	"testing"
)

// A corrupt baseline must fail loudly. Loading it as empty would make
// every installed package look "new" (or, worse, let the next Scan
// overwrite the evidence of tampering).
func TestCorruptBaselineFailsLoudly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBaseline(p)
	if err == nil {
		t.Fatalf("corrupt baseline loaded silently: %+v", b)
	}
	if b != nil {
		t.Error("returned a usable baseline alongside the error")
	}
	// the corrupt file must be left untouched for forensics
	if data, _ := os.ReadFile(p); string(data) != "{not json" {
		t.Errorf("corrupt baseline was modified: %q", data)
	}
}

func TestMissingBaselineIsFreshNotError(t *testing.T) {
	b, err := NewBaseline(filepath.Join(t.TempDir(), "none.json"))
	if err != nil || b == nil {
		t.Fatalf("missing file: %v %v", b, err)
	}
}

func TestNullMapsInBaselineDoNotPanic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(p, []byte(`{"packages":null,"binaries":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBaseline(p)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.packages["x"] = Package{Name: "x"} // would panic on a nil map
	b.mu.Unlock()
}
