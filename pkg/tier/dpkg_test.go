package tier

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDpkgOwnership(t *testing.T) {
	root := t.TempDir()
	info := filepath.Join(root, "info")
	if err := os.MkdirAll(info, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "nginx")
	body := []byte("\x7fELF fake nginx")
	if err := os.WriteFile(bin, body, 0o755); err != nil {
		t.Fatal(err)
	}
	m := md5.Sum(body)
	s := sha256.Sum256(body)
	sha := hex.EncodeToString(s[:])
	os.WriteFile(filepath.Join(info, "nginx-core.list"), []byte("/.\n"+bin+"\n"), 0o644)
	os.WriteFile(filepath.Join(info, "nginx-core.md5sums"), []byte(hex.EncodeToString(m[:])+"  "+bin[1:]+"\n"), 0o644)
	status := filepath.Join(root, "status")
	os.WriteFile(status, []byte("Package: nginx-core\n"), 0o644)
	d := &DpkgOwnership{InfoDir: info, StatusFile: status}

	if got, det := d.Owned(bin, sha); got != Yes {
		t.Fatalf("owned: %s %s", got, det)
	}
	if got, _ := d.Owned(bin, sha256Hex("other")); got != Unknown {
		t.Fatalf("digest mismatch must be Unknown, got %s", got)
	}
	other := filepath.Join(root, "dropper")
	os.WriteFile(other, []byte("x"), 0o755)
	if got, _ := d.Owned(other, sha256Hex("x")); got != No {
		t.Fatalf("unlisted: %s", got)
	}
	// Modified package file: md5 mismatch => No (after the dpkg status changes
	// the cache is invalidated; here we bump the status mtime).
	os.WriteFile(bin, []byte("trojaned"), 0o755)
	later := time.Now().Add(time.Hour)
	os.Chtimes(status, later, later)
	if got, _ := d.Owned(bin, sha256Hex("trojaned")); got != No {
		t.Fatalf("md5 mismatch: %s", got)
	}
	if got, _ := (&DpkgOwnership{InfoDir: filepath.Join(root, "missing")}).Owned(bin, sha); got != Unknown {
		t.Fatalf("no dpkg db: %s", got)
	}
	if got, _ := d.Owned("", sha); got != Unknown {
		t.Fatal("empty path")
	}
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// On a Debian/Ubuntu host the real database must recognise a coreutils
// binary (skipped elsewhere).
func TestDpkgOwnershipLiveHost(t *testing.T) {
	if _, err := os.Stat("/var/lib/dpkg/status"); err != nil {
		t.Skip("no dpkg database")
	}
	path := "/usr/bin/ls"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skip("no /usr/bin/ls")
	}
	s := sha256.Sum256(raw)
	d := &DpkgOwnership{}
	got, det := d.Owned(path, hex.EncodeToString(s[:]))
	if got != Yes {
		t.Fatalf("/usr/bin/ls ownership %s (%s)", got, det)
	}
	t.Logf("%s: %s", path, det)
}
