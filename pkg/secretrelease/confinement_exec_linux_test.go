//go:build linux

package secretrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Ordinary files under private fixture roots exercise readback mechanics only;
// no test claims these files are executing processes or attested kernel ELF.
func TestMeasuredExecutableReadbackRejectsImageAndMetadataSubstitution(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root metadata fixture")
	}
	for _, mode := range []string{"valid", "wrong-digest", "changed-inode", "writable", "hardlink", "non-elf", "oversize", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "1234"), 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "1234", "exe")
			raw := []byte("\x7fELFnative-application-fixture")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			var st unix.Stat_t
			if err := unix.Stat(path, &st); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			e := &ConfinementLaunchEvidenceV2{ExeDevice: st.Dev, ExeInode: st.Ino, AppSHA256: hex.EncodeToString(sum[:])}
			ctx := context.Background()
			switch mode {
			case "wrong-digest":
				e.AppSHA256 = "invalid"
			case "changed-inode":
				os.Rename(path, path+".old")
				os.WriteFile(path, raw, 0600)
			case "writable":
				os.Chmod(path, 0666)
			case "hardlink":
				os.Link(path, path+".link")
			case "non-elf":
				os.WriteFile(path, []byte("not an ELF application"), 0600)
			case "oversize":
				os.Truncate(path, maxConfinementExecutableBytes+1)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err = verifyConfinementV2Executable(ctx, fd, 1234, e)
			if mode == "valid" && err != nil {
				t.Fatal(err)
			}
			if mode != "valid" && err == nil {
				t.Fatal("unapproved executable admitted")
			}
		})
	}
}
