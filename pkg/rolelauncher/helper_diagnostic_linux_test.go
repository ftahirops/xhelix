//go:build linux

package rolelauncher

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestHelperFailurePacketNeverBorrowsErrorText(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	secret := "NEVER-REPORT-key=/private/secret argv=token env=PASSWORD"
	helperWriteFailureAt(int(w.Fd()), HelperFailAppArmorOpen, fmt.Errorf("%s: %w", secret, unix.EACCES))
	w.Close()
	raw, err := io.ReadAll(io.LimitReader(r, HelperFailureLimit+1))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || len(raw) > HelperFailureLimit || bytes.Contains(raw, []byte(secret)) || strings.Contains(string(raw), "/private") {
		t.Fatalf("diagnostic leaked raw error or exceeded budget: %q", raw)
	}
	var p HelperPacket
	if err = helperDecode(bytes.TrimSpace(raw), &p); err != nil {
		t.Fatal(err)
	}
	if p.FailureStage != HelperFailAppArmorOpen || p.Errno != uint32(unix.EACCES) || p.Error != "protected launch helper failed" {
		t.Fatalf("safe stage/errno missing: %+v", p)
	}
}
func TestHelperFailureFullPipeCannotBlock(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	fd := int(w.Fd())
	if err = unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte{'x'}, 4096)
	full := false
	for written := 0; written < 2<<20; written += len(chunk) {
		_, err = unix.Write(fd, chunk)
		if err == unix.EAGAIN {
			full = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !full {
		t.Fatal("fixture pipe never filled")
	}
	done := make(chan struct{})
	go func() { helperWriteFailureAt(fd, HelperFailConfigValidate, fmt.Errorf("PRIVATE-ERROR")); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("diagnostic reporting blocked on a full pipe")
	}
}
