package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/deception/sinkhole"
)

func TestOpenLoggerErrorsAndDefaults(t *testing.T) {
	t.Setenv("XHELIX_SINKHOLE_LOG_FD", "zzz")
	if _, _, err := openLogger(""); err == nil {
		t.Error("bad fd accepted")
	}
	t.Setenv("XHELIX_SINKHOLE_LOG_FD", "")
	if _, _, err := openLogger(filepath.Join(t.TempDir(), "no", "dir", "x")); err == nil {
		t.Error("unwritable path accepted")
	}
	l, closer, err := openLogger("")
	if err != nil || l == nil || closer != nil {
		t.Errorf("stderr default: %v %v %v", l, closer, err)
	}
}

// The logger the binary builds must record a beacon from a real loopback
// connection into a 0600 file.
func TestSinkholeBeaconLoggedToFile(t *testing.T) {
	t.Setenv("XHELIX_SINKHOLE_LOG_FD", "")
	p := filepath.Join(t.TempDir(), "s.jsonl")
	logger, closer, err := openLogger(p)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("perms = %v", st.Mode().Perm())
	}
	sh, err := sinkhole.New(sinkhole.Config{Logger: logger, Ports: []sinkhole.PortConfig{{Addr: "127.0.0.1:0", Mode: sinkhole.ModeRaw}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Start(); err != nil {
		t.Skip("cannot listen on loopback:", err)
	}
	c, err := net.Dial("tcp", sh.Addrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("beacon-payload\n"))
	c.Close()
	// The accept loop is asynchronous: wait (bounded) for the end record
	// before stopping, otherwise Stop can win the race with Accept.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, _ := os.ReadFile(p); strings.Contains(string(b), `"type":"beacon_end"`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	sh.Stop()
	closer.Close()
	b, _ := os.ReadFile(p)
	for _, typ := range []string{"beacon_start", "beacon_end"} {
		if !strings.Contains(string(b), `"type":"`+typ+`"`) {
			t.Errorf("missing %s record: %q", typ, b)
		}
	}
}
