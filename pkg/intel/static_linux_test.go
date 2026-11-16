//go:build linux

package intel

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrustedStaticIOCPolicyIsStrictAndBounded(t *testing.T) {
	for _, mode := range []string{"valid", "missing", "hash", "ip", "unknown", "version", "trailing", "permissions", "directory", "symlink", "fifo", "oversize", "relative"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "iocs.yaml")
			data := "version: 1\nips: [203.0.113.7, '2001:db8::7']\nsha256: ['" + strings.Repeat("ab", 32) + "']\n"
			switch mode {
			case "hash":
				data = strings.ReplaceAll(data, strings.Repeat("ab", 32), "bad")
			case "ip":
				data = strings.ReplaceAll(data, "203.0.113.7", "not-an-IP")
			case "unknown":
				data += "unreviewed: true\n"
			case "version":
				data = strings.Replace(data, "version: 1", "version: 2", 1)
			case "trailing":
				data += "---\nversion: 1\n"
			}
			if mode != "missing" {
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "permissions":
				if err := os.Chmod(path, 0666); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Chmod(dir, 0777); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				os.Remove(path)
				if err := os.Symlink("/dev/null", path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				os.Remove(path)
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.Truncate(path, (4<<20)+1); err != nil {
					t.Fatal(err)
				}
			case "relative":
				path = "iocs.yaml"
			}
			type result struct {
				data StaticIndicators
				err  error
			}
			done := make(chan result, 1)
			go func() { v, err := LoadStaticIndicators(path); done <- result{v, err} }()
			select {
			case r := <-done:
				if mode == "valid" {
					if r.err != nil || len(r.data.IPs) != 2 || len(r.data.SHA256) != 1 {
						t.Fatal("valid policy rejected", r.err)
					}
				} else if mode == "missing" {
					if r.err != nil || len(r.data.IPs)+len(r.data.SHA256) != 0 {
						t.Fatal("missing policy not reported absent")
					}
				} else if r.err == nil {
					t.Fatal("unsafe/malformed policy accepted", mode)
				}
			case <-time.After(time.Second):
				t.Fatal("special policy file blocked startup")
			}
		})
	}
}
