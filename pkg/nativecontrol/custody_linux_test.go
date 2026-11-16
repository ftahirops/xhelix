//go:build linux

package nativecontrol

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCustodyChangesWithdrawAndPreventRestart(t *testing.T) {
	for _, mode := range []string{"state-replaced", "state-modified", "lock-replaced", "marker-missing", "session-missing", "directory-replaced"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			f.claim(t)
			p := f.begin(t)
			defer func() {
				select {
				case <-p.resume:
				default:
					close(p.resume)
				}
			}()
			path := filepath.Join(f.cfg.Directory, stateName)
			switch mode {
			case "state-replaced":
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				replacement := path + ".replacement"
				if err := os.WriteFile(replacement, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(replacement, path); err != nil {
					t.Fatal(err)
				}
			case "state-modified":
				if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "lock-replaced":
				path = filepath.Join(f.cfg.Directory, lockName)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "marker-missing":
				if err := os.Remove(filepath.Join(f.cfg.Directory, markerName)); err != nil {
					t.Fatal(err)
				}
			case "session-missing":
				if err := os.Remove(filepath.Join(f.cfg.Directory, sessionName)); err != nil {
					t.Fatal(err)
				}
			case "directory-replaced":
				if err := os.Rename(f.cfg.Directory, f.cfg.Directory+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(f.cfg.Directory, 0700); err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(f.cfg.Directory + ".old")
			}
			if p.ctx.Err() == nil {
				t.Fatal("custody change left admission active")
			}
			p.finish(t, true)
			if f.s.Status().Error == "" {
				t.Fatal("custody failure not sticky")
			}
			_ = f.s.Close(context.Background())
			// Deleting both state and all evidence of initialization is outside local
			// rollback resistance. Do not interpret a new empty directory as proof
			// of the replaced directory's history or reopen it here.
			if mode != "directory-replaced" && mode != "session-missing" {
				if other, err := Open(f.cfg); err == nil {
					other.Close(context.Background())
					t.Fatal("custody failure silently recovered")
				}
			}
		})
	}
}

func TestUnsafeFilesAndMissingInitializedStateDeny(t *testing.T) {
	for _, mode := range []string{"symlink", "fifo", "permissions", "hardlink", "missing-state", "oversize", "trailing", "unknown", "signature", "released-unsigned", "bad-hash", "unclean-session"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			f.claim(t)
			f.hold(t, Scope{Kind: "host"}, "incident")
			if err := f.s.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(f.cfg.Directory, stateName)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/dev/null", path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.Chmod(path, 0640); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, path+".link"); err != nil {
					t.Fatal(err)
				}
			case "missing-state":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.Truncate(path, maxStateBytes+1); err != nil {
					t.Fatal(err)
				}
			case "unclean-session":
				if err := os.WriteFile(filepath.Join(f.cfg.Directory, sessionName), []byte("unclean"), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				var state State
				if err := json.Unmarshal(raw, &state); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "trailing":
					raw = append(raw, []byte(" {}")...)
				case "unknown":
					raw = append([]byte("{\"unexpected\":true,"), raw[1:]...)
				case "signature":
					owner := state.Owners["secret/main"]
					owner.ObjectHash = strings.Repeat("f", 64)
					state.Owners["secret/main"] = owner
					state.Hash = hashState(state)
					raw, _ = json.Marshal(state)
				case "released-unsigned":
					state.Holds[0].ReleasedAt = state.CheckedAt
					state.Hash = hashState(state)
					raw, _ = json.Marshal(state)
				case "bad-hash":
					state.Target = "other"
					raw, _ = json.Marshal(state)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() {
				other, err := Open(f.cfg)
				if err == nil {
					other.Close(context.Background())
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unsafe state opened")
				}
			case <-time.After(time.Second):
				t.Fatal("special file blocked startup")
			}
		})
	}
}

func TestAuthorityClockExpiryAndRegressionAreFailClosed(t *testing.T) {
	for _, mode := range []string{"expiry", "backward"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			f.claim(t)
			p := f.begin(t)
			defer func() {
				select {
				case <-p.resume:
				default:
					close(p.resume)
				}
			}()
			f.s.mu.Lock()
			at := f.s.state.Owners[f.want.Resource].ExpiresAt
			if mode == "backward" {
				at = f.s.lastWall.Add(-time.Second)
			}
			f.s.now = func() time.Time { return at }
			f.s.mu.Unlock()
			err := p.ctx.Err()
			if err == nil {
				t.Fatal("clock change left authority active")
			}
			if mode == "expiry" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("got %v", err)
			}
			if again := p.ctx.Err(); again != err {
				t.Fatalf("context error changed: %v then %v", err, again)
			}
			p.finish(t, true)
			if f.allowed(t, f.subject, f.want) {
				t.Fatal("expired/regressed authority admitted")
			}
		})
	}
}

func TestPrivateDirectoryRejectsSymlinkAncestorsAndPermissions(t *testing.T) {
	for _, mode := range []string{"final-symlink", "ancestor-symlink", "mode"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			if err := f.s.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			cfg := f.cfg
			if mode == "mode" {
				if err := os.Chmod(cfg.Directory, 0755); err != nil {
					t.Fatal(err)
				}
			} else {
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(cfg.Directory, link); err != nil {
					t.Fatal(err)
				}
				cfg.Directory = link
				if mode == "ancestor-symlink" {
					if err := os.Mkdir(filepath.Join(f.cfg.Directory, "nested"), 0700); err != nil {
						t.Fatal(err)
					}
					cfg.Directory = filepath.Join(link, "nested")
				}
			}
			if other, err := Open(cfg); err == nil {
				other.Close(context.Background())
				t.Fatal("unsafe directory accepted")
			}
		})
	}
}

func TestUncleanSessionCannotResumeEvenWithValidState(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	// Simulate process loss after all writers stop, retaining the session marker.
	f.s.mu.Lock()
	err := f.s.disk.close(false)
	f.s.closed = true
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if other, err := Open(f.cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("unclean session resumed")
	}
}
