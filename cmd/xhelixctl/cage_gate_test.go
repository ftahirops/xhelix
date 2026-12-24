package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// fakeCageDaemon serves cage.* on a temp socket with canned answers.
func fakeCageDaemon(t *testing.T, handlers map[string]func(json.RawMessage) (any, error)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.sock")
	s := localapi.NewServer(path)
	for name, fn := range handlers {
		fn := fn
		s.RegisterHandler(name, func(_ context.Context, raw json.RawMessage) (any, error) { return fn(raw) })
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	return path
}

func runCageCmd(args ...string) (string, error) {
	cmd := newCageCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SilenceUsage = true
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func receiptDir(t *testing.T, names ...string) string {
	dir := t.TempDir()
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n+".json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func answer(st cagearm.Status) map[string]func(json.RawMessage) (any, error) {
	return map[string]func(json.RawMessage) (any, error){"cage.verify": func(json.RawMessage) (any, error) { return st, nil }}
}

// The start gate fails closed: exit status 0 only when the workload is not
// caged or its cage is verified.
func TestCageVerifyGate(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-daemon.sock")
	cases := []struct {
		name     string
		receipts []string
		sock     func() string
		wantOK   bool
		wantText string
	}{
		{"never caged, daemon down", nil, func() string { return missing }, true, ""},
		{"never caged, daemon says unarmed", nil, func() string {
			return fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateUnarmed}))
		}, true, ""},
		{"caged, daemon down", []string{"app1"}, func() string { return missing }, false, "cannot confirm"},
		{"caged and verified", []string{"app1"}, func() string {
			return fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateArmed}))
		}, true, ""},
		{"caged but kernel does not match", []string{"app1"}, func() string {
			return fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateBroken, Reason: "armed in an earlier boot"}))
		}, false, "earlier boot"},
		{"receipt but daemon says unarmed", []string{"app1"}, func() string {
			return fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateUnarmed}))
		}, false, "unarmed"},
		{"unknown state is not armed", []string{"app1"}, func() string { return fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: "weird"})) }, false, "not in force"},
	}
	for _, c := range cases {
		out, err := runCageCmd("verify", "app1", "--sock", c.sock(), "--receipts", receiptDir(t, c.receipts...))
		if c.wantOK && err != nil {
			t.Errorf("%s: gate refused: %v\n%s", c.name, err, out)
		}
		if !c.wantOK {
			if err == nil {
				t.Errorf("%s: gate allowed the start", c.name)
			} else if !strings.Contains(err.Error(), c.wantText) {
				t.Errorf("%s: error %q does not mention %q", c.name, err, c.wantText)
			}
		}
	}
	for _, bad := range []string{"../x", "a/b", "..", "."} {
		if _, err := runCageCmd("verify", bad, "--sock", missing, "--receipts", t.TempDir()); err == nil {
			t.Errorf("gate accepted workload name %q", bad)
		}
	}
	// A receipt path that exists but cannot be inspected is not "never caged":
	// here the "directory" is a regular file, so looking up the receipt fails
	// with ENOTDIR, not "not found".
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCageCmd("verify", "app1", "--sock", missing, "--receipts", notADir); err == nil {
		t.Error("gate allowed a start when the receipt could not be inspected")
	}
	// A receipt directory that does not exist at all means nothing was ever armed.
	if _, err := runCageCmd("verify", "app1", "--sock", missing, "--receipts", filepath.Join(t.TempDir(), "never-created")); err != nil {
		t.Errorf("gate refused a never-caged workload: %v", err)
	}
}

func TestCageAddPrintsGatedDropIn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "project1", Kind: cageworkload.KindSystemd, Unit: "php-fpm@project1.service"}); err != nil {
		t.Fatal(err)
	}
	var asked map[string]string
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){"cage.arm": func(raw json.RawMessage) (any, error) {
		_ = json.Unmarshal(raw, &asked)
		return cagearm.Record{Version: 1, Workload: "project1", PolicyVersion: 4, Entries: 3, SliceID: 77}, nil
	}})
	out, err := runCageCmd("add", "project1", "--sock", sock, "--dir", dir, "--sha", strings.Repeat("a", 64))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if asked["workload"] != "project1" || asked["sha256"] != strings.Repeat("a", 64) {
		t.Fatalf("the daemon was asked %v", asked)
	}
	for _, want := range []string{"policy version 4", "3 allowed egress entries", "After=xhelix.service", "Slice=xhelix-project1.slice",
		"ExecCondition=+/usr/local/bin/xhelixctl cage verify project1", "/etc/systemd/system/php-fpm@project1.service.d/10-xhelix-cage.conf", "Nothing is installed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// A daemon refusal is shown, and nothing is printed as armed.
	sock = fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){"cage.arm": func(json.RawMessage) (any, error) {
		return nil, os.ErrPermission
	}})
	if out, err := runCageCmd("add", "project1", "--sock", sock, "--dir", dir); err == nil || strings.Contains(out, "Armed") {
		t.Fatalf("refused arm: err=%v out=%s", err, out)
	}
}

func TestCageStatusAndRemove(t *testing.T) {
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.status": func(json.RawMessage) (any, error) {
			return []cagearm.Status{
				{Workload: "app1", State: cagearm.StateArmed, Record: &cagearm.Record{PolicyVersion: 3, Entries: 2}},
				{Workload: "app2", State: cagearm.StateUnarmed},
				{Workload: "app3", State: cagearm.StateBroken, Reason: "armed in an earlier boot"},
			}, nil
		},
		"cage.disarm": func(raw json.RawMessage) (any, error) { return map[string]any{"ok": true}, nil },
	})
	out, err := runCageCmd("status", "--sock", sock)
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 3 {
			rows[f[0]] = f[1:]
		}
	}
	if strings.Join(rows["app1"][:3], " ") != "armed v3 2" || rows["app2"][0] != "unarmed" || rows["app3"][0] != "armed_unverified" || !strings.Contains(out, "earlier boot") {
		t.Fatalf("status table:\n%s", out)
	}
	if out, err := runCageCmd("remove", "app1", "--sock", sock); err != nil || !strings.Contains(out, "start gate") {
		t.Fatalf("remove: %v\n%s", err, out)
	}
}
