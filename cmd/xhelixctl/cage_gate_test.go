package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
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
	if err := os.Chmod(dir, 0o700); err != nil { // the gate requires a 0700 receipt dir
		t.Fatal(err)
	}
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
		"ExecCondition=+/usr/local/bin/xhelixctl cage verify --require-caged project1", "NoNewPrivileges=yes", "RestrictSUIDSGID=yes", "CapabilityBoundingSet=\n", "Delegate=no", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "/etc/systemd/system/php-fpm@project1.service.d/10-xhelix-cage.conf", "Nothing is installed"} {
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

// cage run: launches through systemd-run only when every check passes.
func TestCageRun(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	for _, w := range []cageworkload.Workload{
		{Name: "app2", Kind: cageworkload.KindLauncher, User: "app2user"},
		{Name: "rootish", Kind: cageworkload.KindLauncher, User: "rootalias"},
		{Name: "project1", Kind: cageworkload.KindSystemd, Unit: "php-fpm@project1.service"},
	} {
		if err := cageworkload.Add(dir, w); err != nil {
			t.Fatal(err)
		}
	}
	var execed []string
	oldExec, oldLook, oldEUID, oldPath, oldStat := cageRunExec, cageRunLookup, cageRunEUID, cageRunPath, cageRunStat
	defer func() {
		cageRunExec, cageRunLookup, cageRunEUID, cageRunPath, cageRunStat = oldExec, oldLook, oldEUID, oldPath, oldStat
	}()
	cageRunExec = func(bin string, argv []string, _ []string) error { execed = append([]string{bin}, argv...); return nil }
	cageRunLookup = func(name string) (*user.User, error) {
		switch name {
		case "app2user":
			return &user.User{Uid: "1001", Gid: "1002"}, nil
		case "rootalias":
			return &user.User{Uid: "0", Gid: "0"}, nil // an account that is uid 0 under another name
		}
		return nil, errors.New("unknown user")
	}
	cageRunEUID = func() int { return 0 }
	cageRunPath = func(string) (string, error) { return "/usr/bin/systemd-run", nil }
	cageRunStat = func(string) (os.FileInfo, error) { return nil, nil }
	missing := filepath.Join(t.TempDir(), "no-daemon.sock")
	run := func(args ...string) error {
		execed = nil
		_, err := runCageCmd(append([]string{"run"}, append(args, "--dir", dir, "--sock", missing, "--receipts", receiptDir(t))...)...)
		return err
	}

	if err := run("app2", "/usr/bin/python3", "/opt/app2/run.py"); err != nil {
		t.Fatalf("a valid launch was refused: %v", err)
	}
	if len(execed) < 8 || execed[0] != "/usr/bin/systemd-run" || execed[1] != "systemd-run" ||
		!strings.Contains(strings.Join(execed, " "), "--slice=xhelix-app2.slice --uid=1001 --gid=1002") ||
		execed[len(execed)-1] != "/opt/app2/run.py" {
		t.Fatalf("exec argv: %q", execed)
	}
	for label, args := range map[string][]string{
		"unknown workload":     {"ghost", "/bin/true"},
		"systemd workload":     {"project1", "/bin/true"},
		"uid 0 under an alias": {"rootish", "/bin/true"},
		"relative command":     {"app2", "python3"},
	} {
		if err := run(args...); err == nil || execed != nil {
			t.Errorf("%s: err=%v execed=%q; must refuse and not exec", label, err, execed)
		}
	}
	// not root
	cageRunEUID = func() int { return 1000 }
	if err := run("app2", "/bin/true"); err == nil || execed != nil {
		t.Errorf("non-root caller: err=%v execed=%q", err, execed)
	}
	cageRunEUID = func() int { return 0 }
	// slice unit not installed
	cageRunStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	if err := run("app2", "/bin/true"); err == nil || !strings.Contains(err.Error(), "not installed") || execed != nil {
		t.Errorf("missing slice unit: err=%v execed=%q", err, execed)
	}
	cageRunStat = func(string) (os.FileInfo, error) { return nil, nil }
	// caged (receipt exists) but the daemon cannot confirm: the launcher refuses like the unit gate
	rec := receiptDir(t)
	if err := os.WriteFile(filepath.Join(rec, "app2.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	execed = nil
	if _, err := runCageCmd("run", "app2", "/bin/true", "--dir", dir, "--sock", missing, "--receipts", rec); err == nil || !strings.Contains(err.Error(), "cannot confirm") || execed != nil {
		t.Errorf("caged workload with the daemon down: err=%v execed=%q; the launcher must fail closed", err, execed)
	}
}

func TestInboundSummary(t *testing.T) {
	rec := func(in *egressguard.InboundReceipt) cagearm.Record {
		var r cagearm.Record
		r.Receipt.Inbound = in
		return r
	}
	if got := inboundSummary(rec(nil)); !strings.Contains(got, "egress only") {
		t.Errorf("no inbound receipt: %q", got)
	}
	got := inboundSummary(rec(&egressguard.InboundReceipt{Generation: 1, ProgramIDs: [2]uint32{1, 2}}))
	if !strings.Contains(got, "WARNING") || !strings.Contains(got, "NO listen entries") || !strings.Contains(got, "will not start") {
		t.Errorf("an empty listen set must warn loudly: %q", got)
	}
	got = inboundSummary(rec(&egressguard.InboundReceipt{Generation: 1, ProgramIDs: [2]uint32{1, 2},
		Ports: []egressguard.InboundPort{{Protocol: 6, Port: 8080}, {Protocol: 17, Port: 53}}}))
	if !strings.Contains(got, "tcp/8080") || !strings.Contains(got, "udp/53") || strings.Contains(got, "WARNING") {
		t.Errorf("listen set: %q", got)
	}
}
