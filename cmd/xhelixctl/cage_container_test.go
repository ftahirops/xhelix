package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

func TestCageRunContainer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	for _, w := range []cageworkload.Workload{
		{Name: "web", Kind: cageworkload.KindContainer, User: "10001:10001"},
		{Name: "app2", Kind: cageworkload.KindLauncher, User: "app2user"},
	} {
		if err := cageworkload.Add(dir, w); err != nil {
			t.Fatal(err)
		}
	}
	var execed []string
	oldExec, oldEUID, oldPath, oldStat := cageRunExec, cageRunEUID, cageRunPath, cageRunStat
	oldDrv, oldEval, oldEnv := cageContainerDriver, cageContainerEval, cageContainerEnv
	defer func() {
		cageRunExec, cageRunEUID, cageRunPath, cageRunStat = oldExec, oldEUID, oldPath, oldStat
		cageContainerDriver, cageContainerEval, cageContainerEnv = oldDrv, oldEval, oldEnv
	}()
	cageRunExec = func(bin string, argv []string, _ []string) error { execed = append([]string{bin}, argv...); return nil }
	cageRunEUID = func() int { return 0 }
	cageRunPath = func(n string) (string, error) { return "/usr/bin/" + n, nil }
	cageRunStat = func(string) (os.FileInfo, error) { return nil, nil }
	driver := "systemd"
	cageContainerDriver = func(string, string) (string, error) { return driver, nil }
	cageContainerEval = func(p string) (string, error) { return p, nil }
	env := map[string]string{}
	cageContainerEnv = func(k string) string { return env[k] }
	missing := filepath.Join(t.TempDir(), "no-daemon.sock")
	run := func(args ...string) error {
		execed = nil
		_, err := runCageCmd(append([]string{"run-container", "--dir", dir, "--sock", missing, "--receipts", receiptDir(t)}, args...)...)
		return err
	}

	if err := run("web", "--", "--rm", "-p", "127.0.0.1:8080:80", "nginx:1.27", "nginx"); err != nil {
		t.Fatalf("a valid container start was refused: %v", err)
	}
	got := strings.Join(execed, " ")
	want := "/usr/bin/docker docker run --name web --cgroup-parent=xhelix-web.slice --user 10001:10001 --cap-drop=ALL --security-opt no-new-privileges --read-only --pids-limit 512 --rm -p 127.0.0.1:8080:80 nginx:1.27 nginx"
	if got != want {
		t.Fatalf("exec argv\n got %s\nwant %s", got, want)
	}

	// every refusal of the pure builder reaches the CLI and nothing is executed
	for label, args := range map[string][]string{
		"privileged":     {"web", "--", "--privileged", "alpine"},
		"cap-add":        {"web", "--", "--cap-add=SYS_ADMIN", "alpine"},
		"network host":   {"web", "--", "--network", "host", "alpine"},
		"pid host":       {"web", "--", "--pid=host", "alpine"},
		"ipc host":       {"web", "--", "--ipc", "host", "alpine"},
		"userns host":    {"web", "--", "--userns=host", "alpine"},
		"cgroup-parent":  {"web", "--", "--cgroup-parent=/", "alpine"},
		"device":         {"web", "--", "--device", "/dev/mem", "alpine"},
		"user root":      {"web", "--", "--user", "root", "alpine"},
		"docker socket":  {"web", "--", "-v", "/var/run/docker.sock:/s", "alpine"},
		"bind /":         {"web", "--", "-v", "/:/h", "alpine"},
		"bind /etc":      {"web", "--", "-v", "/etc:/h:ro", "alpine"},
		"bind /proc":     {"web", "--", "--mount", "type=bind,source=/proc,target=/p", "alpine"},
		"bind /sys":      {"web", "--", "-v", "/sys:/s", "alpine"},
		"unparseable":    {"web", "--", "--what-is-this", "alpine"},
		"no image":       {"web", "--", "--rm"},
		"no dash":        {"web", "alpine"},
		"unknown":        {"ghost", "--", "alpine"},
		"launcher kind":  {"app2", "--", "alpine"},
		"dash too early": {"--", "web", "alpine"},
	} {
		if err := run(args...); err == nil || execed != nil {
			t.Errorf("%s: err=%v execed=%q; must refuse and not exec", label, err, execed)
		}
	}
	// a bind source that resolves into a forbidden tree
	cageContainerEval = func(p string) (string, error) {
		if p == "/srv/link" {
			return "/etc", nil
		}
		return p, nil
	}
	if err := run("web", "--", "-v", "/srv/link:/m", "alpine"); err == nil || execed != nil {
		t.Errorf("symlink into /etc: err=%v execed=%q", err, execed)
	}
	cageContainerEval = func(string) (string, error) { return "", errors.New("gone") }
	if err := run("web", "--", "-v", "/srv/gone:/m", "alpine"); err == nil || execed != nil {
		t.Errorf("unresolvable bind source: err=%v execed=%q", err, execed)
	}
	cageContainerEval = func(p string) (string, error) { return p, nil }

	// cgroupfs driver would leave the cage
	driver = "cgroupfs"
	if err := run("web", "--", "alpine"); err == nil || !strings.Contains(err.Error(), "cgroup driver") || execed != nil {
		t.Errorf("cgroupfs driver: err=%v execed=%q", err, execed)
	}
	driver = "systemd"
	// a remote engine
	env["DOCKER_HOST"] = "tcp://elsewhere:2375"
	if err := run("web", "--", "alpine"); err == nil || execed != nil {
		t.Errorf("DOCKER_HOST: err=%v execed=%q", err, execed)
	}
	delete(env, "DOCKER_HOST")
	// not root
	cageRunEUID = func() int { return 1000 }
	if err := run("web", "--", "alpine"); err == nil || execed != nil {
		t.Errorf("non-root caller: err=%v execed=%q", err, execed)
	}
	cageRunEUID = func() int { return 0 }
	// slice unit not installed
	cageRunStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	if err := run("web", "--", "alpine"); err == nil || !strings.Contains(err.Error(), "not installed") || execed != nil {
		t.Errorf("missing slice unit: err=%v execed=%q", err, execed)
	}
	cageRunStat = func(string) (os.FileInfo, error) { return nil, nil }
	// caged (receipt exists) but the daemon cannot confirm: same gate as the unit
	rec := receiptDir(t)
	if err := os.WriteFile(filepath.Join(rec, "web.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	execed = nil
	if _, err := runCageCmd("run-container", "web", "--dir", dir, "--sock", missing, "--receipts", rec, "--", "alpine"); err == nil || !strings.Contains(err.Error(), "cannot confirm") || execed != nil {
		t.Errorf("caged container with the daemon down: err=%v execed=%q; must fail closed", err, execed)
	}
}

func TestCageWorkloadCLIContainer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	out, err := runCage(t, "workload", "--dir", dir, "add", "--name", "web", "--kind", "container", "--user", "10001:10001")
	if err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	for _, want := range []string{"Registered workload web", "xhelix-web.slice", "RefuseManualStop=yes", "--cgroup-parent=xhelix-web.slice",
		"cgroup_parent: xhelix-web.slice", "ExecCondition=+/usr/local/bin/xhelixctl cage verify web", "cage run-container web --"} {
		if !strings.Contains(out, want) {
			t.Errorf("add output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"--privileged", "--cap-add"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	for _, user := range []string{"root", "0:0", "1000", "web"} {
		if out, err := runCage(t, "workload", "--dir", dir, "add", "--name", "w"+strings.ReplaceAll(user, ":", ""), "--kind", "container", "--user", user); err == nil {
			t.Errorf("container workload with user %q registered:\n%s", user, out)
		}
	}
	if out, err := runCage(t, "workload", "--dir", dir, "list"); err != nil || !strings.Contains(out, "user 10001:10001") {
		t.Errorf("list: %v\n%s", err, out)
	}
}
