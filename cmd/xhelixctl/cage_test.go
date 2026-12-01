package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

func runCage(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newCageCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SilenceUsage = true
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestCageWorkloadCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	out, err := runCage(t, "workload", "--dir", dir, "list")
	if err != nil || !strings.Contains(out, "No workloads registered") {
		t.Fatalf("empty list: %v\n%s", err, out)
	}
	out, err = runCage(t, "workload", "--dir", dir, "add", "--name", "project1", "--kind", "systemd", "--unit", "php-fpm@project1.service")
	if err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Registered workload project1",
		"/etc/systemd/system/xhelix-project1.slice",
		"RefuseManualStop=yes",
		"/etc/systemd/system/php-fpm@project1.service.d/10-xhelix-cage.conf",
		"Slice=xhelix-project1.slice",
		"Nothing is installed or restarted by xhelix",
		"NOT caged",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("add output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ExecCondition") {
		t.Errorf("enrollment output carries a start gate whose command does not exist yet:\n%s", out)
	}
	// The registry dir holds exactly the one registry file (plus dot-files).
	// Whether anything was written elsewhere cannot be asserted from here; the
	// code has no path that writes outside --dir.
	entries, _ := os.ReadDir(dir)
	var visible []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			visible = append(visible, e.Name())
		}
	}
	if len(visible) != 1 || visible[0] != "project1.yaml" {
		t.Fatalf("registry dir holds %v", visible)
	}
	if !strings.Contains(out, "systemctl restart -- 'php-fpm@project1.service'") {
		t.Errorf("restart hint is not quoted:\n%s", out)
	}
	if _, err := runCage(t, "workload", "--dir", dir, "add", "--name", "node2", "--kind", "launcher", "--user", "node2"); err != nil {
		t.Fatal(err)
	}
	for label, args := range map[string][]string{
		"dash in name":   {"--name", "app-one", "--kind", "systemd", "--unit", "a.service"},
		"duplicate name": {"--name", "project1", "--kind", "systemd", "--unit", "b.service"},
		"duplicate unit": {"--name", "other", "--kind", "systemd", "--unit", "php-fpm@project1.service"},
		"root launcher":  {"--name", "r", "--kind", "launcher", "--user", "root"},
		"missing kind":   {"--name", "k"},
	} {
		if out, err := runCage(t, append([]string{"workload", "--dir", dir, "add"}, args...)...); err == nil {
			t.Errorf("%s accepted:\n%s", label, out)
		}
	}
	out, err = runCage(t, "workload", "--dir", dir, "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Workloads []cageworkload.Workload `json:"workloads"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed.Workloads) != 2 || listed.Workloads[0].Name != "node2" || listed.Workloads[1].Name != "project1" {
		t.Fatalf("json list: %v %+v\n%s", err, listed, out)
	}
	out, err = runCage(t, "workload", "--dir", dir, "show", "node2")
	if err != nil || !strings.Contains(out, "xhelix-node2.slice") || strings.Contains(out, ".service.d/") {
		t.Fatalf("show launcher workload: %v\n%s", err, out)
	}
	if _, err := runCage(t, "workload", "--dir", dir, "show", "absent"); err == nil {
		t.Error("show of an unregistered workload succeeded")
	}
	if _, err := runCage(t, "workload", "--dir", dir, "remove", "node2"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCage(t, "workload", "--dir", dir, "remove", "node2"); err == nil {
		t.Error("second remove succeeded")
	}
	out, _ = runCage(t, "workload", "--dir", dir, "list")
	if strings.Contains(out, "node2") || !strings.Contains(out, "project1") {
		t.Fatalf("list after remove:\n%s", out)
	}
}
