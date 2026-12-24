package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

const pivotWarning = "local pivot risk: egress to 127.0.0.1:5432/tcp (loopback) is allowed; whatever listens there is not caged, so it can relay the workload's traffic anywhere"

// `cage add` prints, and `cage status` shows, the local-pivot warning the
// armed receipt carries. A workload without one shows nothing extra.
func TestCageAddAndStatusShowLocalPivotWarning(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "project1", Kind: cageworkload.KindSystemd, Unit: "php-fpm@project1.service"}); err != nil {
		t.Fatal(err)
	}
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.arm": func(json.RawMessage) (any, error) {
			return cagearm.Record{Version: 1, Workload: "project1", PolicyVersion: 4, Entries: 3, LocalPivotWarnings: []string{pivotWarning}}, nil
		},
		"cage.status": func(json.RawMessage) (any, error) {
			return []cagearm.Status{
				{Workload: "app1", State: cagearm.StateArmed, Record: &cagearm.Record{PolicyVersion: 3, LocalPivotWarnings: []string{pivotWarning}}},
				{Workload: "app2", State: cagearm.StateArmed, Record: &cagearm.Record{PolicyVersion: 3}},
			}, nil
		},
	})
	out, err := runCageCmd("add", "project1", "--sock", sock, "--dir", dir)
	if err != nil || !strings.Contains(out, "WARNING: "+pivotWarning) {
		t.Fatalf("add must print the warning: %v\n%s", err, out)
	}
	out, err = runCageCmd("status", "--sock", sock)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "WARNING app1: "+pivotWarning) {
		t.Errorf("status must show app1's warning:\n%s", out)
	}
	if strings.Contains(out, "WARNING app2") {
		t.Errorf("app2 has no warning:\n%s", out)
	}
}
