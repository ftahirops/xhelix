package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

type withNames struct {
	cagearm.Record
	Hostnames []cagedns.Name `json:"hostnames"`
}

type statusWithNames struct {
	cagearm.Status
	Hostnames      []cagedns.Name `json:"hostnames"`
	HostnamesError string         `json:"hostnames_error,omitempty"`
}

// `cage add` and `cage status` show the hostnames of the signed policy.
func TestCageAddAndStatusShowSignedHostnames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "project1", Kind: cageworkload.KindSystemd, Unit: "php-fpm@project1.service"}); err != nil {
		t.Fatal(err)
	}
	names := []cagedns.Name{{Host: "api.example.com", Port: 443, Proto: "tcp"}}
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.arm": func(json.RawMessage) (any, error) {
			return withNames{Record: cagearm.Record{Version: 1, Workload: "project1", PolicyVersion: 4, Entries: 3}, Hostnames: names}, nil
		},
		"cage.status": func(json.RawMessage) (any, error) {
			return []statusWithNames{
				{Status: cagearm.Status{Workload: "app1", State: cagearm.StateArmed, Record: &cagearm.Record{PolicyVersion: 3, Entries: 2}}, Hostnames: names},
				{Status: cagearm.Status{Workload: "app2", State: cagearm.StateUnarmed}, Hostnames: []cagedns.Name{}},
				{Status: cagearm.Status{Workload: "app3", State: cagearm.StateArmed, Record: &cagearm.Record{PolicyVersion: 3}}, HostnamesError: "policy does not verify"},
			}, nil
		},
	})
	out, err := runCageCmd("add", "project1", "--sock", sock, "--dir", dir)
	if err != nil || !strings.Contains(out, "Hostnames in the signed policy: api.example.com:443/tcp") || !strings.Contains(out, "cage.dns_refresh") {
		t.Fatalf("add: %v\n%s", err, out)
	}
	out, err = runCageCmd("status", "--sock", sock)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"HOSTNAMES (signed policy)", "api.example.com:443/tcp", "? (policy does not verify)"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
}
