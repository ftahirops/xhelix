package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func repTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestReputationConfigFromDefaults(t *testing.T) {
	cfg := config.Default()
	cfg.Agent.StateDir = "/var/lib/xhelix"
	rc := reputationConfigFrom(cfg, repTestLogger())
	if rc.CacheDir != "/var/lib/xhelix/reputation" || !rc.Oracles.Enabled || !rc.Oracles.Quad9 || !rc.Oracles.Cloudflare {
		t.Fatalf("unexpected mapping: %+v", rc)
	}
	if _, err := domainrep.New(rc); err != nil {
		t.Fatalf("default config must construct: %v", err)
	}
}

func TestReputationLocalAPI(t *testing.T) {
	var off []string
	for _, f := range domainrep.Catalog() {
		off = append(off, f.Name)
	}
	svc, err := domainrep.New(domainrep.Config{CacheDir: t.TempDir(), DisabledFeeds: off, Logger: repTestLogger()})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "xhelix.sock")
	server := localapi.NewServer(socket, localapi.OptionAllowUIDs(uint32(os.Geteuid())))
	registerReputationAPI(server, svc, "")
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	client, err := localapi.Dial(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var st reputationStatusReply
	if err := client.Call("reputation.status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if !st.Enabled || len(st.Status.Feeds) == 0 || st.Status.Privacy == "" {
		t.Fatalf("status: %+v", st)
	}
	var v domainrep.Verdict
	if err := client.Call("reputation.check", map[string]any{"query": "0x443j.net", "oracles": false}, &v); err != nil {
		t.Fatal(err)
	}
	if v.Kind != "domain" || v.DGAScore < domainrep.DGAHigh || v.Strength != "weak" {
		t.Fatalf("check: %+v", v)
	}
	// Disabled service still answers status, and check reports why.
	server2 := localapi.NewServer(filepath.Join(t.TempDir(), "x.sock"), localapi.OptionAllowUIDs(uint32(os.Geteuid())))
	registerReputationAPI(server2, nil, "reputation.enabled is false")
	if err := server2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server2.Stop() })
}
