package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func TestReputationCLI(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "x.sock")
	srv := localapi.NewServer(socket, localapi.OptionAllowUIDs(uint32(os.Geteuid())))
	var gotOracles bool
	srv.RegisterHandler("reputation.status", func(context.Context, json.RawMessage) (any, error) {
		return reputationStatusReply{Enabled: true, Status: domainrep.Status{
			Feeds:          []domainrep.FeedStatus{{Name: "hagezi_tif", Category: "threat", Enabled: true, Loaded: true, Entries: 10, AgeSeconds: 60}},
			OraclesEnabled: true,
			Oracles:        []domainrep.OracleStatus{{Name: "quad9", State: "ok"}},
			Privacy:        domainrep.PrivacyNote,
		}}, nil
	})
	srv.RegisterHandler("reputation.check", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Query   string `json:"query"`
			Oracles bool   `json:"oracles"`
		}
		_ = json.Unmarshal(raw, &req)
		gotOracles = req.Oracles
		return domainrep.Verdict{Query: req.Query, Kind: "domain", Strength: "strong", Lists: []string{"hagezi_tif"},
			Oracle: []domainrep.OracleResult{{Oracle: "quad9", Blocked: true, Signature: "nxdomain_no_soa+ede17"}}}, nil
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Stop() })

	run := func(args ...string) string {
		cmd := newReputationCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append(args, "--sock", socket))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	if out := run("status"); !strings.Contains(out, "hagezi_tif") || !strings.Contains(out, "quad9") || !strings.Contains(out, "privacy:") {
		t.Errorf("status output:\n%s", out)
	}
	if out := run("check", "evil.example-bad.com"); !strings.Contains(out, "strength:   strong") || !strings.Contains(out, "sig=nxdomain_no_soa+ede17") || !gotOracles {
		t.Errorf("check output:\n%s", out)
	}
	run("check", "--offline", "evil.example-bad.com")
	if gotOracles {
		t.Error("--offline still requested oracles")
	}
}
