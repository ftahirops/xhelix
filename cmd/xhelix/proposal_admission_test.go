package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/appregistry"
	"github.com/xhelix/xhelix/pkg/contractcompiler"
	"github.com/xhelix/xhelix/pkg/contractpropose"
	"github.com/xhelix/xhelix/pkg/redzones"
)

func proposalTestApp(name, binary string) appregistry.App {
	return appregistry.App{Name: name, Mode: appregistry.ModeLocked, Services: []appregistry.Service{{
		Name: "php-fpm", UnitName: "php-fpm.service", CgroupMatch: "/system.slice/php-fpm.service",
		BinaryPath: binary, ServiceType: appregistry.ServicePhpFpm,
	}}}
}

func proposalTestProvider(t *testing.T) (*daemonProposalProvider, *appregistry.Registry, *contractpropose.Store) {
	t.Helper()
	dir := t.TempDir()
	reg, err := appregistry.Open(filepath.Join(dir, "apps.db"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := contractpropose.Open(filepath.Join(dir, "proposals.db"))
	if err != nil {
		_ = reg.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close(); _ = store.Close() })
	return &daemonProposalProvider{reg: reg, store: store, compiler: contractcompiler.NewManager(redzones.Default(), "", nil)}, reg, store
}

func TestProposalApprovalRejectsCrossApplicationDeclaration(t *testing.T) {
	provider, reg, store := proposalTestProvider(t)
	if err := reg.Create(proposalTestApp("wp", "/usr/sbin/php-fpm8.2")); err != nil {
		t.Fatal(err)
	}
	other := proposalTestApp("other", "/usr/sbin/php-fpm9.9")
	declaration, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	target := contractcompiler.Compile(other, redzones.Default())
	p, err := store.Create(contractpropose.Proposal{App: "wp", TargetSHA: target.ArtifactSHA, DeclarationJSON: declaration})
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Approve("wp", p.ID, "reviewer"); err == nil {
		t.Fatal("cross-application declaration was approved")
	}
	wp, _ := reg.Get("wp")
	otherLive, _ := reg.Get("other")
	if wp == nil || wp.Services[0].BinaryPath != "/usr/sbin/php-fpm8.2" || otherLive != nil {
		t.Fatalf("rejected proposal mutated a registered app: wp=%+v other=%+v", wp, otherLive)
	}
}

func TestProposalApprovalRejectsTargetChangedSinceReview(t *testing.T) {
	provider, reg, store := proposalTestProvider(t)
	if err := reg.Create(proposalTestApp("wp", "/usr/sbin/php-fpm8.2")); err != nil {
		t.Fatal(err)
	}
	proposed := proposalTestApp("wp", "/usr/sbin/php-fpm9.9")
	declaration, err := json.Marshal(proposed)
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.Create(contractpropose.Proposal{App: "wp", TargetSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", DeclarationJSON: declaration})
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Approve("wp", p.ID, "reviewer"); err == nil {
		t.Fatal("proposal with target hash different from compiled declaration was approved")
	}
	live, _ := reg.Get("wp")
	if live == nil || live.Services[0].BinaryPath != "/usr/sbin/php-fpm8.2" {
		t.Fatalf("stale proposal mutated live app: %+v", live)
	}
}
