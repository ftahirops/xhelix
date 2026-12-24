//go:build linux && xhelix_vm

// VM end-to-end of pkg/cagedns: hostnames from a (hash-verified) policy + REAL system resolver +
// a FAKE AllowUpdater, the status payload served over a localapi socket and
// read by the real `xhelixctl cage dns status`. It does NOT touch the kernel
// cage (that needs agent EG's ReplaceAllows API) and does not use the daemon.
//
// Usage: cagedns-e2e /path/to/xhelixctl   (everything lives in /tmp/dnse2e)
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

type fakeUpdater struct {
	mu    sync.Mutex
	calls int
	last  []egressguard.Endpoint
}

func (u *fakeUpdater) ReplaceAllows(w string, eps []egressguard.Endpoint) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	u.last = eps
	fmt.Printf("  fake updater: ReplaceAllows(%s, %d endpoints)\n", w, len(eps))
	for _, e := range eps {
		fmt.Printf("    %s proto=%d port=%d\n", e.IP, e.Protocol, e.Port)
	}
	return nil
}

type hostile struct{}

func (hostile) LookupAddrs(context.Context, string) ([]netip.Addr, time.Duration, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("127.0.0.1")}, 0, nil
}

var failed bool

func check(ok bool, msg string) {
	if ok {
		fmt.Println("PASS:", msg)
	} else {
		fmt.Println("FAIL:", msg)
		failed = true
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Println("usage: cagedns-e2e /path/to/xhelixctl")
		os.Exit(2)
	}
	dir := "/tmp/dnse2e"
	_ = os.MkdirAll(dir, 0o755)
	_ = os.Chmod(dir, 0o755)
	static := []egressguard.Endpoint{{IP: netip.MustParseAddr("203.0.113.9"), Protocol: 6, Port: 5432}}
	// the policy is the ONLY name source (the unsigned .dns.json path is gone)
	pol := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: "workload:dnsapp",
		Egress:      []cagepolicy.EgressAllow{{IP: "203.0.113.9", Port: 5432, Proto: "tcp"}},
		EgressNamed: []cagepolicy.NamedAllow{{Name: "example.com", Port: 443, Proto: "tcp"}}}
	pol.Hash = pol.ComputeHash()
	policyFn := func(string) (cagedns.Allowed, error) {
		names, err := cagedns.NamesFromPolicy(pol)
		return cagedns.Allowed{Static: static, Names: names}, err
	}
	armedFn := func() []string { return []string{"dnsapp"} }
	ctx := context.Background()

	fmt.Println("== real system resolver, fake updater ==")
	upd := &fakeUpdater{}
	ref, err := cagedns.NewRefresher(cagedns.RefresherOptions{Resolver: cagedns.NewResolver(cagedns.ResolverOptions{}), Updater: upd, Policy: policyFn, Armed: armedFn})
	if err != nil {
		panic(err)
	}
	ref.Refresh(ctx)
	st := ref.Status()
	fmt.Printf("  status: %+v\n", st.Workloads)
	check(upd.calls == 1 && len(upd.last) >= 2, "static + resolved set pushed once")
	ref.Refresh(ctx)
	check(upd.calls == 1, "second cycle with unchanged answers does not call the updater")
	hasStatic := false
	for _, e := range upd.last {
		if e == static[0] {
			hasStatic = true
		}
	}
	check(hasStatic, "static endpoint retained in the union")

	fmt.Println("== hostile resolver (rebinding to metadata + loopback) ==")
	upd2 := &fakeUpdater{}
	ref2, _ := cagedns.NewRefresher(cagedns.RefresherOptions{Resolver: cagedns.NewResolver(cagedns.ResolverOptions{Lookup: hostile{}}), Updater: upd2, Policy: policyFn, Armed: armedFn})
	ref2.Refresh(ctx)
	st2 := ref2.Status()
	check(upd2.calls == 0, "hostile answer never reaches the updater")
	check(len(st2.Workloads) == 1 && strings.Contains(st2.Workloads[0].Names[0].LastError, "refused"), "refusal is visible in status")

	fmt.Println("== status API over a socket, real xhelixctl ==")
	sock := filepath.Join(dir, "s.sock")
	_ = os.Remove(sock)
	srv := localapi.NewServer(sock)
	srv.RegisterHandler("cage.dns", func(context.Context, json.RawMessage) (any, error) { return ref.Status(), nil })
	if err := srv.Start(ctx); err != nil {
		panic(err)
	}
	defer srv.Stop()
	for _, args := range [][]string{{"cage", "dns", "status", "--sock", sock}, {"cage", "dns", "status", "--json", "--sock", sock}} {
		out, err := exec.Command(os.Args[1], args...).CombinedOutput()
		fmt.Printf("$ xhelixctl %s\n%s", strings.Join(args, " "), out)
		check(err == nil && strings.Contains(string(out), "example.com"), "xhelixctl "+strings.Join(args[2:], " "))
	}
	if failed {
		os.Exit(1)
	}
	fmt.Println("ALL PASS")
}
