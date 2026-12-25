//go:build linux && xhelix_vm

// VM proof of the DNS/updater hardening (agent DNSK) on the REAL kernel cage:
//
//  1. a resolution that started before the cage was re-armed under a new policy
//     version is DISCARDED (the kernel set is not touched, the new receipt stays
//     authoritative) and the next cycle applies under the fresh token;
//  2. a receipt-write failure after a successful kernel switch ends in the typed
//     applied_unrecorded state (kernel enforces the new set, start gate refuses),
//     then reconciles from kernel readback once the receipt is writable;
//  3. two names and a static rule share an address: only the unreferenced
//     permissions expire, and the verified kernel readback shows it.
//
// Like tests/vm/dns2 it uses the REAL egressguard cgroup hook, cagearm.Armer,
// AllowUpdater, cagedns Refresher and the system resolver (names come from
// /etc/hosts). The only fake is the policy source: a hand-sealed policy (valid
// hash, no signed activation) fed through cagearm.PolicySource.
//
// Run on a DISPOSABLE VM with the xhelix daemon stopped:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_DNSK=1 /tmp/dnsk
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

const (
	cgRoot   = "/sys/fs/cgroup"
	hostsBeg = "# dnsk-fixture-begin"
	hostsEnd = "# dnsk-fixture-end"
	port     = "18443"
	wlName   = "dnsk"
	slice    = "xhelix-dnsk.slice"
	nameA    = "a.dnsk.test"
	nameB    = "b.dnsk.test"
)

var failed bool

func check(name string, ok bool, detail string) {
	st := "PASS"
	if !ok {
		st, failed = "FAIL", true
	}
	fmt.Printf("%s: %s  [%s]\n", st, name, detail)
}

func fatal(msg string, err error) {
	fmt.Printf("FATAL: %s: %v\n", msg, err)
	os.Exit(1)
}

func run(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func probe(host, p string) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.Dial("tcp", net.JoinHostPort(host, p))
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			fmt.Println("denied")
		} else {
			fmt.Println("error: " + err.Error())
		}
		return
	}
	fmt.Println("ok " + c.RemoteAddr().String())
	_ = c.Close()
}

type src struct{ p *cagepolicy.Policy }

func (f src) ActivePolicy(key, _ string) (cagepolicy.Policy, error) {
	if key != f.p.Unit {
		return cagepolicy.Policy{}, errors.New("no active policy")
	}
	return *f.p, nil
}

func sealed(unit string, version int, static []string, named ...string) cagepolicy.Policy {
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: version, Unit: unit}
	for _, s := range static {
		p.Egress = append(p.Egress, cagepolicy.EgressAllow{IP: s, Port: 18443, Proto: "tcp"})
	}
	for _, n := range named {
		p.EgressNamed = append(p.EgressNamed, cagepolicy.NamedAllow{Name: n, Port: 18443, Proto: "tcp"})
	}
	p.Hash = p.ComputeHash()
	return p
}

func setHosts(lines ...string) {
	raw, _ := os.ReadFile("/etc/hosts")
	var keep []string
	skip := false
	for _, l := range strings.Split(string(raw), "\n") {
		switch {
		case l == hostsBeg:
			skip = true
		case l == hostsEnd:
			skip = false
		case !skip:
			keep = append(keep, l)
		}
	}
	for len(keep) > 0 && keep[len(keep)-1] == "" {
		keep = keep[:len(keep)-1]
	}
	if len(lines) > 0 {
		keep = append(keep, hostsBeg)
		keep = append(keep, lines...)
		keep = append(keep, hostsEnd)
	}
	if err := os.WriteFile("/etc/hosts", []byte(strings.Join(keep, "\n")+"\n"), 0o644); err != nil {
		fatal("write /etc/hosts", err)
	}
}

func listenOn(ip string) net.Listener {
	l, err := net.Listen("tcp", net.JoinHostPort(ip, port))
	if err != nil {
		fatal("listen "+ip, err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l
}

// hookLookup runs fn while a lookup is "in flight", then asks the real resolver.
type hookLookup struct{ fn func() }

func (h hookLookup) LookupAddrs(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	if h.fn != nil {
		h.fn()
	}
	return cagedns.SystemLookup{}.LookupAddrs(ctx, host)
}

func entries(v cagearm.EffectiveView) string {
	var s []string
	for _, e := range v.Entries {
		s = append(s, fmt.Sprintf("%s:%d", e.IP, e.Port))
	}
	return strings.Join(s, ",")
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "probe" {
		probe(os.Args[2], os.Args[3])
		return
	}
	if len(os.Args) != 1 || os.Getenv("XHELIX_DISPOSABLE_DNSK") != "1" {
		fmt.Println("REFUSED: dnsk fixture needs the disposable guest (XHELIX_DISPOSABLE_DNSK=1)")
		os.Exit(125)
	}
	comm, _ := os.ReadFile("/proc/1/comm")
	check("pid1_is_systemd", strings.TrimSpace(string(comm)) == "systemd", strings.TrimSpace(string(comm)))

	addrs := []string{"198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13"}
	for _, a := range addrs {
		if out, err := run("ip", "addr", "add", a+"/32", "dev", "lo"); err != nil && !strings.Contains(out, "exists") && !strings.Contains(out, "already assigned") {
			fatal("ip addr add "+a+": "+out, err)
		}
	}
	defer func() {
		for _, a := range addrs {
			_, _ = run("ip", "addr", "del", a+"/32", "dev", "lo")
		}
		setHosts()
	}()
	for _, ip := range addrs {
		defer listenOn(ip).Close()
	}

	wl := cageworkload.Workload{Name: wlName, Kind: cageworkload.KindLauncher, User: "nobody"}
	reg, err := cageworkload.New([]cageworkload.Workload{wl})
	if err != nil {
		fatal("registry", err)
	}
	pol := sealed(wl.LearningKey(), 1, []string{"198.51.100.99"}, nameA)
	if out, err := run("systemctl", "start", slice); err != nil {
		fatal("start slice: "+out, err)
	}
	backend, bname := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, cgRoot+"/xhelix.slice")
	if bname != "ebpf-cgroup-connect" {
		fatal("backend", errors.New(bname))
	}
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	defer guard.Close()
	if r, ok := backend.(interface{ Reconcile() error }); ok {
		if err := r.Reconcile(); err != nil {
			fatal("reconcile", err)
		}
	}
	inst, ok := guard.(cagearm.Installer)
	if !ok {
		fatal("guard", errors.New("no workload-policy installer"))
	}
	armer := &cagearm.Armer{Dir: cagearm.DefaultDir, CgroupFS: cgRoot, Registry: func() *cageworkload.Registry { return reg },
		Policies: src{&pol}, Guard: inst, BootID: func() string { return "boot" },
		StartSlice: func(unit string) error { _, err := run("systemctl", "start", "--", unit); return err },
		Identity:   cagearm.SystemctlIdentity}
	defer func() { _ = armer.Disarm(wlName) }()
	app := func(host string) string {
		out, _ := run("systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--slice="+slice, "-p", "User=nobody", os.Args[0], "probe", host, port)
		return out
	}
	policy := func(string) (cagedns.Allowed, error) {
		eps, err := pol.EgressEndpoints()
		if err != nil {
			return cagedns.Allowed{}, err
		}
		names, err := cagedns.NamesFromPolicy(pol)
		return cagedns.Allowed{Static: eps, Names: names, PolicyHash: pol.Hash}, err
	}
	newRef := func(look cagedns.Lookup) *cagedns.Refresher {
		ref, err := cagedns.NewRefresher(cagedns.RefresherOptions{
			Resolver: cagedns.NewResolver(cagedns.ResolverOptions{Lookup: look, MinTTL: 2 * time.Second, MaxTTL: 4 * time.Second,
				// the fixture's "remote" servers are addresses on lo, which the resolver
				// would refuse as "an address of this host": switch that one rule off here
				LocalAddrs: func() []netip.Addr { return nil }}),
			Updater: cagearm.NewAllowUpdater(armer), Policy: policy, Armed: armer.ReceiptWorkloads,
			MinUpdateInterval: time.Second,
		})
		if err != nil {
			fatal("refresher", err)
		}
		return ref
	}
	arm := func() {
		_ = armer.Disarm(wlName)
		if _, err := armer.Arm(wlName, ""); err != nil {
			fatal("arm", err)
		}
	}
	ctx := context.Background()

	// ---- 1. stale resolution discarded when the policy/generation changes mid-resolution
	fmt.Println("== 1. stale resolution discarded")
	setHosts("198.51.100.10 " + nameA)
	arm()
	gen0 := armer.Verify(wlName).Record.Receipt.Generation
	inflight := true
	ref := newRef(hookLookup{fn: func() {
		if !inflight {
			return
		}
		inflight = false
		time.Sleep(500 * time.Millisecond)                                  // the lookup is slow
		pol = sealed(wl.LearningKey(), 2, []string{"198.51.100.99"}, nameA) // new policy version (new hash)
		arm()                                                               // re-armed under it: new generation
	}})
	ref.Refresh(ctx)
	ws := ref.Status().Workloads[0]
	v := armer.EffectiveAllows(wlName)
	check("stale_result_discarded_and_counted", ws.DiscardedResults == 1 && ws.ApplyState == "discarded", fmt.Sprintf("%+v", ws))
	check("kernel_still_holds_only_the_new_static_set", v.Verified && entries(v) == "198.51.100.99:18443", fmt.Sprintf("%s verified=%v gen=%d (armed at %d)", entries(v), v.Verified, v.Generation, gen0))
	check("new_receipt_is_authoritative", v.PolicyVersion == 2 && armer.Verify(wlName).State == cagearm.StateArmed, fmt.Sprintf("pv=%d", v.PolicyVersion))
	check("discarded_answer_not_usable_from_cage", app("198.51.100.10") == "denied", app("198.51.100.10"))
	time.Sleep(2 * time.Second)
	ref.Refresh(ctx)
	check("next_cycle_applies_under_fresh_token", strings.HasPrefix(app("198.51.100.10"), "ok "), app("198.51.100.10"))

	// ---- 2. receipt write failure after a successful kernel switch
	fmt.Println("== 2. receipt write failure")
	arm()
	ref = newRef(hookLookup{})
	ref.Refresh(ctx) // applies .10
	setHosts("198.51.100.11 " + nameA)
	tmp := cagearm.DefaultDir + "/" + wlName + ".json.tmp"
	if err := os.Mkdir(tmp, 0o700); err != nil {
		fatal("block receipt", err)
	}
	if err := os.WriteFile(tmp+"/x", []byte("x"), 0o600); err != nil {
		fatal("block receipt", err)
	}
	time.Sleep(5 * time.Second)
	ref.Refresh(ctx)
	ws = ref.Status().Workloads[0]
	st := armer.Verify(wlName)
	check("typed_applied_unrecorded", ws.ApplyState == "applied_unrecorded" && ws.PendingUnrecorded, fmt.Sprintf("apply_state=%s pending=%v err=%q", ws.ApplyState, ws.PendingUnrecorded, ws.LastError))
	check("kernel_enforces_the_new_set", strings.HasPrefix(app("198.51.100.11"), "ok ") && app("198.51.100.10") == "denied", app("198.51.100.11")+" / "+app("198.51.100.10"))
	check("start_gate_fails_closed_with_the_partial_state", st.State == cagearm.StateBroken && strings.Contains(st.Reason, "receipt write failed"), st.Reason)
	check("unrecorded_is_not_a_verified_view", !armer.EffectiveAllows(wlName).Verified, "")
	if err := os.RemoveAll(tmp); err != nil {
		fatal("unblock", err)
	}
	time.Sleep(2 * time.Second)
	ref.Refresh(ctx) // Snapshot reconciles from kernel readback
	ws = ref.Status().Workloads[0]
	v = armer.EffectiveAllows(wlName)
	check("reconciled_from_readback", armer.Verify(wlName).State == cagearm.StateArmed && !ws.PendingUnrecorded && v.Verified, fmt.Sprintf("state=%s pending=%v", armer.Verify(wlName).State, ws.PendingUnrecorded))
	check("effective_view_lists_the_new_set", entries(v) == "198.51.100.11:18443,198.51.100.99:18443", entries(v))

	// ---- 3. shared addresses: only unreferenced permissions expire
	fmt.Println("== 3. shared address expiry")
	pol = sealed(wl.LearningKey(), 3, []string{"198.51.100.99", "198.51.100.10"}, nameA, nameB)
	arm()
	setHosts("198.51.100.10 "+nameA, "198.51.100.11 "+nameA, "198.51.100.10 "+nameB)
	time.Sleep(6 * time.Second) // Go's resolver re-reads /etc/hosts at most every 5 s
	ref = newRef(hookLookup{})
	ref.Refresh(ctx)
	v = armer.EffectiveAllows(wlName)
	check("shared_initial_set", entries(v) == "198.51.100.10:18443,198.51.100.11:18443,198.51.100.99:18443", entries(v))
	prov := ref.Provenance(wlName, []egressguard.Endpoint{{IP: netip.MustParseAddr("198.51.100.10"), Protocol: 6, Port: 18443}})
	p10 := prov[egressguard.Endpoint{IP: netip.MustParseAddr("198.51.100.10"), Protocol: 6, Port: 18443}]
	check("shared_address_names_every_reason", strings.Join(p10, ",") == "name a.dnsk.test,name b.dnsk.test,static policy", strings.Join(p10, ","))
	// a rotates away from both .10 and .11 to .12; b stays on .10; .10 is also static
	setHosts("198.51.100.12 "+nameA, "198.51.100.10 "+nameB)
	time.Sleep(6 * time.Second)
	ref.Refresh(ctx)
	v = armer.EffectiveAllows(wlName)
	check("rotation_keeps_shared_and_static_expires_only_unreferenced", v.Verified && entries(v) == "198.51.100.10:18443,198.51.100.12:18443,198.51.100.99:18443", entries(v))
	check("unreferenced_address_denied_from_cage", app("198.51.100.11") == "denied" && strings.HasPrefix(app("198.51.100.10"), "ok "), app("198.51.100.11"))
	// b rotates too: .10 is still static-listed, so it stays
	setHosts("198.51.100.12 "+nameA, "198.51.100.13 "+nameB)
	time.Sleep(6 * time.Second)
	ref.Refresh(ctx)
	v = armer.EffectiveAllows(wlName)
	check("static_rule_keeps_its_address", v.Verified && entries(v) == "198.51.100.10:18443,198.51.100.12:18443,198.51.100.13:18443,198.51.100.99:18443", entries(v))

	if failed {
		fmt.Println("DNSK FAILED")
		os.Exit(1)
	}
	fmt.Println("DNSK ALL PASS")
}
