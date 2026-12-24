//go:build linux && xhelix_vm

// VM end-to-end of hostnames-in-the-signed-policy (agent DNS2). It uses the
// REAL kernel cage (egressguard cgroup connect hook, enforce mode), the REAL
// cagearm.Armer and AllowUpdater, the REAL cagedns Refresher and the REAL
// system resolver (names are mapped by /etc/hosts, so the answers are under the
// test's control). The ONLY fake is the policy source: an ACTIVE signed policy
// needs a signed activation and a 7-day attested shadow soak, so (like
// tests/vm/cagesystemd) the guest feeds a hand-sealed policy (valid hash, no
// Ed25519 activation) through the cagearm.PolicySource interface.
//
// The app is this same binary run as `probe HOST PORT` inside the cage slice as
// user nobody (systemd-run --slice=xhelix-dns2.slice -p User=nobody).
//
// Run on a DISPOSABLE VM with the xhelix daemon stopped:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_DNS2=1 /tmp/dns2 /usr/local/bin/xhelixctl
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
	"github.com/xhelix/xhelix/pkg/localapi"
)

const (
	cgRoot   = "/sys/fs/cgroup"
	hostsBeg = "# dns2-fixture-begin"
	hostsEnd = "# dns2-fixture-end"
	port     = "18443"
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

// probe is the caged app: connect to HOST:PORT (resolved by the system
// resolver when HOST is a name) and print what happened.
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

type fixedPolicy struct{ p *cagepolicy.Policy }

func (f fixedPolicy) ActivePolicy(key, _ string) (cagepolicy.Policy, error) {
	if key != f.p.Unit {
		return cagepolicy.Policy{}, errors.New("no active policy")
	}
	return *f.p, nil
}

func sealed(unit string, named ...string) cagepolicy.Policy {
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: unit,
		Egress: []cagepolicy.EgressAllow{{IP: "198.51.100.99", Port: 9, Proto: "tcp"}}}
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

func main() {
	if len(os.Args) == 4 && os.Args[1] == "probe" {
		probe(os.Args[2], os.Args[3])
		return
	}
	if len(os.Args) != 2 || os.Getenv("XHELIX_DISPOSABLE_DNS2") != "1" {
		fmt.Println("REFUSED: dns2 fixture needs the disposable guest (XHELIX_DISPOSABLE_DNS2=1) and the xhelixctl path as its argument")
		os.Exit(125)
	}
	ctlBin := os.Args[1]
	comm, _ := os.ReadFile("/proc/1/comm")
	check("pid1_is_systemd", strings.TrimSpace(string(comm)) == "systemd", strings.TrimSpace(string(comm)))

	// addresses on lo (public-looking: 198.51.100.0/24 is TEST-NET-2, not private)
	addrs := []string{"198.51.100.10", "198.51.100.11", "198.51.100.12", "169.254.169.254"}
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
	for _, ip := range append(addrs, "127.0.0.1") {
		defer listenOn(ip).Close()
	}
	const (
		allowed  = "allowed.example.test"
		other    = "notinpolicy.example.test"
		wlName   = "dns2"
		slice    = "xhelix-dns2.slice"
		legacy   = "/etc/xhelix/workloads.d/dns2.dns.json"
		legacyDr = "/etc/xhelix/workloads.d"
	)
	setHosts("198.51.100.10 "+allowed, "198.51.100.11 "+other)

	wl := cageworkload.Workload{Name: wlName, Kind: cageworkload.KindLauncher, User: "nobody"}
	reg, err := cageworkload.New([]cageworkload.Workload{wl})
	if err != nil {
		fatal("registry", err)
	}
	pol := sealed(wl.LearningKey(), allowed)
	src := fixedPolicy{p: &pol}

	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, cgRoot+"/xhelix.slice")
	if name != "ebpf-cgroup-connect" {
		fatal("backend", errors.New(name))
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
		Policies: src, Guard: inst, BootID: func() string { return "boot" },
		StartSlice: func(unit string) error { _, err := run("systemctl", "start", "--", unit); return err },
		Identity:   cagearm.SystemctlIdentity}
	if out, err := run("systemctl", "start", slice); err != nil {
		fatal("start slice: "+out, err)
	}
	rec, err := armer.Arm(wlName, "")
	check("arm_from_signed_policy", err == nil && rec.Entries == 1, fmt.Sprintf("rec=%+v err=%v", rec, err))
	defer func() { _ = armer.Disarm(wlName) }()

	app := func(host, p string) string {
		out, _ := run("systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--slice="+slice, "-p", "User=nobody", os.Args[0], "probe", host, p)
		return out
	}

	// the refresher: only source of names is the policy; real system resolver
	policy := func(w string) (cagedns.Allowed, error) {
		p, err := src.ActivePolicy("workload:"+w, "")
		if err != nil {
			return cagedns.Allowed{}, err
		}
		eps, err := p.EgressEndpoints()
		if err != nil {
			return cagedns.Allowed{}, err
		}
		names, err := cagedns.NamesFromPolicy(p)
		if err != nil {
			return cagedns.Allowed{}, err
		}
		return cagedns.Allowed{Static: eps, Names: names}, nil
	}
	ref, err := cagedns.NewRefresher(cagedns.RefresherOptions{
		Resolver: cagedns.NewResolver(cagedns.ResolverOptions{MinTTL: 2 * time.Second, MaxTTL: 4 * time.Second}),
		Updater:  cagearm.NewAllowUpdater(armer), Policy: policy, Armed: armer.ReceiptWorkloads,
		MinUpdateInterval: 2 * time.Second,
	})
	if err != nil {
		fatal("refresher", err)
	}
	ctx := context.Background()

	// 1. caged, refresher not run yet: the name is not usable
	check("before_refresh_name_is_denied", app(allowed, port) == "denied", app(allowed, port))

	// 2. an app resolves an allowed name and connects
	ref.Refresh(ctx)
	r := app(allowed, port)
	check("allowed_name_resolves_and_connects", strings.HasPrefix(r, "ok 198.51.100.10:"), r)

	// 3. a name NOT in the signed policy is refused, even with a legacy unsigned declaration
	_ = os.MkdirAll(legacyDr, 0o755)
	if err := os.WriteFile(legacy, []byte(`{"names":[{"host":"`+other+`","port":18443,"proto":"tcp"}]}`), 0o644); err != nil {
		fatal("legacy file", err)
	}
	defer os.Remove(legacy)
	time.Sleep(3 * time.Second)
	ref.Refresh(ctx)
	r = app(other, port)
	files, _ := cagedns.LegacyDeclFiles(legacyDr)
	check("name_not_in_signed_policy_is_denied", r == "denied", r)
	check("unsigned_dns_json_has_no_effect_and_is_reported", r == "denied" && len(files) == 1 && files[0] == "dns2.dns.json", fmt.Sprint(files))
	for _, n := range ref.Status().Workloads[0].Names {
		if n.Host == other {
			check("refresher_never_looked_up_unsigned_name", false, n.Host)
		}
	}

	// 4. tampering with the policy after sealing is rejected: nothing is added
	tampered := sealed(wl.LearningKey(), allowed)
	tampered.EgressNamed = append(tampered.EgressNamed, cagepolicy.NamedAllow{Name: other, Port: 18443, Proto: "tcp"}) // hash NOT recomputed
	good := pol
	pol = tampered
	time.Sleep(3 * time.Second)
	ref.Refresh(ctx)
	r = app(other, port)
	st := ref.Status().Workloads[0]
	check("tampered_policy_rejected_nothing_added", r == "denied" && strings.Contains(st.LastError, "does not verify"), fmt.Sprintf("probe=%s lasterr=%q", r, st.LastError))
	_, eperr := tampered.EgressEndpoints()
	check("tampered_policy_does_not_verify_for_arming_either", eperr != nil, fmt.Sprint(eperr))
	pol = good

	// 5. a resolver change (name moves to a new IP) is followed within the TTL
	setHosts("198.51.100.12 "+allowed, "198.51.100.11 "+other)
	time.Sleep(5 * time.Second) // > MaxTTL 4s and > MinUpdateInterval 2s
	ref.Refresh(ctx)
	r = app(allowed, port)
	old := app("198.51.100.10", port)
	check("name_moved_to_new_ip_is_followed", strings.HasPrefix(r, "ok 198.51.100.12:"), r)
	check("old_ip_no_longer_allowed", old == "denied", old)

	// 6. loopback / metadata answers are refused; previous set kept
	for _, bad := range []string{"127.0.0.1", "169.254.169.254"} {
		setHosts(bad+" "+allowed, "198.51.100.11 "+other)
		time.Sleep(5 * time.Second)
		ref.Refresh(ctx)
		st = ref.Status().Workloads[0]
		direct := app(bad, port)
		check("answer_"+bad+"_refused_in_status", len(st.Names) == 1 && strings.Contains(st.Names[0].LastError, "refused"), st.Names[0].LastError)
		check("answer_"+bad+"_not_reachable_from_cage", direct == "denied", direct)
		check("answer_"+bad+"_previous_set_kept", strings.HasPrefix(app("198.51.100.12", port), "ok 198.51.100.12:"), "")
	}

	// 7. xhelixctl shows refresher state (served like the daemon's cage.dns)
	sock := "/run/dns2.sock"
	_, _ = localapi.RemoveStaleSocket(sock)
	srv := localapi.NewServer(sock, localapi.OptionAllowUIDs(0))
	legacyFiles, _ := cagedns.LegacyDeclFiles(legacyDr)
	srv.RegisterHandler("cage.dns", func(context.Context, json.RawMessage) (any, error) {
		s := ref.Status()
		s.LegacyFiles = legacyFiles
		return s, nil
	})
	if err := srv.Start(ctx); err != nil {
		fatal("serve", err)
	}
	out, err := run(ctlBin, "cage", "dns", "status", "--sock", sock)
	fmt.Println(out)
	check("xhelixctl_dns_status_lists_name_and_ignored_file", err == nil && strings.Contains(out, allowed) && strings.Contains(out, "dns2.dns.json"), "")
	_ = srv.Shutdown(ctx)

	if failed {
		fmt.Println("DNS2 FAILED")
		os.Exit(1)
	}
	fmt.Println("DNS2 ALL PASS")
}
