//go:build linux && xhelix_vm

// VM proof of `xhelixctl cage effective` and `xhelixctl cage verify --deep`
// (agent EFFV, review finding 8) on the REAL kernel cage:
//
//  1. a clean armed cage: `cage effective` lists exactly the signed tuples,
//     `cage verify --deep` reports MATCH, the fast start gate passes;
//  2. the kernel allow map is edited behind the receipt's back (one signed tuple
//     removed, one foreign tuple added): `cage verify --deep` exits non-zero and
//     NAMES both tuples, `cage effective` and the start gate fail closed;
//  3. the tamper is reverted: MATCH again;
//  4. an unreachable daemon fails every command.
//
// It runs the production egressguard hook, cagearm.Armer, the production
// cagearm.BuildEffective handler on a root-only localapi socket and the real
// xhelixctl binary. The only fake is the policy source (a hand-sealed policy).
//
// Run on a DISPOSABLE VM with the xhelix daemon stopped, xhelixctl at
// /tmp/xhelixctl:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_CAGEEFF=1 /tmp/cageeffective
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

const (
	cgRoot = "/sys/fs/cgroup"
	wlName = "cageeff"
	slice  = "xhelix-cageeff.slice"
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

// run returns combined output and the exit code.
func run(args ...string) (string, int) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		code = 127
	}
	return strings.TrimSpace(string(out)), code
}

type src struct{ p *cagepolicy.Policy }

func (f src) ActivePolicy(key, _ string) (cagepolicy.Policy, error) {
	if key != f.p.Unit {
		return cagepolicy.Policy{}, errors.New("no active policy")
	}
	return *f.p, nil
}

func main() {
	if len(os.Args) != 1 || os.Getenv("XHELIX_DISPOSABLE_CAGEEFF") != "1" {
		fmt.Println("REFUSED: cageeffective fixture needs the disposable guest (XHELIX_DISPOSABLE_CAGEEFF=1)")
		os.Exit(125)
	}
	comm, _ := os.ReadFile("/proc/1/comm")
	check("pid1_is_systemd", strings.TrimSpace(string(comm)) == "systemd", strings.TrimSpace(string(comm)))
	ctl := "/tmp/xhelixctl"

	wl := cageworkload.Workload{Name: wlName, Kind: cageworkload.KindLauncher, User: "nobody"}
	reg, err := cageworkload.New([]cageworkload.Workload{wl})
	if err != nil {
		fatal("registry", err)
	}
	pol := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: wl.LearningKey(),
		Egress: []cagepolicy.EgressAllow{{IP: "198.51.100.98", Port: 18443, Proto: "tcp"}, {IP: "198.51.100.99", Port: 18443, Proto: "tcp"}}}
	pol.Hash = pol.ComputeHash()

	if out, code := run("systemctl", "start", slice); code != 0 {
		fatal("start slice: "+out, errors.New("exit"))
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
		StartSlice: func(unit string) error {
			_, code := run("systemctl", "start", "--", unit)
			if code != 0 {
				return errors.New("systemctl start failed")
			}
			return nil
		},
		Identity: cagearm.SystemctlIdentity}
	defer func() { _ = armer.Disarm(wlName) }()
	_ = armer.Disarm(wlName)
	if _, err := armer.Arm(wlName, ""); err != nil {
		fatal("arm", err)
	}

	allowed := func(string) (cagedns.Allowed, error) {
		eps, err := pol.EgressEndpoints()
		return cagedns.Allowed{Static: eps, PolicyHash: pol.Hash}, err
	}
	sock := filepath.Join(os.TempDir(), "cageeff.sock")
	srv := localapi.NewServer(sock, localapi.OptionAllowUIDs(0))
	srv.RegisterHandler("cage.effective", func(_ context.Context, raw json.RawMessage) (any, error) {
		var r struct {
			Workload string `json:"workload"`
		}
		_ = json.Unmarshal(raw, &r)
		return cagearm.BuildEffective(armer, r.Workload, allowed, nil), nil
	})
	srv.RegisterHandler("cage.verify", func(_ context.Context, raw json.RawMessage) (any, error) {
		var r struct {
			Workload string `json:"workload"`
		}
		_ = json.Unmarshal(raw, &r)
		return armer.Verify(r.Workload), nil
	})
	if err := srv.Start(context.Background()); err != nil {
		fatal("api", err)
	}
	defer srv.Shutdown(context.Background())
	defer os.Remove(sock)

	// 1. clean cage
	fmt.Println("== 1. clean armed cage")
	out, code := run(ctl, "cage", "effective", wlName, "--sock", sock)
	fmt.Println(out)
	check("effective_lists_both_signed_tuples", code == 0 && strings.Contains(out, "198.51.100.98:18443/tcp") && strings.Contains(out, "198.51.100.99:18443/tcp") && strings.Contains(out, "static policy"), fmt.Sprintf("exit %d", code))
	out, code = run(ctl, "cage", "verify", wlName, "--deep", "--sock", sock)
	fmt.Println(out)
	check("deep_clean_is_MATCH", code == 0 && strings.Contains(out, "MATCH"), fmt.Sprintf("exit %d", code))
	out, code = run(ctl, "cage", "verify", wlName, "--sock", sock, "--receipts", cagearm.DefaultDir)
	check("start_gate_passes_clean", code == 0, fmt.Sprintf("exit %d %s", code, out))

	// 2. tamper behind the receipt's back: drop .98, add a foreign tuple
	fmt.Println("== 2. tamper the kernel map")
	rec := armer.Verify(wlName).Record.Receipt
	foreign := egressguard.Endpoint{IP: netip.MustParseAddr("203.0.113.66"), Protocol: 6, Port: 4444}
	dropped := egressguard.Endpoint{IP: netip.MustParseAddr("198.51.100.98"), Protocol: 6, Port: 18443}
	if err := egressguard.VMTamperAllow(backend, rec.CGroupID, rec.Generation, foreign, true); err != nil {
		fatal("tamper add", err)
	}
	if err := egressguard.VMTamperAllow(backend, rec.CGroupID, rec.Generation, dropped, false); err != nil {
		fatal("tamper delete", err)
	}
	out, code = run(ctl, "cage", "verify", wlName, "--deep", "--sock", sock)
	fmt.Println(out)
	check("deep_tamper_exits_nonzero", code != 0, fmt.Sprintf("exit %d", code))
	check("deep_names_the_extra_entry", strings.Contains(out, "EXTRA") && strings.Contains(out, "203.0.113.66:4444/tcp"), "")
	check("deep_names_the_missing_entry", strings.Contains(out, "MISSING") && strings.Contains(out, "198.51.100.98:18443/tcp"), "")
	out, code = run(ctl, "cage", "effective", wlName, "--sock", sock)
	check("effective_fails_closed_and_lists_nothing", code != 0 && !strings.Contains(out, "198.51.100.99:18443"), fmt.Sprintf("exit %d: %s", code, out))
	out, code = run(ctl, "cage", "verify", wlName, "--sock", sock, "--receipts", cagearm.DefaultDir)
	check("start_gate_refuses_tampered_cage", code != 0, fmt.Sprintf("exit %d: %s", code, out))

	// 3. revert
	fmt.Println("== 3. revert the tamper")
	if err := egressguard.VMTamperAllow(backend, rec.CGroupID, rec.Generation, foreign, false); err != nil {
		fatal("untamper delete", err)
	}
	if err := egressguard.VMTamperAllow(backend, rec.CGroupID, rec.Generation, dropped, true); err != nil {
		fatal("untamper add", err)
	}
	out, code = run(ctl, "cage", "verify", wlName, "--deep", "--sock", sock)
	fmt.Println(out)
	check("deep_after_revert_is_MATCH", code == 0 && strings.Contains(out, "MATCH"), fmt.Sprintf("exit %d", code))

	// 4. unreachable daemon
	fmt.Println("== 4. unreachable daemon")
	bad := filepath.Join(os.TempDir(), "nobody-listens.sock")
	out, code = run(ctl, "cage", "effective", wlName, "--sock", bad)
	check("effective_unreachable_fails", code != 0 && strings.Contains(out, "cannot ask the xhelix daemon"), fmt.Sprintf("exit %d: %s", code, out))
	out, code = run(ctl, "cage", "verify", wlName, "--deep", "--sock", bad)
	check("deep_unreachable_fails", code != 0 && strings.Contains(out, "cannot ask the xhelix daemon"), fmt.Sprintf("exit %d: %s", code, out))

	if failed {
		fmt.Println("CAGEEFF FAILED")
		os.Exit(1)
	}
	fmt.Println("CAGEEFF ALL PASS")
}
