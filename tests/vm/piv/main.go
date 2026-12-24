//go:build linux && xhelix_vm

// Guest-only proof fixture for the root-workload refusal (agent PIV).
//
// It uses a REAL systemd (real `systemctl show`, real drop-ins, real cage
// slice cgroups, real cgroup.procs and /proc) and the REAL `xhelixctl health`
// binary, but a FAKE kernel guard: arming never touches BPF, so it can run
// next to the daemon of the shared test VM. It proves the userspace decisions
// (refuse at arm, verify downgrade, health failing on a uid-0 process in an
// armed slice), not kernel enforcement.
//
// Everything it creates is prefixed "piv". Run it as a child of systemd:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_PIV=1 \
//	    /tmp/piv /tmp/xhelixctl
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

const cgRoot = "/sys/fs/cgroup"

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("PIV_CHECK %s=%s %s\n", name, state, detail)
}

func run(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func fatal(msg string, err error) {
	fmt.Printf("PIV_FATAL %s: %v\n", msg, err)
	fmt.Println("XHELIX_VM_PIV_RESULT=FAIL")
	os.Exit(1)
}

// fakeGuard installs nothing; it only remembers what Arm asked for.
type fakeGuard struct{ n int }

func (g *fakeGuard) InstallWorkloadPolicy(binary, pol, floor string, cg uint64, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error) {
	g.n++
	return egressguard.WorkloadPolicyReceipt{Binary: binary, PolicySHA256: pol, FloorDigest: floor, CGroupID: cg, AllowedEntries: len(allowed)}, nil
}
func (g *fakeGuard) VerifyWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error { return nil }
func (g *fakeGuard) RemoveWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error { return nil }

type policies map[string]cagepolicy.Policy

func (p policies) ActivePolicy(key, _ string) (cagepolicy.Policy, error) {
	if v, ok := p[key]; ok {
		return v, nil
	}
	return cagepolicy.Policy{}, fmt.Errorf("no active policy for %s", key)
}

func seal(key string) cagepolicy.Policy {
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: key,
		SHA256: strings.Repeat("d", 64), Egress: []cagepolicy.EgressAllow{{IP: "127.0.0.1", Port: 9, Proto: "tcp"}}}
	p.Hash = p.ComputeHash()
	return p
}

func main() {
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_PIV") == "" {
		fmt.Println("refusing to run: start me with systemd-run and XHELIX_DISPOSABLE_PIV=1")
		os.Exit(2)
	}
	if len(os.Args) < 2 {
		fmt.Println("usage: piv /path/to/xhelixctl")
		os.Exit(2)
	}
	ctl := os.Args[1]
	tmp, err := os.MkdirTemp("", "piv")
	if err != nil {
		fatal("tmp", err)
	}

	roots := cageworkload.Workload{Name: "pivroot", Kind: cageworkload.KindSystemd, Unit: "pivroot.service"}
	users := cageworkload.Workload{Name: "pivuser", Kind: cageworkload.KindSystemd, Unit: "pivuser.service"}
	dyn := cageworkload.Workload{Name: "pivdyn", Kind: cageworkload.KindSystemd, Unit: "pivdyn.service"}
	wls := []cageworkload.Workload{roots, users, dyn}
	reg, err := cageworkload.New(wls)
	if err != nil {
		fatal("registry", err)
	}

	var files []string
	write := func(path, text string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			fatal("mkdir", err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			fatal("write", err)
		}
		files = append(files, path)
	}
	unit := func(w cageworkload.Workload, extra string) {
		write("/etc/systemd/system/"+w.Unit, "[Unit]\nDescription=piv "+w.Name+"\n[Service]\nSlice="+w.SliceUnit()+"\nExecStart=/bin/sleep 600\n"+extra)
		write(cageworkload.SliceUnitPath(w.Name), cageworkload.RenderSliceUnit(w))
	}
	unit(roots, "")                // no User=: systemd runs it as root
	unit(users, "User=nobody\n")   // a dedicated account
	unit(dyn, "DynamicUser=yes\n") // transient non-root uid
	if out, err := run("systemctl", "daemon-reload"); err != nil {
		fatal("daemon-reload: "+out, err)
	}
	cleanup := func() {
		for _, u := range []string{"pivrootproc.service", "pivroot.service", "pivuser.service", "pivdyn.service"} {
			_, _ = run("systemctl", "stop", u)
		}
		for _, w := range wls {
			_, _ = run("systemctl", "stop", w.SliceUnit())
		}
		for _, f := range files {
			_ = os.Remove(f)
		}
		_ = os.Remove("/etc/systemd/system/pivuser.service.d/10-piv.conf")
		_ = os.Remove("/etc/systemd/system/pivuser.service.d")
		_, _ = run("systemctl", "daemon-reload")
	}
	defer cleanup()
	for _, w := range wls {
		if out, err := run("systemctl", "start", w.SliceUnit()); err != nil {
			fatal("start slice: "+out, err)
		}
	}

	armer := &cagearm.Armer{Dir: filepath.Join(tmp, "cage"), CgroupFS: cgRoot, Registry: func() *cageworkload.Registry { return reg },
		Policies: policies{roots.LearningKey(): seal(roots.LearningKey()), users.LearningKey(): seal(users.LearningKey()), dyn.LearningKey(): seal(dyn.LearningKey())},
		Guard:    &fakeGuard{}, BootID: func() string { return "piv-boot" }, Identity: cagearm.SystemctlIdentity}

	// 1. A real unit with no User= runs as root: arming is refused.
	_, err = armer.Arm("pivroot", "")
	check("piv1_root_unit_refused_at_arm", err != nil && strings.Contains(err.Error(), "refusing to arm") && strings.Contains(err.Error(), "no User="), fmt.Sprintf("err=%v", err))
	check("piv1b_no_receipt_written", armer.Verify("pivroot").State == cagearm.StateUnarmed, "")

	// 2. Non-root units arm: User=nobody and DynamicUser=yes.
	_, err = armer.Arm("pivuser", "")
	check("piv2_nonroot_unit_arms", err == nil, fmt.Sprintf("err=%v", err))
	_, err = armer.Arm("pivdyn", "")
	check("piv2b_dynamicuser_unit_arms", err == nil, fmt.Sprintf("err=%v", err))

	// 3. A root process in the armed slice: found, and `xhelixctl health` FAILS naming pid and comm.
	srv := localapi.NewServer(filepath.Join(tmp, "api.sock"), localapi.OptionAllowUIDs(0))
	srv.RegisterHandler("cage.status", func(context.Context, json.RawMessage) (any, error) { return armer.StatusAll(), nil })
	srv.RegisterHandler("cage.workloads", func(context.Context, json.RawMessage) (any, error) { return []string{}, nil })
	srv.RegisterHandler("coldstore.stats", func(context.Context, json.RawMessage) (any, error) { return map[string]any{}, nil })
	if err := srv.Start(context.Background()); err != nil {
		fatal("api", err)
	}
	defer srv.Shutdown(context.Background())
	runDir, stateDir := filepath.Join(tmp, "run"), filepath.Join(tmp, "state")
	_ = os.MkdirAll(runDir, 0o755)
	_ = os.MkdirAll(stateDir, 0o755)
	_ = os.WriteFile(filepath.Join(runDir, "xhelix.heartbeat"), []byte("ok"), 0o644)
	health := func() string {
		_ = os.Chtimes(filepath.Join(runDir, "xhelix.heartbeat"), time.Now(), time.Now())
		out, _ := run(ctl, "health", "--sock", filepath.Join(tmp, "api.sock"), "--run-dir", runDir, "--state-dir", stateDir)
		var keep []string
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "cage_root") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, " | ")
	}
	before := health()
	check("piv3a_health_ok_with_clean_slices", strings.Contains(before, "OK   cage_root_procs") && !strings.Contains(before, "FAIL"), before)

	if out, err := run("systemd-run", "--quiet", "--collect", "--unit=pivrootproc", "--slice="+users.SliceUnit(), "/bin/sleep", "300"); err != nil {
		fatal("systemd-run: "+out, err)
	}
	time.Sleep(time.Second)
	during := health()
	check("piv3b_health_fails_on_root_proc_in_armed_slice", strings.Contains(during, "FAIL cage_root_pivuser") && strings.Contains(during, "(sleep,") && strings.Contains(during, "pid "), during)
	_, _ = run("systemctl", "stop", "pivrootproc.service")
	time.Sleep(time.Second)
	after := health()
	check("piv3c_health_ok_again_after_the_root_proc_ends", strings.Contains(after, "OK   cage_root_procs"), after)

	// 4. A drop-in that clears User= turns an armed unit into a root one: not "armed" any more.
	write("/etc/systemd/system/pivuser.service.d/10-piv.conf", "[Service]\nUser=\n")
	_, _ = run("systemctl", "daemon-reload")
	st := armer.Verify("pivuser")
	check("piv4_dropin_clearing_user_breaks_the_armed_state", st.State == cagearm.StateBroken && strings.HasPrefix(st.Reason, cagearm.RootReasonPrefix), fmt.Sprintf("state=%s reason=%q", st.State, st.Reason))

	if failed != 0 {
		fmt.Printf("PIV_SUMMARY failed=%d\n", failed)
		fmt.Println("XHELIX_VM_PIV_RESULT=FAIL")
		cleanup()
		os.Exit(1)
	}
	fmt.Println("PIV_SUMMARY failed=0")
	fmt.Println("XHELIX_VM_PIV_RESULT=PASS")
}
