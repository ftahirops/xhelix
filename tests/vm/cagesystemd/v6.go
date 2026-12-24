//go:build linux && xhelix_vm

package main

// V6: enforcement end to end with the REAL kernel backend, a REAL systemd and
// the REAL start-gate command (xhelixctl cage verify). The policy source is
// the only fake: producing an ACTIVE signed policy takes a signed activation
// and a 7-day attested shadow soak, so the guest feeds a hand-sealed policy
// through the same cagearm.PolicySource interface the daemon backs with the
// real policy store. Nothing in cagearm or the gate is relaxed for the test.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

type cageReq struct {
	Workload string `json:"workload"`
	SHA256   string `json:"sha256"`
}

type fixedPolicy struct{ p cagepolicy.Policy }

func (f fixedPolicy) ActivePolicy(key, sha string) (cagepolicy.Policy, error) {
	if key != f.p.Unit {
		return cagepolicy.Policy{}, errors.New("no active policy")
	}
	return f.p, nil
}

func runV6(portA string) {
	wl := cageworkload.Workload{Name: "app6", Kind: cageworkload.KindSystemd, Unit: "app6.service"}
	reg, err := cageworkload.New([]cageworkload.Workload{wl})
	if err != nil {
		fatal("registry", err)
	}
	pa, _ := strconv.Atoi(portA)
	pol := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 7, Unit: wl.LearningKey(),
		SHA256: strings.Repeat("c", 64), Egress: []cagepolicy.EgressAllow{{IP: "127.0.0.1", Port: uint16(pa), Proto: "tcp"}}}
	pol.Hash = pol.ComputeHash()

	bootID := "boot-one"
	openArmer := func() (*cagearm.Armer, func()) {
		backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, cgRoot+"/xhelix.slice")
		if name != "ebpf-cgroup-connect" {
			fatal("backend", errors.New(name))
		}
		guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
		if r, ok := backend.(interface{ Reconcile() error }); ok {
			if err := r.Reconcile(); err != nil {
				fatal("reconcile kernel custody", err)
			}
		}
		inst, ok := guard.(cagearm.Installer)
		if !ok {
			fatal("guard", errors.New("the egress guard does not implement the workload-policy installer"))
		}
		return &cagearm.Armer{Dir: cagearm.DefaultDir, CgroupFS: cgRoot, Registry: func() *cageworkload.Registry { return reg },
				Policies: fixedPolicy{pol}, Guard: inst, BootID: func() string { return bootID },
				StartSlice: func(unit string) error { _, err := run("systemctl", "start", "--", unit); return err },
				Identity:   cagearm.SystemctlIdentity},
			func() { _ = guard.Close() }
	}
	// The daemon's cage.verify, served on the real socket the gate dials.
	var armer *cagearm.Armer
	serve := func() *localapi.Server {
		if err := os.MkdirAll("/run/xhelix", 0o755); err != nil {
			fatal("run dir", err)
		}
		if _, err := localapi.RemoveStaleSocket("/run/xhelix/xhelix.sock"); err != nil {
			fatal("stale socket", err)
		}
		srv := localapi.NewServer("/run/xhelix/xhelix.sock", localapi.OptionAllowUIDs(0))
		srv.RegisterHandler("cage.verify", func(_ context.Context, raw json.RawMessage) (any, error) {
			var req cageReq
			_ = json.Unmarshal(raw, &req)
			return armer.Verify(req.Workload), nil
		})
		if err := srv.Start(context.Background()); err != nil {
			fatal("serve", err)
		}
		return srv
	}

	// The app: a service with Slice= and the rendered start gate.
	appUnit := "[Unit]\nDescription=V6 caged app\n[Service]\nType=oneshot\nUser=nobody\nEnvironmentFile=/run/v3/env\nExecStart=" + os.Args[0] + " probe\n"
	gated, err := cageworkload.RenderGatedDropIn(wl)
	if err != nil {
		fatal("render gated drop-in", err)
	}
	plain, _ := cageworkload.RenderDropIn(wl)
	writeUnit := func(dropIn string) {
		for path, text := range map[string]string{"/etc/systemd/system/app6.service": appUnit, cageworkload.DropInPath(wl): dropIn} {
			if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
				fatal("mkdir", err)
			}
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				fatal("write unit", err)
			}
		}
		if out, err := run("systemctl", "daemon-reload"); err != nil {
			fatal("daemon-reload: "+out, err)
		}
	}
	start := func() result {
		_ = os.Remove(outFile)
		_, _ = run("systemctl", "start", "app6.service")
		return readResult(4 * time.Second)
	}
	ranCaged := func(r result) bool { return r.a == "ok" && r.b == "denied" }

	// ---- g1: enrolled, not armed, gate installed: starts, uncaged ----
	writeUnit(gated)
	if out, err := run("systemctl", "start", wl.SliceUnit()); err != nil {
		fatal("start slice: "+out, err)
	}
	var closeGuard func()
	armer, closeGuard = openArmer()
	srv := serve()
	r := start()
	check("v6_g1_not_armed_service_starts_uncaged", r.a == "ok" && r.b == "ok" && strings.HasPrefix(r.cgroup, wl.SlicePath()+"/"), r.raw)

	// ---- g2/g3: arm the empty slice; the gated service starts caged ----
	rec, err := armer.Arm(wl.Name, "")
	check("v6_g2_arm_verified_by_the_kernel", err == nil && rec.PolicyVersion == 7 && rec.Entries == 1 && armer.Verify(wl.Name).State == cagearm.StateArmed, fmt.Sprintf("rec=%+v err=%v", rec, err))
	r = start()
	check("v6_g3_gated_service_starts_caged_from_first_connect", ranCaged(r), r.raw)

	// ---- g4: the daemon is down but a receipt exists: the service must NOT start ----
	_ = srv.Shutdown(context.Background())
	r = start()
	active, _ := run("systemctl", "is-active", "app6.service")
	check("v6_g4_daemon_down_with_receipt_service_refused", r.raw == "no_result_file", fmt.Sprintf("probe=%s unit=%s", r.raw, active))

	// ---- g5: daemon restart: a new backend instance re-verifies the pinned kernel state ----
	closeGuard()
	armer, closeGuard = openArmer()
	srv = serve()
	st := armer.Verify(wl.Name)
	r = start()
	check("v6_g5_daemon_restart_cage_still_verified_and_enforced", st.State == cagearm.StateArmed && ranCaged(r), fmt.Sprintf("state=%s reason=%q probe=%s", st.State, st.Reason, r.raw))

	// ---- g6: reboot: same receipt, different boot. The gate refuses until Reconcile re-arms ----
	bootID = "boot-two"
	st = armer.Verify(wl.Name)
	r = start()
	check("v6_g6a_after_reboot_before_rearm_service_refused", st.State == cagearm.StateBroken && r.raw == "no_result_file", fmt.Sprintf("state=%s reason=%q probe=%s", st.State, st.Reason, r.raw))
	out := armer.Reconcile()
	r = start()
	check("v6_g6b_reconcile_rearms_and_service_starts_caged", len(out) == 1 && out[0].State == cagearm.StateArmed && out[0].Record.BootID == "boot-two" && ranCaged(r), fmt.Sprintf("reconcile=%+v probe=%s", out, r.raw))

	// ---- g7: the slice is stopped and recreated: its new cgroup has no policy ----
	_, _ = run("systemctl", "stop", wl.SliceUnit())
	time.Sleep(time.Second)
	if out, err := run("systemctl", "start", wl.SliceUnit()); err != nil {
		fatal("restart slice: "+out, err)
	}
	st = armer.Verify(wl.Name)
	r = start()
	check("v6_g7_recreated_slice_service_refused", st.State == cagearm.StateBroken && strings.Contains(st.Reason, "slice") && r.raw == "no_result_file", fmt.Sprintf("state=%s reason=%q probe=%s", st.State, st.Reason, r.raw))

	// ---- g8: remove the cage of the DELETED slice: the receipt goes, the service runs uncaged again ----
	derr := armer.Disarm(wl.Name)
	r = start()
	check("v6_g8_disarm_then_service_starts_uncaged", derr == nil && armer.Verify(wl.Name).State == cagearm.StateUnarmed && r.a == "ok" && r.b == "ok", fmt.Sprintf("disarm=%v probe=%s", derr, r.raw))
	_ = plain
	_ = netip.Addr{}
	_ = srv.Shutdown(context.Background())
	closeGuard()
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "/"
}
