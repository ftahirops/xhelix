package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// Workload cage, piece 3: cage.arm / cage.verify / cage.status / cage.disarm
// on the root-only daemon socket, backed by pkg/cagearm. The policy comes
// from the REAL policy store (signed activation + attested shadow soak); the
// kernel side is the egress guard, which must be in enforce mode with a
// dedicated cgroup root, otherwise every arm fails closed with that reason.

// cagePolicyStore is set when registerPolicyAPI opens the policy store.
var cagePolicyStore atomic.Pointer[cagepolicy.Store]

// storePolicySource adapts the policy store to cagearm.PolicySource.
type storePolicySource struct{ get func() *cagepolicy.Store }

func (s storePolicySource) ActivePolicy(key, sha string) (cagepolicy.Policy, error) {
	st := s.get()
	if st == nil {
		return cagepolicy.Policy{}, fmt.Errorf("policy store is not open (fail closed)")
	}
	if sha == "" {
		rep, err := st.Active("", "")
		if err != nil {
			return cagepolicy.Policy{}, err
		}
		if sha, err = pickActiveSHA(key, rep.States); err != nil {
			return cagepolicy.Policy{}, err
		}
	}
	rep, err := st.Active(key, sha)
	if err != nil {
		return cagepolicy.Policy{}, err
	}
	if rep.State != "active" || rep.Policy == nil {
		return cagepolicy.Policy{}, fmt.Errorf("policy for %s (%s) is %q, not active", key, sha, rep.State)
	}
	return *rep.Policy, nil
}

// pickActiveSHA chooses the binary a workload's policy is for when the
// operator did not name one: the single ACTIVE policy of the key. None, or
// several (one per binary), is an error: arming never guesses.
func pickActiveSHA(key string, states []cagepolicy.ActiveState) (string, error) {
	var shas []string
	for _, state := range states {
		if state.Unit == key && state.Active {
			shas = append(shas, state.SHA256)
		}
	}
	switch len(shas) {
	case 0:
		return "", fmt.Errorf("%s has no active policy (activate one with `xhelixctl policy activate`)", key)
	case 1:
		return shas[0], nil
	}
	return "", fmt.Errorf("%s has %d active policies (one per binary); name the binary with --sha: %s", key, len(shas), strings.Join(shas, ", "))
}

func hostBootID() string {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// systemctlStartSlice makes systemd create a workload's slice cgroup (used
// when re-arming after a reboot, before the workload starts).
func systemctlStartSlice(unit string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "start", "--", unit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl start %s: %v: %s", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

type cageReq struct {
	Workload string `json:"workload"`
	SHA256   string `json:"sha256"`
}

// newCageArmer builds the armer from the live daemon parts. guard may be nil
// or not in enforce mode: arming then fails closed.
func newCageArmer(guard func() egressguard.Guard, log *slog.Logger) *cagearm.Armer {
	a := &cagearm.Armer{
		Dir:        cagearm.DefaultDir,
		CgroupFS:   cgroupFSRoot,
		Registry:   func() *cageworkload.Registry { return cageWorkloadRegistry(log) },
		Policies:   cagePolicySource(),
		BootID:     hostBootID,
		StartSlice: systemctlStartSlice,
		Identity:   cagearm.SystemctlIdentity, // Arm refuses root workloads (pkg/cagearm/rootcheck.go)
	}
	if g := guard(); g != nil && g.Mode() == egressguard.ModeEnforce {
		if inst, ok := g.(cagearm.Installer); ok {
			a.Guard = inst
		}
	}
	return a
}

// wireCageAllowUpdater connects the hostname refresher (cage.dns_refresh) to the
// kernel's atomic allow-set replacement through the armer. It must run before
// registerCageDNS. Without it the refresher never starts.
func wireCageAllowUpdater(a *cagearm.Armer) {
	cageAllowUpdater = cagearm.NewAllowUpdater(a)
	cageArmedWorkloads = a.ReceiptWorkloads
	cageEgressAllowed = a.EgressAllowed // pivot/beacon detections (cage_workloads.go)
}

// registerCageHandlers wires cage.* and re-arms caged workloads. It must run
// BEFORE the daemon reports ready, so a workload ordered After=xhelix.service
// only starts once its cage is back.
func registerCageHandlers(srv *localapi.Server, guard func() egressguard.Guard, log *slog.Logger) *cagearm.Armer {
	armer := newCageArmer(guard, log)
	for _, st := range armer.Reconcile() {
		switch st.State {
		case cagearm.StateArmed:
			log.Info("workload cage armed", "workload", st.Workload)
		case cagearm.StateBroken:
			log.Error("workload cage is NOT enforced; the workload will not be allowed to start", "workload", st.Workload, "reason", st.Reason)
		}
	}
	handle := func(method string, fn func(req cageReq) (any, error)) {
		srv.RegisterHandler("cage."+method, func(_ context.Context, raw json.RawMessage) (any, error) {
			var req cageReq
			if len(raw) > 0 && string(raw) != "null" {
				if len(raw) > 4096 {
					return nil, fmt.Errorf("request too large")
				}
				if err := decodeBehaviorRequest(raw, &req); err != nil {
					return nil, err
				}
			}
			return fn(req)
		})
	}
	handle("arm", func(r cageReq) (any, error) {
		rec, err := armer.Arm(r.Workload, r.SHA256)
		if err != nil {
			return nil, err
		}
		log.Warn("workload cage armed", "workload", rec.Workload, "policy_version", rec.PolicyVersion, "allowed_entries", rec.Entries)
		refreshCageDNSNow() // the new cage's names must not wait for the next tick
		return cageRecordView{Record: rec, hostnameView: hostnamesOf(armer.Policies, &rec)}, nil
	})
	// The workloads this daemon process loaded at start. The registry is read
	// once (an immutable snapshot), so one enrolled afterwards is invisible to
	// scoped collection and learning until a restart; `xhelixctl health`
	// compares this list with the directory so that cannot go unnoticed.
	handle("workloads", func(cageReq) (any, error) {
		names := []string{}
		for _, w := range cageWorkloadRegistry(log).All() {
			names = append(names, w.Name)
		}
		return names, nil
	})
	handle("verify", func(r cageReq) (any, error) { return armer.Verify(r.Workload), nil })
	// Verified effective allow set (receipt + generation + kernel readback) with
	// the source of every entry (pkg/cagearm/effective.go, cage_dns_api.go).
	handle("effective", func(r cageReq) (any, error) { return cageEffective(armer, r.Workload), nil })
	handle("status", func(cageReq) (any, error) {
		all := armer.StatusAll()
		out := make([]cageStatusView, 0, len(all))
		for _, st := range all {
			out = append(out, cageStatusView{Status: st, hostnameView: hostnamesOf(armer.Policies, st.Record)})
		}
		return out, nil
	})
	handle("disarm", func(r cageReq) (any, error) {
		if err := armer.Disarm(r.Workload); err != nil {
			return nil, err
		}
		if ref := cageDNSRefresher.Load(); ref != nil {
			ref.Forget(r.Workload) // its kernel set is gone; a later arm starts from the static policy
		}
		log.Warn("workload cage removed", "workload", r.Workload)
		return map[string]any{"ok": true}, nil
	})
	return armer
}
