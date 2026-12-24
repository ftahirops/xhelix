package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// Hostname-aware cage egress: `cage.dns` on the daemon socket and, when
// cage.dns_refresh is on, the refresher loop (pkg/cagedns).

// cageAllowUpdater is the kernel-side "replace the allow set of an armed
// cage" adapter. It is nil until the integrator wires the egressguard API
// (agent EG); while nil the refresher does NOT run and `cage.dns` says so,
// rather than resolving names it cannot apply.
var cageAllowUpdater cagedns.AllowUpdater

// cageArmedWorkloads lists workloads with a cage receipt (set with the updater).
var cageArmedWorkloads func() []string

const cageDNSInterval = time.Minute

var cageDNSRefresher atomic.Pointer[cagedns.Refresher]

// cageDNSStatus builds the cage.dns payload.
func cageDNSStatus(enabled bool, ref *cagedns.Refresher) cagedns.Status {
	switch {
	case !enabled:
		return cagedns.Status{Enabled: false, Note: "cage.dns_refresh is false (default): no name is resolved", Workloads: []cagedns.WorkloadStatus{}}
	case ref == nil:
		return cagedns.Status{Enabled: true, Running: false, Note: "no kernel allow-set updater is wired in this build: names are NOT resolved and nothing is changed", Workloads: []cagedns.WorkloadStatus{}}
	}
	return ref.Status()
}

// cageStaticEndpoints is the workload's static policy allow list: the ACTIVE
// signed policy, the same source the cage is armed from.
func cageStaticEndpoints(workload string) ([]egressguard.Endpoint, error) {
	pol, err := storePolicySource{get: cagePolicyStore.Load}.ActivePolicy("workload:"+workload, "")
	if err != nil {
		return nil, err
	}
	return pol.EgressEndpoints()
}

func registerCageDNS(ctx context.Context, srv *localapi.Server, enabled bool, log *slog.Logger) {
	if enabled && cageAllowUpdater != nil {
		ref, err := cagedns.NewRefresher(cagedns.RefresherOptions{
			Resolver: cagedns.NewResolver(cagedns.ResolverOptions{}),
			Updater:  cageAllowUpdater,
			Decls:    func() (map[string]cagedns.Decl, error) { return cagedns.LoadDir(cagedns.DefaultDir) },
			Static:   cageStaticEndpoints,
			Armed:    cageArmedWorkloads,
		})
		if err != nil {
			log.Error("cage dns refresher not started", "err", err)
		} else {
			cageDNSRefresher.Store(ref)
			go ref.Run(ctx, cageDNSInterval)
			log.Info("cage dns refresh enabled", "interval", cageDNSInterval)
		}
	} else if enabled {
		log.Warn("cage.dns_refresh is on but no kernel allow-set updater is wired: names are not resolved")
	}
	srv.RegisterHandler("cage.dns", func(context.Context, json.RawMessage) (any, error) {
		return cageDNSStatus(enabled, cageDNSRefresher.Load()), nil
	})
}
