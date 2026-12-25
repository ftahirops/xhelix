package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// Hostname-aware cage egress: `cage.dns` on the daemon socket and, when
// cage.dns_refresh is on, the refresher loop (pkg/cagedns).

// refreshCageDNSNow resolves the names of every armed workload immediately.
// Without it a freshly armed workload that uses hostnames is denied until the
// next ticker run (up to cageDNSInterval): its names are not in the kernel set
// yet (found on a VM: the first app4 connects after `cage add` got EPERM).
// A no-op when hostname refresh is off.
func refreshCageDNSNow() {
	ref := cageDNSRefresher.Load()
	if ref == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ref.Refresh(ctx)
}

// cageAllowUpdater is the kernel-side "replace the allow set of an armed
// cage" adapter. It is nil until the integrator wires the egressguard API
// (agent EG); while nil the refresher does NOT run and `cage.dns` says so,
// rather than resolving names it cannot apply.
var cageAllowUpdater cagedns.AllowUpdater

// cageArmedWorkloads lists workloads with a cage receipt (set with the updater).
var cageArmedWorkloads func() []string

const cageDNSInterval = time.Minute

var cageDNSRefresher atomic.Pointer[cagedns.Refresher]

// cageDNSStatus builds the cage.dns payload. legacy lists the retired,
// UNSIGNED NAME.dns.json files still on disk: they have no effect.
func cageDNSStatus(enabled bool, ref *cagedns.Refresher, legacy []string) cagedns.Status {
	var st cagedns.Status
	switch {
	case !enabled:
		st = cagedns.Status{Enabled: false, Note: "cage.dns_refresh is false (default): no name is resolved", Workloads: []cagedns.WorkloadStatus{}}
	case ref == nil:
		st = cagedns.Status{Enabled: true, Running: false, Note: "no kernel allow-set updater is wired in this build: names are NOT resolved and nothing is changed", Workloads: []cagedns.WorkloadStatus{}}
	default:
		st = ref.Status()
	}
	st.LegacyFiles = legacy
	return st
}

// cageAllowed is what the workload's ACTIVE SIGNED policy permits: its static
// endpoints and its hostnames (the policy's egress_named list). The policy
// comes from the same source the cage is armed from and is hash-verified; an
// error means "no names, no change".
func cageAllowed(workload string) (cagedns.Allowed, error) {
	return allowedFromSource(cagePolicySource(), workload)
}

func allowedFromSource(src cagearm.PolicySource, workload string) (cagedns.Allowed, error) {
	pol, err := src.ActivePolicy("workload:"+workload, "")
	if err != nil {
		return cagedns.Allowed{}, err
	}
	eps, err := pol.EgressEndpoints()
	if err != nil {
		return cagedns.Allowed{}, err
	}
	names, err := cagedns.NamesFromPolicy(pol)
	if err != nil {
		return cagedns.Allowed{}, err
	}
	return cagedns.Allowed{Static: eps, Names: names, PolicyHash: pol.Hash}, nil
}

// explainedEntry is one enforced tuple with the reasons that grant it.
type explainedEntry struct {
	cagearm.EffectiveEntry
	Sources []string `json:"sources"`
}

// effectiveExplained is the cage.effective payload: the verified view (finding
// 16) and, per enforced tuple, which static rule and which names produced it
// (finding 8: an address stays allowed while ANY of them references it).
type effectiveExplained struct {
	cagearm.EffectiveView
	Explained       []explainedEntry `json:"explained"`
	ProvenanceError string           `json:"provenance_error,omitempty"`
}

const unattributed = "unattributed: not in the current signed static policy or any current name answer"

// explainEffective attaches sources to the entries of a VERIFIED view; an
// unverified view explains nothing.
func explainEffective(v cagearm.EffectiveView, prov map[egressguard.Endpoint][]string) []explainedEntry {
	out := []explainedEntry{}
	if !v.Verified {
		return out
	}
	for _, e := range v.Entries {
		item := explainedEntry{EffectiveEntry: e, Sources: []string{}}
		if ip, err := netip.ParseAddr(e.IP); err == nil {
			var proto uint8
			switch e.Proto {
			case "tcp":
				proto = 6
			case "udp":
				proto = 17
			}
			item.Sources = append(item.Sources, prov[egressguard.Endpoint{IP: ip, Protocol: proto, Port: e.Port}]...)
		}
		if len(item.Sources) == 0 {
			item.Sources = append(item.Sources, unattributed)
		}
		out = append(out, item)
	}
	return out
}

func cageEffective(a *cagearm.Armer, workload string) effectiveExplained {
	v := a.EffectiveAllows(workload)
	out := effectiveExplained{EffectiveView: v, Explained: []explainedEntry{}}
	if !v.Verified {
		return out
	}
	var static []egressguard.Endpoint
	if al, err := cageAllowed(workload); err != nil {
		out.ProvenanceError = "static policy unreadable, sources are incomplete: " + err.Error()
	} else {
		static = al.Static
	}
	var prov map[egressguard.Endpoint][]string
	if ref := cageDNSRefresher.Load(); ref != nil {
		prov = ref.Provenance(workload, static)
	} else {
		prov = map[egressguard.Endpoint][]string{}
		for _, e := range static {
			prov[e] = append(prov[e], "static policy")
		}
	}
	out.Explained = explainEffective(v, prov)
	return out
}

// legacyDNSFiles reports (and logs) leftover unsigned declaration files.
func legacyDNSFiles(log *slog.Logger) []string {
	files, err := cagedns.LegacyDeclFiles(cagedns.DefaultDir)
	if err != nil {
		log.Warn("cannot scan for retired dns declaration files", "err", err)
		return nil
	}
	if len(files) > 0 {
		log.Error("IGNORING unsigned hostname declaration files: hostnames now come only from the signed cage policy (egress_named); these files have no effect and should be removed",
			"dir", cagedns.DefaultDir, "files", files)
	}
	return files
}

func registerCageDNS(ctx context.Context, srv *localapi.Server, enabled bool, log *slog.Logger) {
	if enabled && cageAllowUpdater != nil {
		ref, err := cagedns.NewRefresher(cagedns.RefresherOptions{
			Resolver: cagedns.NewResolver(cagedns.ResolverOptions{}),
			Updater:  cageAllowUpdater,
			Policy:   cageAllowed,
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
	legacy := legacyDNSFiles(log)
	srv.RegisterHandler("cage.dns", func(context.Context, json.RawMessage) (any, error) {
		return cageDNSStatus(enabled, cageDNSRefresher.Load(), legacy), nil
	})
}

// hostnameView is the hostnames part of cage.arm / cage.status: the names the
// workload's ACTIVE signed policy lists (resolved only when cage.dns_refresh
// is on). HostnamesError is set when they could not be read.
type hostnameView struct {
	Hostnames      []cagedns.Name `json:"hostnames"`
	HostnamesError string         `json:"hostnames_error,omitempty"`
}

type cageRecordView struct {
	cagearm.Record
	hostnameView
}

type cageStatusView struct {
	cagearm.Status
	hostnameView
}

func hostnamesOf(src cagearm.PolicySource, rec *cagearm.Record) hostnameView {
	v := hostnameView{Hostnames: []cagedns.Name{}}
	if rec == nil {
		return v
	}
	pol, err := src.ActivePolicy(rec.Key, rec.SHA256)
	if err != nil {
		v.HostnamesError = err.Error()
		return v
	}
	names, err := cagedns.NamesFromPolicy(pol)
	if err != nil {
		v.HostnamesError = err.Error()
		return v
	}
	v.Hostnames = names
	return v
}
