package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepivot"
	"github.com/xhelix/xhelix/pkg/model"
)

// cageFDScanInterval is the period of the inherited-socket scan. One pass
// reads each armed workload's cgroup.procs, one /proc/<pid>/net/tcp per
// network namespace and the fd table of processes in a namespace that has a
// candidate socket; see pkg/cagepivot/fdscan.go for the cost and limits.
const cageFDScanInterval = 5 * time.Second

// cageFDScanEvent is the event a finding becomes: sensor cage.fdscan, matched
// by the workload_socket_not_in_policy rule. The destination uses fd_* tags,
// not dst_*: this is not a flow record and must never feed egress consumers.
func cageFDScanEvent(f cagepivot.FDFinding, host string) model.Event {
	ev := model.NewEvent("cage.fdscan", model.SeverityHigh)
	ev.Host, ev.PID, ev.Comm = host, uint32(f.PID), f.Comm
	t := ev.Tags
	t["kind"] = "cage_fd_unallowed"
	if f.LowConfidence {
		// matched only a wildcard listener's port: no accept provenance
		t["kind"] = "cage_fd_unallowed_wildcard"
	}
	t["src_workload"], t["cage_workload"] = f.Workload, f.Workload
	t["fd_remote"], t["fd_local"] = f.Remote.String(), f.Local.String()
	t["fd_remote_port"] = fmt.Sprint(f.Remote.Port())
	return ev
}

// cageFDTruncatedEvent tells the operator a workload had more processes than
// one scan covers (workload_fdscan_truncated).
func cageFDTruncatedEvent(workload, host string) model.Event {
	ev := model.NewEvent("cage.fdscan", model.SeverityWarn)
	ev.Host = host
	ev.Tags["kind"] = "cage_fd_truncated"
	ev.Tags["src_workload"], ev.Tags["cage_workload"] = workload, workload
	return ev
}

// startCageFDScan scans the armed workloads' file descriptors periodically.
// Only ARMED workloads are scanned (an uncaged workload has no policy to
// compare against). dnsRefresh is cage.dns_refresh: with it on, hostnames in
// the policy resolve to addresses this scan cannot know, so a workload whose
// policy lists names is skipped (and counted) rather than flagged wrongly.
func startCageFDScan(ctx context.Context, armer *cagearm.Armer, events chan<- model.Event, host string, dnsRefresh bool, log *slog.Logger) {
	reg := cageWorkloadRegistry(log)
	// Listen ports the workload's active policy registers, refreshed with
	// Allowed (once per workload per scan). A listener on any other port does
	// not exempt the connections that use its port number.
	var listenMu sync.Mutex
	listenPorts := map[string]map[uint16]bool{}
	sc := cagepivot.NewFDScanner(cagepivot.FDScanConfig{
		Workloads: func() []cagepivot.FDWorkload {
			var out []cagepivot.FDWorkload
			for _, name := range armer.ReceiptWorkloads() {
				if w, ok := reg.ByName(name); ok {
					out = append(out, cagepivot.FDWorkload{Name: w.Name, SlicePath: w.SlicePath()})
				}
			}
			return out
		},
		ListenAllowed: func(workload string, port uint16) bool {
			listenMu.Lock()
			defer listenMu.Unlock()
			return listenPorts[workload][port]
		},
		Allowed: func(workload string) (func(netip.AddrPort) bool, error) {
			al, err := cageAllowed(workload)
			if err != nil {
				return nil, err
			}
			ports := map[uint16]bool{}
			if pol, perr := cagePolicySource().ActivePolicy("workload:"+workload, ""); perr == nil {
				for _, l := range pol.Listen {
					if l.Proto == "tcp" {
						ports[l.Port] = true
					}
				}
			}
			listenMu.Lock()
			listenPorts[workload] = ports
			listenMu.Unlock()
			if dnsRefresh && len(al.Names) > 0 {
				return nil, fmt.Errorf("policy lists hostnames and cage.dns_refresh is on")
			}
			set := map[netip.AddrPort]bool{}
			for _, e := range al.Static {
				if e.Protocol == 6 {
					set[netip.AddrPortFrom(e.IP.Unmap(), e.Port)] = true
				}
			}
			return func(a netip.AddrPort) bool { return set[a] }, nil
		},
	})
	go func() {
		t := time.NewTicker(cageFDScanInterval)
		defer t.Stop()
		lastSkipped := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			found, st := sc.Scan()
			if st.Skipped != lastSkipped {
				// Visible, not silent: these workloads' inherited sockets are not being judged.
				log.Warn("cage fd scan: workloads skipped (policy unreadable or lists hostnames with dns_refresh on)", "skipped", st.Skipped)
				lastSkipped = st.Skipped
			}
			// A scan that could not cover every process of a workload in one pass
			// (a window rotates over the rest) is visible, naming the workload.
			for _, w := range st.TruncatedWorkloads {
				log.Warn("cage fd scan truncated: the workload has more processes than one scan covers; the window rotates", "workload", w)
				select {
				case events <- cageFDTruncatedEvent(w, host):
				case <-ctx.Done():
					return
				}
			}
			for _, f := range found {
				select {
				case events <- cageFDScanEvent(f, host):
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	log.Info("cage fd scan started", "interval", cageFDScanInterval)
}
