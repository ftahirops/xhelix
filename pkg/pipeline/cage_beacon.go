package pipeline

import (
	"net/netip"
	"strconv"

	"github.com/xhelix/xhelix/pkg/cagepivot"
	"github.com/xhelix/xhelix/pkg/model"
)

// beaconExempt reports whether a periodic connect is local plumbing, not a
// callback, so the beacon detector is not fed it. Deliberately narrow:
//
//   - loopback port 53: the host's resolver stub (127.0.0.53 under
//     systemd-resolved). It is queried on a steady cadence by design; DNS
//     abuse through it is the job of cage.dns_tunnel and the DNS detectors,
//     which look at the queries, not the rhythm of the socket.
//   - a loopback destination the ARMED policy of the connecting process's
//     workload lists (its own database or cache): the owner declared that
//     path, and a steady poll of it is how applications behave.
//
// A non-loopback destination is never exempt, even when listed: an external
// periodic callback is exactly what the detector is for.
func (p *Pipeline) beaconExempt(pid uint32, dstIP string, port uint16) bool {
	ip, err := netip.ParseAddr(dstIP)
	if err != nil || cagepivot.LocalKind(ip) != "loopback" {
		return false
	}
	if port == 53 {
		return true
	}
	if p.CageWorkloads == nil || p.CageWorkloads.DestAllowed == nil {
		return false
	}
	w := p.workloadOf(pid, 0)
	return w != "" && p.CageWorkloads.DestAllowed(w, ip, port, "tcp")
}

// beaconExemptEvent is beaconExempt for an outbound connect event.
func (p *Pipeline) beaconExemptEvent(ev model.Event) bool {
	n, err := strconv.ParseUint(ev.Tags["dst_port"], 10, 16)
	if err != nil {
		return false
	}
	return p.beaconExempt(ev.PID, ev.Tags["dst_ip"], uint16(n))
}
