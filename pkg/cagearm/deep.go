package cagearm

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// DeepResult compares what the signed policy says should be enforced with what
// the kernel readback lists (`xhelixctl cage verify --deep`).
//
// Missing: an entry the signed STATIC policy requires that the kernel does not
// list. Extra: a kernel entry that is neither in the static policy nor a
// current DNS answer of a signed hostname. Egress allow tuples only.
type DeepResult struct {
	Match   bool             `json:"match"`
	Missing []EffectiveEntry `json:"missing"`
	Extra   []EffectiveEntry `json:"extra"`
}

func entryKey(ip string, port uint16, proto string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		ip = a.Unmap().String()
	}
	return fmt.Sprintf("%s|%d|%s", ip, port, proto)
}

func endpointEntry(e egressguard.Endpoint) EffectiveEntry {
	return EffectiveEntry{IP: e.IP.Unmap().String(), Port: e.Port, Proto: protoName(e.Protocol)}
}

func sortEntries(s []EffectiveEntry) {
	sort.Slice(s, func(i, j int) bool {
		if s[i].IP != s[j].IP {
			return s[i].IP < s[j].IP
		}
		if s[i].Port != s[j].Port {
			return s[i].Port < s[j].Port
		}
		return s[i].Proto < s[j].Proto
	})
}

// DeepCompare: every required (static policy) tuple must be in the kernel
// list, and every kernel entry must be in permitted (static plus the current
// answers of the signed hostnames).
func DeepCompare(required, permitted []egressguard.Endpoint, kernel []EffectiveEntry) DeepResult {
	have := map[string]bool{}
	for _, k := range kernel {
		have[entryKey(k.IP, k.Port, k.Proto)] = true
	}
	allow := map[string]bool{}
	for _, p := range permitted {
		e := endpointEntry(p)
		allow[entryKey(e.IP, e.Port, e.Proto)] = true
	}
	r := DeepResult{Missing: []EffectiveEntry{}, Extra: []EffectiveEntry{}}
	seen := map[string]bool{}
	for _, q := range required {
		e := endpointEntry(q)
		k := entryKey(e.IP, e.Port, e.Proto)
		if !have[k] && !seen[k] {
			seen[k] = true
			r.Missing = append(r.Missing, e)
		}
	}
	for _, k := range kernel {
		if !allow[entryKey(k.IP, k.Port, k.Proto)] {
			r.Extra = append(r.Extra, k)
		}
	}
	sortEntries(r.Missing)
	sortEntries(r.Extra)
	r.Match = len(r.Missing) == 0 && len(r.Extra) == 0
	return r
}
