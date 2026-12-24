// Package cagedns gives caged workloads hostname-aware egress WITHOUT
// weakening the IP-based kernel cage. The kernel still matches only
// IP/protocol/port tuples; this package periodically resolves the hostnames
// that the workload's ACTIVE SIGNED POLICY lists (pkg/cagepolicy
// Policy.EgressNamed, which is part of the signed review candidate, hashed,
// diffed and activated like every other egress entry) and hands the kernel
// layer a replacement allow set = static policy endpoints UNION validated
// resolved addresses.
//
// There is NO unsigned declaration source. Earlier versions read
// /etc/xhelix/workloads.d/NAME.dns.json; anyone who could write that file
// could widen a caged workload beyond its signed policy, so the path was
// removed. Such files are now only DETECTED and reported (LegacyDeclFiles).
//
// Trust model: the resolver (network, upstream DNS, /etc/hosts) is NOT
// trusted. It can only choose WHICH addresses stand behind a hostname the
// signed policy already names; it can never add a name, never reach loopback,
// link-local, multicast, the cloud metadata address or private space (unless
// that exact address is listed in the signed static egress entries), and never
// exceed MaxAddrsPerName per name or MaxNamesPerWorkload names. On any failure
// the previous set is kept, with a bounded staleness.
//
// Name rules (also tested):
//   - exact names only: no wildcard, no "*.example.com", no suffix match;
//   - lowercase LDH, at least two labels, last label not all digits (so no IP
//     literal spellings); anything else makes the WHOLE workload's name list
//     invalid and the workload falls back to its static set;
//   - CNAMEs are followed by the system resolver and are NOT authorised
//     separately: the signed name stands for whatever addresses its chain
//     finally answers, each validated like any other answer. Whoever controls
//     the DNS records of an allowed name therefore controls which public
//     addresses are allowed on that port.
package cagedns

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

const (
	// DefaultDir is where the retired NAME.dns.json files used to live; it is
	// only scanned to REPORT leftovers.
	DefaultDir = "/etc/xhelix/workloads.d"
	FileSuffix = ".dns.json"

	// MaxNamesPerWorkload bounds the hostnames of one workload's policy.
	MaxNamesPerWorkload = 32
	maxHostBytes        = 253
	maxLabelBytes       = 63
)

// Name is one allowed destination: a hostname from the signed policy.
type Name struct {
	Host  string `json:"host"`
	Port  uint16 `json:"port"`
	Proto string `json:"proto"` // "tcp" or "udp"
}

// ProtoNumber is the IP protocol number of the name.
func (n Name) ProtoNumber() uint8 {
	if n.Proto == "udp" {
		return 17
	}
	return 6
}

// ValidateNames checks a workload's name list in isolation. ANY problem is an
// error for the whole list: nothing is half-used.
func ValidateNames(names []Name) error {
	if len(names) > MaxNamesPerWorkload {
		return fmt.Errorf("%d hostnames in the policy; at most %d", len(names), MaxNamesPerWorkload)
	}
	seen := map[Name]bool{}
	for _, n := range names {
		if err := ValidateHost(n.Host); err != nil {
			return err
		}
		if n.Port == 0 {
			return fmt.Errorf("name %q: port 0", n.Host)
		}
		if n.Proto != "tcp" && n.Proto != "udp" {
			return fmt.Errorf("name %q: proto %q must be tcp or udp", n.Host, n.Proto)
		}
		if seen[n] {
			return fmt.Errorf("name %s:%d/%s listed twice", n.Host, n.Port, n.Proto)
		}
		seen[n] = true
	}
	return nil
}

// NamesFromPolicy returns the hostnames of a policy. The policy hash is
// verified first (a modified policy yields an error and NO names) and the
// list is validated; sorted for stable output.
func NamesFromPolicy(p cagepolicy.Policy) ([]Name, error) {
	if err := p.VerifyHash(); err != nil {
		return nil, fmt.Errorf("policy does not verify: %w", err)
	}
	out := make([]Name, 0, len(p.EgressNamed))
	for _, n := range p.EgressNamed {
		out = append(out, Name{Host: n.Name, Port: n.Port, Proto: n.Proto})
	}
	if err := ValidateNames(out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out, nil
}

// ValidateHost accepts a lowercase LDH name with at least two labels, no
// trailing dot, no wildcard, and not an IP literal.
func ValidateHost(h string) error {
	if h == "" || len(h) > maxHostBytes {
		return fmt.Errorf("host %q: length must be 1-%d", h, maxHostBytes)
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return fmt.Errorf("host %q: need at least two labels", h)
	}
	for _, l := range labels {
		if l == "" || len(l) > maxLabelBytes {
			return fmt.Errorf("host %q: empty or over-long label", h)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("host %q: label starts or ends with '-'", h)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("host %q: only lowercase letters, digits and '-' are allowed (no wildcards)", h)
			}
		}
	}
	// The last label of a real name is never all digits: this refuses IPv4
	// literals (and octal/decimal tricks) that must go in the static policy.
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
		}
	}
	if allDigits {
		return fmt.Errorf("host %q: looks like an IP literal; put IPs in the static policy", h)
	}
	return nil
}

// LegacyDeclFiles lists the retired, UNSIGNED NAME.dns.json files found in
// dir. They have NO effect; the daemon reports them so an operator who relied
// on them learns that their names are no longer resolved. A missing dir is
// empty.
func LegacyDeclFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(strings.ToLower(e.Name()), FileSuffix) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}
