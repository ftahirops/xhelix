package egresspolicy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

const maxCompiledDefaultDenyEndpoints = 2048

// CompiledDefaultDeny is a verified signed policy reduced to the exact
// endpoint tuples the cgroup eBPF backend can enforce. It contains no
// hostname, SNI, CIDR-range or metadata-based authorization semantics.
type CompiledDefaultDeny struct {
	Binary           string
	ExecutableSHA256 string
	Signer           string
	PolicySHA256     string
	WorkloadScope    WorkloadScope
	Allowed          []egressguard.Endpoint
}

// CompileNativeDefaultDeny additionally binds the signed policy to the exact
// executable digest approved by the native role floor. This is the only
// compiler entrypoint suitable for pre-arming a launch cgroup.
func (s *Store) CompileNativeDefaultDeny(binary string, expected WorkloadScope, executableSHA256 string) (CompiledDefaultDeny, error) {
	if s == nil {
		return CompiledDefaultDeny{}, errors.New("egress policy store unavailable")
	}
	if !validLowerSHA256(executableSHA256) {
		return CompiledDefaultDeny{}, errors.New("native workload executable SHA-256 required")
	}
	sp := s.Get(binary)
	if sp == nil {
		return CompiledDefaultDeny{}, errors.New("signed egress policy not found")
	}
	compiled, err := CompileDefaultDeny(*sp, s.PublicKey(), expected)
	if err != nil {
		return CompiledDefaultDeny{}, err
	}
	if sp.Policy.ExecutableSHA256 != executableSHA256 {
		return CompiledDefaultDeny{}, errors.New("signed egress policy executable digest differs from native role floor")
	}
	compiled.ExecutableSHA256 = sp.Policy.ExecutableSHA256
	return compiled, nil
}

// CompileStoredDefaultDeny obtains an isolated policy snapshot from Store and
// re-verifies it before compilation. Store snapshots are deep copies so callers
// cannot mutate the evaluator's cached authorization through a slice or pointer.
func (s *Store) CompileStoredDefaultDeny(binary string, expected WorkloadScope) (CompiledDefaultDeny, error) {
	if s == nil {
		return CompiledDefaultDeny{}, errors.New("egress policy store unavailable")
	}
	sp := s.Get(binary)
	if sp == nil {
		return CompiledDefaultDeny{}, errors.New("signed egress policy not found")
	}
	return CompileDefaultDeny(*sp, s.PublicKey(), expected)
}

// CompileDefaultDeny verifies the signature and exact workload scope before
// translating a deny_default policy to kernel tuples. Every allowed tuple
// must be explicit. Any semantic field the kernel cannot see is rejected
// rather than dropped or widened.
func CompileDefaultDeny(sp SignedPolicy, publicKey ed25519.PublicKey, expected WorkloadScope) (CompiledDefaultDeny, error) {
	if err := Verify(sp, publicKey); err != nil {
		return CompiledDefaultDeny{}, fmt.Errorf("verify egress policy: %w", err)
	}
	p := sp.Policy
	if p.Mode != ModeDenyDefault || p.WorkloadScope == nil {
		return CompiledDefaultDeny{}, errors.New("pre-armed default deny requires a signed deny_default policy with exact workload scope")
	}
	if *p.WorkloadScope != expected {
		return CompiledDefaultDeny{}, errors.New("signed egress policy workload scope mismatch")
	}
	if len(p.OnlyUIDs) != 0 || len(p.OnlyCgroups) != 0 || len(p.ExceptUIDs) != 0 || len(p.ExceptCgroups) != 0 {
		return CompiledDefaultDeny{}, errors.New("UID/cgroup selectors cannot be compiled to an exact workload cgroup policy")
	}
	if len(p.Allow) > maxCompiledDefaultDenyEndpoints || len(p.Deny) > maxCompiledDefaultDenyEndpoints {
		return CompiledDefaultDeny{}, errors.New("signed egress policy exceeds default-deny compiler bounds")
	}

	allowed := make(map[egressguard.Endpoint]struct{})
	for i, rule := range p.Allow {
		if err := validateKernelRuleSemantics(rule); err != nil {
			return CompiledDefaultDeny{}, fmt.Errorf("allow[%d]: %w", i, err)
		}
		prefix, err := exactPrefix(rule.DestCIDR)
		if err != nil {
			return CompiledDefaultDeny{}, fmt.Errorf("allow[%d]: %w", i, err)
		}
		if len(rule.Ports) == 0 || len(rule.Protocols) == 0 {
			return CompiledDefaultDeny{}, fmt.Errorf("allow[%d]: exact port and protocol are required", i)
		}
		protocols, err := kernelProtocols(rule.Protocols)
		if err != nil {
			return CompiledDefaultDeny{}, fmt.Errorf("allow[%d]: %w", i, err)
		}
		for _, port := range rule.Ports {
			if port == 0 {
				return CompiledDefaultDeny{}, fmt.Errorf("allow[%d]: zero port is invalid", i)
			}
			for _, protocol := range protocols {
				endpoint := egressguard.Endpoint{IP: prefix.Addr().Unmap(), Protocol: protocol, Port: port}
				if err := endpoint.Validate(); err != nil {
					return CompiledDefaultDeny{}, fmt.Errorf("allow[%d]: %w", i, err)
				}
				allowed[endpoint] = struct{}{}
				if len(allowed) > maxCompiledDefaultDenyEndpoints {
					return CompiledDefaultDeny{}, errors.New("compiled default-deny allowlist exceeds endpoint bound")
				}
			}
		}
	}

	for i, rule := range p.Deny {
		if err := validateKernelRuleSemantics(rule); err != nil {
			return CompiledDefaultDeny{}, fmt.Errorf("deny[%d]: %w", i, err)
		}
		var prefix netip.Prefix
		if rule.DestCIDR != "" {
			parsed, err := normalizedPrefix(rule.DestCIDR)
			if err != nil {
				return CompiledDefaultDeny{}, fmt.Errorf("deny[%d]: invalid destination prefix", i)
			}
			prefix = parsed
		}
		ports := make(map[uint16]struct{}, len(rule.Ports))
		for _, port := range rule.Ports {
			ports[port] = struct{}{}
		}
		protocols, err := kernelProtocols(rule.Protocols)
		if err != nil {
			return CompiledDefaultDeny{}, fmt.Errorf("deny[%d]: %w", i, err)
		}
		protocolSet := make(map[uint8]struct{}, len(protocols))
		for _, protocol := range protocols {
			protocolSet[protocol] = struct{}{}
		}
		for endpoint := range allowed {
			if prefix.IsValid() && !prefix.Contains(endpoint.IP) {
				continue
			}
			if len(ports) > 0 {
				if _, ok := ports[endpoint.Port]; !ok {
					continue
				}
			}
			if len(protocolSet) > 0 {
				if _, ok := protocolSet[endpoint.Protocol]; !ok {
					continue
				}
			}
			delete(allowed, endpoint)
		}
	}

	endpoints := make([]egressguard.Endpoint, 0, len(allowed))
	for endpoint := range allowed {
		endpoints = append(endpoints, endpoint)
	}
	sort.Slice(endpoints, func(i, j int) bool {
		a, b := endpoints[i], endpoints[j]
		if a.IP != b.IP {
			return a.IP.Less(b.IP)
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		return a.Port < b.Port
	})
	canonical, err := canonicalBytes(p)
	if err != nil {
		return CompiledDefaultDeny{}, err
	}
	digest := sha256.Sum256(canonical)
	return CompiledDefaultDeny{Binary: p.Binary, ExecutableSHA256: p.ExecutableSHA256, Signer: sp.Signer, PolicySHA256: hex.EncodeToString(digest[:]), WorkloadScope: *p.WorkloadScope, Allowed: endpoints}, nil
}

func validateKernelRuleSemantics(rule Rule) error {
	if rule.DestClass != "" || rule.Country != "" || rule.ASN != "" || rule.SNI != "" || rule.DNSName != "" {
		return errors.New("destination class, geography, ASN, DNS and SNI cannot be compiled to IP tuple enforcement")
	}
	return nil
}

func exactPrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
		return netip.Prefix{}, errors.New("allow rule requires one exact host IP, not a network range")
	}
	return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Addr().Unmap().BitLen()), nil
}

func normalizedPrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr := prefix.Addr()
	bits := prefix.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, errors.New("IPv4-mapped prefix is not normalized")
		}
		addr = addr.Unmap()
		bits -= 96
	}
	return netip.PrefixFrom(addr, bits).Masked(), nil
}

func kernelProtocols(values []string) ([]uint8, error) {
	if len(values) == 0 {
		return nil, nil
	}
	seen := make(map[uint8]struct{}, len(values))
	out := make([]uint8, 0, len(values))
	for _, value := range values {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "tcp":
			if _, ok := seen[6]; !ok {
				seen[6] = struct{}{}
				out = append(out, 6)
			}
		case "udp":
			if _, ok := seen[17]; !ok {
				seen[17] = struct{}{}
				out = append(out, 17)
			}
		default:
			return nil, fmt.Errorf("protocol %q is outside supported TCP/UDP exact-tuple enforcement", value)
		}
	}
	return out, nil
}
