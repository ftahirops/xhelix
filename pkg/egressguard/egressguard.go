// Package egressguard turns egress observation into local enforcement
// for protected roles. When wired into the pipeline, it decides per
// net_connect event whether to allow, verify, or deny outbound traffic
// based on BRP role + declared peers + secret-taint state.
//
// Phase C of the BRP implementation plan. Build spec §3.3.
//
// Architecture:
//
//	Backend interface (scoped eBPF | observe/shadow-only nftables) — kernel plane
//	Guard            (this package)     — userspace decision engine
//	Pipeline         (pkg/pipeline)     — calls Guard.Decide per event
//
// Shadow vs enforce mode:
//
//	Shadow mode: Decide() returns the right answer; ApplyDeny() logs
//	             the would-be deny but does not push to backend. Used
//	             for FP measurement before enforcement.
//	Enforce mode: ApplyDeny() submits to a scoped kernel backend, or reports
//	             explicit failure when no such backend is available.
//
// Backend selection (locked in build spec §0 + C.1 spec):
//
//  1. eBPF cgroup connect/sendmsg plus cgroup_skb/egress — scoped endpoint
//     enforcement for TCP/UDP IP/protocol/port tuples, when supported
//  2. nftables host-wide set — observe/shadow only (not scope-safe)
//  3. Observe-only — explicit degradation when scoped enforcement is absent
package egressguard

import (
	"errors"
	"io"
	"net/netip"
	"time"
)

// Endpoint is an exact visible TCP/UDP destination suitable for scoped kernel
// enforcement. Protocol is the IP protocol number (TCP=6, UDP=17); names and
// hostnames are intentionally excluded. Packet enforcement matches the visible
// IP/protocol/port tuple and does not inspect QUIC semantics or other payloads.
type Endpoint struct {
	IP       netip.Addr
	Protocol uint8
	Port     uint16
}

func (e Endpoint) Validate() error {
	if !e.IP.IsValid() || e.IP.Zone() != "" {
		return errors.New("egressguard: endpoint requires a valid unzoned IP address")
	}
	if e.Protocol != 6 && e.Protocol != 17 {
		return errors.New("egressguard: endpoint protocol must be TCP(6) or UDP(17)")
	}
	if e.Port == 0 {
		return errors.New("egressguard: endpoint port must be nonzero")
	}
	return nil
}

// Decision is the per-event verdict from Guard.Decide.
type Decision uint8

const (
	// EgressAllow — this layer does not deny the operation. Legacy unprofiled
	// fallback can also produce Allow; it is not independent permission proof.
	EgressAllow Decision = iota
	// EgressVerify — outside the role envelope or lacking scoped authorization
	// evidence, without establishing absolute-bad behavior.
	// Caller (pipeline) routes to the verifier for scoring.
	EgressVerify
	// EgressDeny — known-bad pattern (raw-IP from protected role,
	// secret-taint + novel outbound, etc.). Enforce mode pushes to
	// backend; shadow mode logs only.
	EgressDeny
)

// String returns the canonical short token for logs + tags.
func (d Decision) String() string {
	switch d {
	case EgressAllow:
		return "allow"
	case EgressVerify:
		return "verify"
	case EgressDeny:
		return "deny"
	}
	return "unknown"
}

// Request is the input to Guard.Decide for a single net_connect event.
//
// Populated by the pipeline from the event's BRP / asset / secret /
// source context — the Guard does NOT re-parse events, it consumes
// already-resolved facts.
type Request struct {
	PID         uint32
	LineageID   uint64
	CGroupID    uint64
	AppName     string // bare app name from AppIdent
	AppRole     string // BRP profile role
	DestIP      string
	DestPort    uint16
	Protocol    string // IP protocol name or number from the authenticated sensor event
	SNI         string
	DNSName     string
	DestClass   string // pkg/destclass output ("private", "cdn", etc.)
	AssetClass  string // pkg/assetclass output for the destination
	SecretTaint string // pkg/secrettaint state token
	SourceID    uint64
	At          time.Time

	// PolicyCtx is the optional pre-computed policy + trust-zone
	// decision the pipeline forwards from the event tags. When any
	// of its action fields is non-empty, Decide honors it before
	// consulting legacy rules. Empty fields = no opinion = fall
	// through. Wired in Week 4.
	PolicyCtx PolicyContext
}

// PolicyContext is the optional pre-computed policy + zone decision
// the pipeline can attach via Request. When set, Decide returns this
// before the legacy rule set. All fields are tag values copied
// verbatim from the event (no parsing here).
type PolicyContext struct {
	EgressPolicyAction string // "allow" / "verify" / "deny" / "observe"
	TrustZoneAction    string // "allow" / "verify" / "deny" / "tor_require"
	PolicyID           string
	PolicyMatchedBy    string
	ZoneLabel          string
}

// Guard is the egress enforcement decision surface.
//
// Decide() is called per net_connect event. It returns the runtime
// verdict, optionally accompanied by an explanation string.
//
// ApplyDeny() pushes a deny entry to the backend with the given TTL.
// In shadow mode this is a log-only operation; in enforce mode it
// reaches the kernel.
type Guard interface {
	Decide(Request) (Decision, string)
	ApplyDeny(lineageID, cgroupID uint64, destKey string, ttl time.Duration) error
	ApplyDenyEndpoint(lineageID, cgroupID uint64, endpoint Endpoint, ttl time.Duration) error
	// ApplyDenyEndpointWithReadback reports backend submission separately from
	// independently observed kernel state. Enforce mode fails if readback is
	// unavailable or does not match the requested deny.
	ApplyDenyEndpointWithReadback(lineageID, cgroupID uint64, endpoint Endpoint, ttl time.Duration) (MutationReport, error)
	// RemoveDenyEndpointWithReadback removes a scoped deny and verifies key
	// absence plus the resulting effective hook state.
	RemoveDenyEndpointWithReadback(cgroupID uint64, endpoint Endpoint) (MutationReport, error)
	// Mode reports the current operating mode for telemetry.
	Mode() Mode
	// BackendName reports which backend is active (test/metrics helper).
	BackendName() string
	Close() error
}

var _ io.Closer = (Guard)(nil)

// Mode is the operating mode of the guard.
type Mode uint8

const (
	// ModeObserve — observe + classify, no deny push. Used during
	// substrate development.
	ModeObserve Mode = iota
	// ModeShadow — log would-be denies, no kernel push. Default for
	// rollout — operator measures FP rate before enforcing.
	ModeShadow
	// ModeEnforce — push denies to kernel backend.
	ModeEnforce
)

func (m Mode) String() string {
	switch m {
	case ModeObserve:
		return "observe"
	case ModeShadow:
		return "shadow"
	case ModeEnforce:
		return "enforce"
	}
	return "unknown"
}
