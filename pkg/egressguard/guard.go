package egressguard

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

// SafetyVeto is the small surface egressguard needs from the
// safety-net subsystem. Implemented by *safetynet.SafetyNet.
type SafetyVeto interface {
	AllowAlways(ip net.IP) bool
}

var ErrSafetyNetVeto = errors.New("egressguard: deny vetoed by safety net")

// guard implements the Guard interface.
//
// Decision flow (per Build Spec §3.3):
//
//  1. Allow loopback + private destinations unconditionally (internal traffic
//     is governed by other layers, not by egressguard)
//  2. If actor role is in ProtectedRoles AND destination is a raw IP (no
//     SNI/DNS) → Deny — protected infra services should reach declared peers
//     by name, never raw IPs
//  3. If secret_taint == "outbound_restricted" or "containment_required" →
//     Deny — lineage already promoted by an earlier event
//  4. If actor role is profiled AND destination matches profile UpstreamHosts
//     → Allow (this is the declared peer set)
//  5. If actor role is profiled but destination is NOT declared → Verify
//     (routes to BRP verifier for multi-domain scoring)
//  6. Otherwise → Allow (unprofiled roles get observe-only treatment; pipeline
//     still emits brp.verify_protected_path when verifier promotes)
//
// The guard is intentionally narrow: only deny on clear violations,
// route ambiguous cases to the verifier. Hard-deny FP cost on protected
// roles is very high (would break production traffic) so the bar is
// conservative.
type guard struct {
	backend  Backend
	mode     Mode
	cache    *denyCache
	profiles ProfileLookup

	// ProtectedRoles lists the roles for which raw-IP egress is denied
	// by default (infra services that should always egress to declared
	// peers). Operator-tunable; default set covers common server roles.
	protectedRoles map[string]bool

	// safetynet, if non-nil, vetoes ApplyDeny against IPs on the
	// always-allow list. Same single-source-of-truth as netban.
	safetynet SafetyVeto

	mu sync.RWMutex
}

// SetSafetyNet wires a SafetyVeto into the guard. Pass nil to clear.
func (g *guard) SetSafetyNet(s SafetyVeto) {
	g.mu.Lock()
	g.safetynet = s
	g.mu.Unlock()
}

// ProfileLookup is the abstraction the guard uses to fetch declared
// peers for a role. Implementations adapt brp.Matcher → []string for
// allowed destinations. Kept as an interface so guard tests can use
// a fake profile lookup.
type ProfileLookup interface {
	// UpstreamHostsForRole returns the list of declared upstream hosts
	// (format: "host:port" or "host:*" or "host") for a given role.
	// Returns nil/empty if role is unprofiled.
	UpstreamHostsForRole(role string) []string
}

// ScopedPeerLookupCapability distinguishes a configured source that cannot
// establish scoped peer authorization from an ordinary empty legacy lookup.
// Returning false requires verification; it must not become an unprofiled allow.
// Legacy implementations without this optional capability retain their existing
// behavior. A future scoped lookup must independently bind its request identity.
type ScopedPeerLookupCapability interface {
	ScopedPeerAuthorizationAvailable() bool
}

// NewGuard returns a Guard with the given backend + profile lookup.
// Mode is locked at construction time; switch backends to change mode
// (so a downgrade from enforce → shadow forces operator awareness).
func NewGuard(backend Backend, profiles ProfileLookup, mode Mode) Guard {
	if backend == nil {
		backend = newObserveBackend(mode)
	}
	backend.SetMode(mode)
	g := &guard{
		backend:        backend,
		mode:           mode,
		cache:          newDenyCache(),
		profiles:       profiles,
		protectedRoles: defaultProtectedRoles(),
	}
	return g
}

// defaultProtectedRoles is the default set of roles for which raw-IP
// egress is denied by default. Operator can override at runtime.
func defaultProtectedRoles() map[string]bool {
	return map[string]bool{
		"nginx-static":         true,
		"nginx-reverse-proxy":  true,
		"nginx-fastcgi":        true,
		"nginx-lua":            true,
		"nginx-njs":            true,
		"nginx-grpc-proxy":     true,
		"apache-static":        true,
		"apache-reverse-proxy": true,
		"apache-cgi":           true,
		"apache-fastcgi":       true,
		"apache-wsgi":          true,
		"mysql-default":        true,
		"mysql-primary":        true,
		"mysql-replica":        true,
		"mysql-galera":         true,
		"postgres-default":     true,
		"redis-default":        true,
		"sshd-permissive":      true,
		"sshd-strict":          true,
	}
}

func (g *guard) Mode() Mode {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.mode
}

func (g *guard) BackendName() string {
	return g.backend.Name()
}

func (g *guard) Close() error {
	if closer, ok := g.backend.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

// Reconcile verifies persisted kernel custody before this guard is used for
// enforcement. Backends without persistent state need no startup work.
func (g *guard) Reconcile() error {
	if g == nil || g.Mode() != ModeEnforce {
		return nil
	}
	reconciler, ok := g.backend.(ReconcileBackend)
	if !ok {
		return errors.New("egressguard: enforcing backend cannot reconcile kernel custody")
	}
	return reconciler.Reconcile()
}

// InstallWorkloadPolicy pre-arms exact default-deny tuples for a reserved,
// empty workload cgroup. It deliberately stays outside Guard so generic event
// enforcement callers cannot mistake a post-event deny for launch admission.
func (g *guard) InstallWorkloadPolicy(binary, policySHA256, floorDigest string, cgroupID uint64, allowed []Endpoint) (WorkloadPolicyReceipt, error) {
	if g == nil || g.Mode() != ModeEnforce {
		return WorkloadPolicyReceipt{}, ErrEnforcementBackendUnavailable
	}
	if binary == "" || len(binary) > 4096 || !validLowerSHA256(policySHA256) || !validLowerSHA256(floorDigest) || cgroupID == 0 {
		return WorkloadPolicyReceipt{}, errors.New("egressguard: exact workload policy identity required")
	}
	kernel, err := InstallDefaultDenyPolicy(g.backend, cgroupID, allowed)
	if err != nil {
		return WorkloadPolicyReceipt{}, err
	}
	receipt := WorkloadPolicyReceipt{Binary: binary, PolicySHA256: policySHA256, FloorDigest: floorDigest, CGroupID: cgroupID, Generation: kernel.Generation, AllowedEntries: kernel.AllowedEntries, AllowSetDigest: kernel.AllowSetDigest, ExpectedProgramIDs: kernel.ExpectedProgramIDs, ObservedProgramIDs: kernel.ObservedProgramIDs}
	if !receipt.Verified() {
		return WorkloadPolicyReceipt{}, errors.New("egressguard: workload policy receipt failed identity/readback validation")
	}
	return receipt, nil
}

// RemoveWorkloadPolicy removes only a receipt that proves an exact active
// policy generation. The backend independently requires the cgroup to be empty
// and verifies closure/removal before returning.
func (g *guard) RemoveWorkloadPolicy(receipt WorkloadPolicyReceipt) error {
	if g == nil || g.Mode() != ModeEnforce || !receipt.Verified() {
		return ErrEnforcementBackendUnavailable
	}
	remover, ok := g.backend.(ReceiptAwareDefaultDenyPolicyBackend)
	if !ok {
		return ErrEnforcementBackendUnavailable
	}
	return remover.RemoveDefaultDenyPolicyWithReceipt(receipt)
}

// InstallWorkloadInbound arms the kernel bind() policy of an already armed,
// still EMPTY workload cage: only the listed (protocol, port) pairs may be
// bound, anything else returns EPERM. The returned receipt supersedes the
// egress one and records the inbound entries; Verify and Remove cover both.
func (g *guard) InstallWorkloadInbound(receipt WorkloadPolicyReceipt, ports []InboundPort) (WorkloadPolicyReceipt, error) {
	return g.installWorkloadInbound(receipt, ports, nil, false)
}

// InstallWorkloadInboundPeers is InstallWorkloadInbound plus explicit TCP peer
// rules: a connection to a caged listener is accepted only from a peer class
// listed for its local port; a port with no rule accepts nobody.
func (g *guard) InstallWorkloadInboundPeers(receipt WorkloadPolicyReceipt, ports []InboundPort, peers []InboundPeerRule) (WorkloadPolicyReceipt, error) {
	return g.installWorkloadInbound(receipt, ports, peers, true)
}

func (g *guard) installWorkloadInbound(receipt WorkloadPolicyReceipt, ports []InboundPort, peers []InboundPeerRule, explicit bool) (WorkloadPolicyReceipt, error) {
	if g == nil || g.Mode() != ModeEnforce || !receipt.Verified() {
		return WorkloadPolicyReceipt{}, ErrEnforcementBackendUnavailable
	}
	var in InboundReceipt
	var err error
	if explicit {
		installer, ok := g.backend.(InboundPeerPolicyBackend)
		if !ok {
			return WorkloadPolicyReceipt{}, ErrEnforcementBackendUnavailable
		}
		in, err = installer.InstallInboundPolicyPeers(receipt, ports, peers)
	} else {
		installer, ok := g.backend.(InboundPolicyBackend)
		if !ok {
			return WorkloadPolicyReceipt{}, ErrEnforcementBackendUnavailable
		}
		in, err = installer.InstallInboundPolicy(receipt, ports)
	}
	if err != nil {
		return WorkloadPolicyReceipt{}, err
	}
	next := receipt
	next.Inbound = &in
	if !next.Verified() {
		return WorkloadPolicyReceipt{}, errors.New("egressguard: inbound receipt failed validation")
	}
	return next, nil
}

// ReplaceWorkloadAllows atomically replaces the egress allow set of an ARMED
// workload cage. The new set is staged completely before it is switched in;
// there is no instant at which the cage is open or at which a destination in
// both sets is denied. On any failure the old set stays in force and the old
// receipt remains valid. The returned receipt supersedes the old one.
func (g *guard) ReplaceWorkloadAllows(receipt WorkloadPolicyReceipt, allowed []Endpoint) (WorkloadPolicyReceipt, error) {
	if g == nil || g.Mode() != ModeEnforce || !receipt.Verified() {
		return WorkloadPolicyReceipt{}, ErrEnforcementBackendUnavailable
	}
	replacer, ok := g.backend.(AllowReplaceBackend)
	if !ok {
		return WorkloadPolicyReceipt{}, ErrEnforcementBackendUnavailable
	}
	kernel, err := replacer.ReplaceDefaultDenyAllows(receipt, allowed)
	if err != nil {
		return WorkloadPolicyReceipt{}, err
	}
	if !kernel.Verified() || kernel.CGroupID != receipt.CGroupID {
		return WorkloadPolicyReceipt{}, errors.New("egressguard: allow replacement lacks a matching verified receipt")
	}
	next := receipt
	next.Generation, next.AllowedEntries, next.AllowSetDigest = kernel.Generation, kernel.AllowedEntries, kernel.AllowSetDigest
	next.ExpectedProgramIDs, next.ObservedProgramIDs = kernel.ExpectedProgramIDs, kernel.ObservedProgramIDs
	if !next.Verified() {
		return WorkloadPolicyReceipt{}, errors.New("egressguard: replacement receipt failed identity/readback validation")
	}
	return next, nil
}

// ReadWorkloadAllows returns the egress tuples the kernel enforces for the
// cage right now, read back from the maps after the receipt verified against
// them. Sorted (address, protocol, port).
func (g *guard) ReadWorkloadAllows(receipt WorkloadPolicyReceipt) ([]Endpoint, error) {
	if g == nil || g.Mode() != ModeEnforce || !receipt.Verified() {
		return nil, ErrEnforcementBackendUnavailable
	}
	reader, ok := g.backend.(AllowReadBackend)
	if !ok {
		return nil, ErrEnforcementBackendUnavailable
	}
	return reader.ReadWorkloadAllows(receipt)
}

// ReadWorkloadAllowsRaw is ReadWorkloadAllows without the receipt verification
// (see AllowRawReadBackend): diagnostic only, never an enforcement claim.
func (g *guard) ReadWorkloadAllowsRaw(receipt WorkloadPolicyReceipt) ([]Endpoint, error) {
	if g == nil || g.Mode() != ModeEnforce || !receipt.Verified() {
		return nil, ErrEnforcementBackendUnavailable
	}
	reader, ok := g.backend.(AllowRawReadBackend)
	if !ok {
		return nil, ErrEnforcementBackendUnavailable
	}
	return reader.ReadWorkloadAllowsRaw(receipt)
}

// VerifyWorkloadPolicy rechecks active generation, tuple state and effective
// hook ownership against the exact receipt. It is used for safe retries after
// an earlier pre-arm response may have been lost.
func (g *guard) VerifyWorkloadPolicy(receipt WorkloadPolicyReceipt) error {
	if g == nil || g.Mode() != ModeEnforce || !receipt.Verified() {
		return ErrEnforcementBackendUnavailable
	}
	verifier, ok := g.backend.(WorkloadPolicyVerificationBackend)
	if !ok {
		return ErrEnforcementBackendUnavailable
	}
	return verifier.VerifyWorkloadPolicyReceipt(receipt)
}

// IsUndeclaredPeerReason reports whether a decision reason represents an
// external destination outside a role's configured upstream envelope. The
// pipeline uses this narrow signal to promote secret-tainted lineages; other
// verify outcomes (for example missing scoped authorization) are not treated
// as proof that a destination is novel.
func IsUndeclaredPeerReason(reason string) bool {
	return strings.Contains(reason, " egress to undeclared ")
}

// Decide is the per-event verdict. Read-mostly; takes RLock.
func (g *guard) Decide(r Request) (Decision, string) {
	// (0) Policy + trust-zone override (Week 4). When the pipeline has
	// pre-computed a per-binary policy or trust-zone decision via the
	// tag stamps, honor it before consulting legacy rules. This is
	// what makes signed policies actually enforce — without this
	// short-circuit, the legacy rule set would always run and the
	// signed-policy "deny" stayed observation-only.
	switch r.PolicyCtx.EgressPolicyAction {
	case "deny":
		return EgressDeny, "egresspolicy: " + r.PolicyCtx.PolicyMatchedBy
	case "allow":
		return EgressAllow, "egresspolicy: " + r.PolicyCtx.PolicyID
	case "verify":
		return EgressVerify, "egresspolicy: " + r.PolicyCtx.PolicyMatchedBy
	}
	switch r.PolicyCtx.TrustZoneAction {
	case "deny":
		return EgressDeny, "trustzone " + r.PolicyCtx.ZoneLabel + ": forbidden destination"
	case "tor_require":
		return EgressDeny, "trustzone tor_only: non-tor destination"
	case "verify":
		return EgressVerify, "trustzone " + r.PolicyCtx.ZoneLabel
	}

	// (1) Loopback + private: always allow. Internal traffic is governed
	// by other layers; egressguard is for external/raw-IP control.
	if isLoopbackOrPrivate(r.DestIP) {
		return EgressAllow, "private/loopback"
	}

	g.mu.RLock()
	protected := g.protectedRoles[r.AppRole]
	g.mu.RUnlock()

	// (2) Protected role + raw IP (no SNI/DNS context) → Deny.
	if protected && r.SNI == "" && r.DNSName == "" && r.DestIP != "" {
		return EgressDeny,
			fmt.Sprintf("protected role %q egressing to raw IP %s", r.AppRole, r.DestIP)
	}

	// (3) Secret-taint promoted state → Deny.
	switch r.SecretTaint {
	case "outbound_restricted", "containment_required":
		return EgressDeny,
			fmt.Sprintf("secret-tainted lineage (state=%s) attempting outbound", r.SecretTaint)
	case "tracking_overflow":
		return EgressVerify,
			"secret-taint tracking is uncertain for this process generation"
	}

	// Missing scoped evidence is uncertainty, not authorization or proof of
	// maliciousness. Preserve the preceding independent policy/floor decisions.
	if capability, ok := g.profiles.(ScopedPeerLookupCapability); ok && !capability.ScopedPeerAuthorizationAvailable() {
		return EgressVerify, "scoped peer authorization unavailable: verified application, tenant, version and process binding required"
	}

	// (4) + (5): profile-declared peer check.
	if g.profiles != nil && r.AppRole != "" {
		declared := g.profiles.UpstreamHostsForRole(r.AppRole)
		if len(declared) > 0 {
			if matchesDeclaredPeer(declared, r) {
				return EgressAllow, "destination matches declared upstream"
			}
			// Profiled role + undeclared destination → Verify, not Deny.
			// Hard-deny FP cost on protected roles is high; let the
			// verifier multi-domain score the deviation.
			return EgressVerify,
				fmt.Sprintf("profiled role %q egress to undeclared %s",
					r.AppRole, destKey(r))
		}
	}

	// (6) Unprofiled or no role: observe-only at egressguard layer.
	// The verifier still scores via its own domains.
	return EgressAllow, "unprofiled or unrestricted role"
}

// ApplyDeny pushes a deny rule to the scoped backend. In shadow mode this is
// logged but not pushed to kernel. The deny cache prevents duplicate
// successful pushes for the same lineage, cgroup, and destination within TTL.
func (g *guard) ApplyDeny(lineageID, cgroupID uint64, destKey string, ttl time.Duration) error {
	if g.Mode() == ModeEnforce {
		return fmt.Errorf("egressguard: protocol is required for scoped enforcement; use ApplyDenyEndpoint")
	}
	return g.applyDeny(lineageID, cgroupID, destKey, Endpoint{}, ttl)
}

func (g *guard) ApplyDenyEndpoint(lineageID, cgroupID uint64, endpoint Endpoint, ttl time.Duration) error {
	_, err := g.ApplyDenyEndpointWithReadback(lineageID, cgroupID, endpoint, ttl)
	return err
}

func (g *guard) ApplyDenyEndpointWithReadback(lineageID, cgroupID uint64, endpoint Endpoint, ttl time.Duration) (MutationReport, error) {
	if err := endpoint.Validate(); err != nil {
		return MutationReport{}, err
	}
	ip := endpoint.IP.Unmap()
	endpoint.IP = ip
	destKey := fmt.Sprintf("%s:%d/%d", ip, endpoint.Port, endpoint.Protocol)
	return g.applyDenyWithReadback(lineageID, cgroupID, destKey, endpoint, ttl)
}

func (g *guard) applyDeny(lineageID, cgroupID uint64, destKey string, endpoint Endpoint, ttl time.Duration) error {
	_, err := g.applyDenyWithReadback(lineageID, cgroupID, destKey, endpoint, ttl)
	return err
}

func (g *guard) applyDenyWithReadback(lineageID, cgroupID uint64, destKey string, endpoint Endpoint, ttl time.Duration) (MutationReport, error) {
	var report MutationReport
	// Safety-net veto — single source of truth across enforce planes.
	// If the destination IP (when parseable) is on always-allow we
	// suppress the push entirely.
	g.mu.RLock()
	sn := g.safetynet
	g.mu.RUnlock()
	if sn != nil {
		if ipStr := destKeyToIP(destKey); ipStr != "" {
			if parsed := net.ParseIP(ipStr); parsed != nil && sn.AllowAlways(parsed) {
				slog.Info("egressguard deny vetoed by safety net",
					"lineage", lineageID, "dest", destKey)
				return report, ErrSafetyNetVeto
			}
		}
	}
	mode := g.Mode()
	if mode != ModeEnforce {
		g.cache.add(lineageID, cgroupID, destKey, ttl)
		slog.Info("egressguard shadow deny",
			"lineage", lineageID, "cgroup", cgroupID, "dest", destKey,
			"mode", mode.String(), "backend", g.backend.Name())
		return report, nil
	}
	if cgroupID == 0 {
		return report, fmt.Errorf("egressguard: scoped deny requires a nonzero cgroup ID")
	}
	// Enforce: push to kernel backend.
	dest := destKeyToIP(destKey)
	if dest == "" {
		return report, fmt.Errorf("egressguard: dest %q is not an IP", destKey)
	}
	if ttl <= 0 {
		return report, fmt.Errorf("egressguard: deny TTL must be positive")
	}
	if g.cache.has(lineageID, cgroupID, destKey) {
		readbackBackend, ok := g.backend.(ReadbackBackend)
		if !ok {
			report.Readback.Status = ReadbackUnavailable
			g.cache.removeScope(cgroupID, destKey)
			return report, ErrKernelReadbackUnavailable
		}
		readback, err := readbackBackend.VerifyInstalled(cgroupID, endpoint)
		report.Readback = readback
		if err != nil || !readback.Verified() || readback.Status != ReadbackInstalled {
			g.cache.removeScope(cgroupID, destKey)
			if err != nil {
				return report, err
			}
			return report, errors.New("egressguard: cached deny lacks matching installed-state readback")
		}
		return report, nil
	}
	if endpoint.IP.IsValid() {
		dest = endpoint.IP.String()
	}
	readbackBackend, ok := g.backend.(ReadbackBackend)
	if !ok {
		report.Readback.Status = ReadbackUnavailable
		return report, ErrKernelReadbackUnavailable
	}
	mutation, err := readbackBackend.PushWithReadback(cgroupID, endpoint, ttl)
	report = mutation
	if err != nil {
		slog.Warn("egressguard backend Push failed",
			"backend", g.backend.Name(), "err", err)
		return report, err
	}
	if !report.Submitted || !report.Readback.Verified() || report.Readback.Status != ReadbackInstalled {
		return report, errors.New("egressguard: deny submission lacks matching installed-state readback")
	}
	// Record only successful effects. Failed pushes must remain retryable.
	g.cache.add(lineageID, cgroupID, destKey, ttl)
	slog.Warn("egressguard real deny pushed to backend",
		"lineage", lineageID, "cgroup", cgroupID, "dest", destKey,
		"backend", g.backend.Name(), "ttl", ttl.String(), "readback", "verified")
	return report, nil
}

func (g *guard) RemoveDenyEndpointWithReadback(cgroupID uint64, endpoint Endpoint) (MutationReport, error) {
	var report MutationReport
	if cgroupID == 0 {
		return report, errors.New("egressguard: nonzero cgroup ID required")
	}
	if err := endpoint.Validate(); err != nil {
		return report, err
	}
	if g.Mode() != ModeEnforce {
		report.Readback.Status = ReadbackUnavailable
		return report, ErrEnforcementBackendUnavailable
	}
	readbackBackend, ok := g.backend.(ReadbackBackend)
	if !ok {
		report.Readback.Status = ReadbackUnavailable
		return report, ErrKernelReadbackUnavailable
	}
	mutation, err := readbackBackend.RemoveWithReadback(cgroupID, endpoint)
	report = mutation
	if err != nil {
		return report, err
	}
	if !report.Submitted || !report.Readback.Verified() || report.Readback.Status != ReadbackRemoved {
		return report, errors.New("egressguard: remove submission lacks matching absent-state readback")
	}
	ip := endpoint.IP.Unmap()
	destKey := fmt.Sprintf("%s:%d/%d", ip, endpoint.Port, endpoint.Protocol)
	g.cache.removeScope(cgroupID, destKey)
	return report, nil
}

// SetProtectedRoles replaces the protected-role allowlist at runtime.
// Operator surface (xhelixctl egress protected-roles set ...).
func (g *guard) SetProtectedRoles(roles []string) {
	m := map[string]bool{}
	for _, r := range roles {
		m[r] = true
	}
	g.mu.Lock()
	g.protectedRoles = m
	g.mu.Unlock()
}

// ProtectedRoles returns a copy of the current allowlist.
func (g *guard) ProtectedRoles() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.protectedRoles))
	for r := range g.protectedRoles {
		out = append(out, r)
	}
	return out
}

// ─────────────────────────────────────────────────────────────────
// helpers
// ─────────────────────────────────────────────────────────────────

func isLoopbackOrPrivate(ipStr string) bool {
	if ipStr == "" {
		return false
	}
	// Cloud metadata endpoints sit in link-local space but are
	// high-value secret-touch surfaces. Never treat them as private.
	// Discovered by Phase C.3 soak (2026-05-26): metadata curl produced
	// 0 shadow denies because IsLinkLocalUnicast was returning true for
	// 169.254.169.254 and the guard returned Allow before higher tiers
	// could fire.
	if ipStr == "169.254.169.254" || strings.HasPrefix(ipStr, "fd00:ec2::") {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// matchesDeclaredPeer checks if the request's destination matches any
// declared upstream entry. Match semantics:
//
//	"host:port" exact match against (DestIP|DNSName|SNI):DestPort
//	"host:*" matches any port for that host
//	"host" matches any port for that host
//	IP-literal entries match DestIP
//	DNS entries match SNI or DNSName
func matchesDeclaredPeer(declared []string, r Request) bool {
	for _, d := range declared {
		if d == "" {
			continue
		}
		host, port := splitHostPort(d)
		// Host comparison: try each name source.
		for _, name := range []string{r.DestIP, r.DNSName, r.SNI} {
			if name == "" {
				continue
			}
			if !hostMatch(host, name) {
				continue
			}
			if port == "" || port == "*" {
				return true
			}
			if port == fmt.Sprintf("%d", r.DestPort) {
				return true
			}
		}
	}
	return false
}

func splitHostPort(decl string) (host, port string) {
	if idx := strings.LastIndex(decl, ":"); idx >= 0 {
		// Avoid splitting IPv6 — IPv6 declarations should be in
		// [addr]:port form. If brackets are absent, treat as host-only.
		if strings.Count(decl, ":") == 1 {
			return decl[:idx], decl[idx+1:]
		}
	}
	return decl, ""
}

func hostMatch(declared, observed string) bool {
	if declared == observed {
		return true
	}
	// Trailing wildcards (e.g. "*.example.com" matches "api.example.com").
	if strings.HasPrefix(declared, "*.") &&
		strings.HasSuffix(observed, declared[1:]) {
		return true
	}
	return false
}

func destKey(r Request) string {
	switch {
	case r.SNI != "":
		return fmt.Sprintf("%s:%d", r.SNI, r.DestPort)
	case r.DNSName != "":
		return fmt.Sprintf("%s:%d", r.DNSName, r.DestPort)
	case r.DestIP != "":
		return fmt.Sprintf("%s:%d", r.DestIP, r.DestPort)
	}
	return ""
}

func destKeyToIP(key string) string {
	if idx := strings.LastIndex(key, ":"); idx >= 0 {
		return key[:idx]
	}
	return key
}
