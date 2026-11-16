// Package netban implements automatic IP banning via nftables and
// the XDP drop set.
//
// Banning is layered:
//  1. nftables: blocks at the kernel netfilter layer (always works)
//  2. XDP drop set: drops at the NIC driver layer (faster, available
//     when xhelix's eBPF backend is loaded)
//
// We add to both when both are available. nftables is idempotent and
// reversible via TTL; XDP drop set has its own admin path.
//
// Localhost / RFC1918 protections live in the response engine, not
// here — netban is a pure mechanism.
package netban

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// XDPAdmin is implemented by pkg/xdpadmin.Admin; we accept the
// interface so we don't pull a concrete dep.
type XDPAdmin interface {
	Add(ip net.IP) error
	Remove(ip net.IP) error
	List() ([]net.IP, error)
}

// SafetyVeto is the small surface netban needs from the safety-net
// subsystem. Implemented by *safetynet.SafetyNet. Kept as an interface
// to avoid a hard dependency cycle (safetynet imports nothing from
// netban; netban only takes a tiny interface).
type SafetyVeto interface {
	AllowAlways(ip net.IP) bool
}

var (
	ErrBackendUnavailable = errors.New("netban: no enforcement backend is configured")
	ErrSafetyVetoed       = errors.New("netban: ban vetoed by safety allow-list")
	ErrEffectUncertain    = errors.New("netban: enforcement effect could not be rolled back or confirmed")
)

// Banner is the public API.
type Banner struct {
	xdp    XDPAdmin
	useNFT bool
	nftRun func(context.Context, ...string) ([]byte, error)

	mu      sync.Mutex
	entries map[string]*entry

	// safetynet, if non-nil, can veto Ban() decisions. Set via
	// SetSafetyNet so wiring is decoupled from construction.
	safetynet SafetyVeto

	// vetoedCount tracks how many Ban() calls were vetoed by the
	// safety net — surfaced via Stats for the operator dashboard.
	vetoedCount uint64

	quarantineOn atomic.Bool

	// SkipOperatorIPCheck disables the safety check that EngageQuarantine
	// performs to ensure the active SSH peer is in the allow-list.
	// Default false. Set to true ONLY for headless automation that
	// runs outside an SSH session (e.g. cron-driven incident response).
	SkipOperatorIPCheck bool
}

// SetSafetyNet wires a SafetyVeto into the banner. Pass nil to clear.
// Safe to call at any time.
func (b *Banner) SetSafetyNet(s SafetyVeto) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.safetynet = s
	b.mu.Unlock()
}

type entry struct {
	ip      net.IP
	reason  string
	addedAt time.Time
	expires time.Time
}

// NewBanner returns a banner. Pass an XDPAdmin (or nil to disable
// NIC-level drops) and useNFT=true to install nftables rules.
func NewBanner(xdp XDPAdmin, useNFT bool) *Banner {
	return &Banner{
		xdp:     xdp,
		useNFT:  useNFT,
		entries: map[string]*entry{},
	}
}

// EnsureNFT creates the xhelix nftables table + chain + set if they
// don't exist. Idempotent — safe to call repeatedly.
//
// Layout:
//
//	table inet xhelix {
//	  set bad_ips_v4 { type ipv4_addr; flags timeout; }
//	  chain input { type filter hook input priority -10;
//	                ip saddr @bad_ips_v4 drop; }
//	}
func (b *Banner) EnsureNFT(ctx context.Context) error {
	if !b.useNFT {
		return nil
	}
	if b.nftRun == nil {
		if _, err := exec.LookPath("nft"); err != nil {
			return fmt.Errorf("netban: nft not installed: %w", err)
		}
	}
	cmds := [][]string{
		{"nft", "add", "table", "inet", "xhelix"},
		{"nft", "add", "set", "inet", "xhelix", "bad_ips_v4",
			"{ type ipv4_addr; flags timeout; }"},
		{"nft", "add", "set", "inet", "xhelix", "bad_ips_v6",
			"{ type ipv6_addr; flags timeout; }"},
		{"nft", "add", "chain", "inet", "xhelix", "input",
			"{ type filter hook input priority -10; }"},
		{"nft", "add", "rule", "inet", "xhelix", "input",
			"ip saddr @bad_ips_v4 drop"},
		{"nft", "add", "rule", "inet", "xhelix", "input",
			"ip6 saddr @bad_ips_v6 drop"},
	}
	for _, c := range cmds {
		out, err := b.runNFT(ctx, c...)
		if err != nil && !isNFTDuplicate(out) {
			return fmt.Errorf("netban: nft %s failed: %w: %s", strings.Join(c[1:], " "), err, strings.TrimSpace(string(out)))
		}
	}
	for _, check := range []struct {
		args []string
		want []string
	}{
		{[]string{"nft", "list", "set", "inet", "xhelix", "bad_ips_v4"}, []string{"type ipv4_addr", "flags timeout"}},
		{[]string{"nft", "list", "set", "inet", "xhelix", "bad_ips_v6"}, []string{"type ipv6_addr", "flags timeout"}},
		{[]string{"nft", "list", "chain", "inet", "xhelix", "input"}, []string{"hook input", "ip saddr @bad_ips_v4 drop", "ip6 saddr @bad_ips_v6 drop"}},
	} {
		out, err := b.runNFT(ctx, check.args...)
		if err != nil {
			return fmt.Errorf("netban: nft readback %s failed: %w: %s", strings.Join(check.args[1:], " "), err, strings.TrimSpace(string(out)))
		}
		normalized := strings.Join(strings.Fields(string(out)), " ")
		for _, want := range check.want {
			if !strings.Contains(normalized, want) {
				return fmt.Errorf("netban: nft readback %s missing %q", strings.Join(check.args[1:], " "), want)
			}
		}
	}
	return nil
}

func (b *Banner) runNFT(ctx context.Context, args ...string) ([]byte, error) {
	if b.nftRun != nil {
		return b.nftRun(ctx, args...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	return cmd.CombinedOutput()
}

func isNFTDuplicate(output []byte) bool {
	return strings.Contains(strings.ToLower(string(output)), "file exists")
}

// Ban adds ip to both the nftables drop set (with timeout) and the
// XDP drop set. Returns first error.
//
// ttl <= 0 selects 1 hour. nftables enforces the timeout natively;
// XDP drops persist until Unban or restart.
func (b *Banner) Ban(ip net.IP, reason string, ttl time.Duration) error {
	var err error
	ip, err = normalizeIP(ip)
	if err != nil {
		return errors.New("netban: invalid IP address")
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	// Safety-net veto — the single source of truth for "this IP must
	// never be blocked". Operator-installed allow-list (incl. their own
	// management IP) overrides any auto-ban decision.
	b.mu.Lock()
	sn := b.safetynet
	b.mu.Unlock()
	if sn != nil && sn.AllowAlways(ip) {
		atomic.AddUint64(&b.vetoedCount, 1)
		return ErrSafetyVetoed
	}
	if b.xdp == nil && !b.useNFT {
		return ErrBackendUnavailable
	}
	// Serialize updates so Ban/Unban/Sweep cannot publish stale state while
	// backend operations are in flight.
	b.mu.Lock()
	defer b.mu.Unlock()
	var xdpAdded bool
	if b.xdp != nil {
		if err := b.xdp.Add(ip); err != nil {
			return fmt.Errorf("netban: XDP add failed: %w", err)
		}
		xdpAdded = true
	}
	if b.useNFT {
		if err := b.nftAdd(ip, ttl); err != nil {
			var rollback []string
			if xdpAdded {
				if rerr := b.xdp.Remove(ip); rerr != nil {
					rollback = append(rollback, "XDP rollback: "+rerr.Error())
				}
			}
			if errors.Is(err, ErrEffectUncertain) {
				rollback = append(rollback, "nftables effect is uncertain")
			}
			if len(rollback) > 0 {
				b.entries[ip.String()] = &entry{ip: append(net.IP(nil), ip...), reason: reason, addedAt: time.Now(), expires: time.Now().Add(ttl)}
				return fmt.Errorf("netban: nft add failed: %w; %s; entry retained for retry", err, strings.Join(rollback, "; "))
			}
			return fmt.Errorf("netban: nft add failed: %w", err)
		}
	}
	b.entries[ip.String()] = &entry{ip: append(net.IP(nil), ip...), reason: reason, addedAt: time.Now(), expires: time.Now().Add(ttl)}
	return nil
}

// Unban removes ip from both sets.
func (b *Banner) Unban(ip net.IP) error {
	var err error
	ip, err = normalizeIP(ip)
	if err != nil {
		return errors.New("netban: invalid IP address")
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	var firstErr error
	if b.xdp != nil {
		if err := b.xdp.Remove(ip); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if b.useNFT {
		if err := b.nftDel(ip); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		delete(b.entries, ip.String())
	}
	return firstErr
}

func normalizeIP(ip net.IP) (net.IP, error) {
	if ip == nil || ip.To16() == nil {
		return nil, errors.New("invalid IP")
	}
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...), nil
	}
	return append(net.IP(nil), ip.To16()...), nil
}

// List returns a snapshot of current bans.
func (b *Banner) List() ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.entries))
	for k := range b.entries {
		out = append(out, k)
	}
	return out, nil
}

// Sweep removes expired entries. Run on a 60s ticker.
func (b *Banner) Sweep() {
	now := time.Now()
	b.mu.Lock()
	expired := make([]net.IP, 0)
	for _, e := range b.entries {
		if now.After(e.expires) {
			expired = append(expired, e.ip)
		}
	}
	b.mu.Unlock()
	for _, ip := range expired {
		_ = b.Unban(ip)
	}
}

func (b *Banner) nftAdd(ip net.IP, ttl time.Duration) error {
	setName := "bad_ips_v4"
	if ip.To4() == nil {
		setName = "bad_ips_v6"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := b.runNFT(ctx, "nft", "add", "element", "inet", "xhelix", setName, fmt.Sprintf("{ %s timeout %ds }", ip.String(), max(1, int(ttl.Seconds()))))
	addErr := err
	duplicate := err != nil && isNFTDuplicate(out)
	// An accepted nft command (or an idempotent duplicate) is not proof that
	// the target element is present in the kernel set. Even when the command
	// reports an error (for example, after timing out), read back because the
	// kernel may already have applied it. Match the parsed address as an IP
	// value, avoiding substring matches.
	readback, readErr := b.runNFT(ctx, "nft", "list", "set", "inet", "xhelix", setName)
	if readErr == nil && nftSetContainsIP(readback, ip) {
		return nil
	}
	var verifyErr error
	if readErr != nil {
		verifyErr = fmt.Errorf("nft readback failed: %w (%s)", readErr, strings.TrimSpace(string(readback)))
	} else {
		verifyErr = fmt.Errorf("nft readback did not contain %s", ip.String())
	}
	if addErr != nil && !duplicate {
		verifyErr = errors.Join(fmt.Errorf("nft add failed: %w (%s)", addErr, strings.TrimSpace(string(out))), verifyErr)
	}
	if cleanupErr := b.nftDel(ip); cleanupErr != nil {
		return errors.Join(verifyErr, fmt.Errorf("%w: nftables rollback failed: %v", ErrEffectUncertain, cleanupErr))
	}
	return verifyErr
}

func nftSetContainsIP(output []byte, want net.IP) bool {
	if want == nil {
		return false
	}
	for _, token := range strings.Fields(string(output)) {
		token = strings.Trim(token, "{}(),;\"'")
		got := net.ParseIP(token)
		if got != nil && got.Equal(want) {
			return true
		}
	}
	return false
}

func (b *Banner) nftDel(ip net.IP) error {
	setName := "bad_ips_v4"
	if ip.To4() == nil {
		setName = "bad_ips_v6"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	deleteOut, deleteErr := b.runNFT(ctx, "nft", "delete", "element", "inet", "xhelix", setName, fmt.Sprintf("{ %s }", ip.String()))
	readback, readErr := b.runNFT(ctx, "nft", "list", "set", "inet", "xhelix", setName)
	if readErr != nil {
		var cause error
		if deleteErr != nil {
			cause = fmt.Errorf("nft delete failed: %w (%s)", deleteErr, strings.TrimSpace(string(deleteOut)))
		}
		return errors.Join(ErrEffectUncertain, cause, fmt.Errorf("nft delete absence readback failed: %w (%s)", readErr, strings.TrimSpace(string(readback))))
	}
	if nftSetContainsIP(readback, ip) {
		var cause error
		if deleteErr != nil {
			cause = fmt.Errorf("nft delete failed: %w (%s)", deleteErr, strings.TrimSpace(string(deleteOut)))
		}
		return errors.Join(ErrEffectUncertain, cause, fmt.Errorf("nft delete readback still contains %s", ip.String()))
	}
	// Command errors such as “no such element” and timeout-after-apply are
	// harmless only after the independent set readback proves absence.
	return nil
}

// Stats reports current ban counters.
type Stats struct {
	Active       uint64
	SafetyVetoed uint64
}

// Stats returns ban counters for the dashboard.
func (b *Banner) Stats() Stats {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Stats{
		Active:       uint64(len(b.entries)),
		SafetyVetoed: atomic.LoadUint64(&b.vetoedCount),
	}
}
