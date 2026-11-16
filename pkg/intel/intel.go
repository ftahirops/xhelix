// Package intel provides threat-intel feed ingestion for xhelix.
//
// It downloads and refreshes IP reputation lists from public feeds
// (Spamhaus DROP, emergingthreats, etc.) and populates the eBPF
// bad_ips map so the agent can drop or flag known-malicious traffic.
package intel

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/daemon/lifecycle"
)

// Feed is one threat-intel source.
type Feed struct {
	Name    string
	URL     string
	Type    string // "drop" | "reputation" | "domain"
	Refresh time.Duration
}

// Manager orchestrates multiple feeds.
type Manager struct {
	feeds            []Feed
	client           *http.Client
	log              *slog.Logger
	badIPs           map[string]struct{}
	badSHA256        map[string]struct{}
	badPrefixes      map[netip.Prefix]struct{}
	mu               sync.RWMutex
	lifecycleMu      sync.Mutex
	background       *lifecycle.Group
	ready            chan struct{}
	stopped          bool
	closing          atomic.Bool
	sourceStates     map[string]SourceState
	sourceRevision   uint64
	negativeRevision uint64
	clockFailed      bool
	lastSourceWall   time.Time
	lastSourceBoot   uint64
	wallNow          func() time.Time
	bootNow          func() (uint64, error)
}

// DefaultFeeds is the built-in set of free threat-intel sources.
var DefaultFeeds = []Feed{
	{
		Name:    "spamhaus-drop",
		URL:     "https://www.spamhaus.org/drop/drop.txt",
		Type:    "drop",
		Refresh: 24 * time.Hour,
	},
	{
		Name:    "spamhaus-edrop",
		URL:     "https://www.spamhaus.org/drop/edrop.txt",
		Type:    "drop",
		Refresh: 24 * time.Hour,
	},
}

// NewManager creates a manager with the given feeds.
func NewManager(feeds []Feed, cacheDir string, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return &Manager{
		feeds:        append([]Feed(nil), feeds...),
		client:       &http.Client{Timeout: 30 * time.Second},
		log:          log,
		badIPs:       map[string]struct{}{},
		badSHA256:    map[string]struct{}{},
		badPrefixes:  map[netip.Prefix]struct{}{},
		sourceStates: map[string]SourceState{},
		wallNow:      time.Now,
		bootNow:      sourceBootNS,
	}
}

// Start waits for the initial refresh and begins periodic refreshes. Repeated
// calls share one worker. A stopped manager cannot be restarted.
func (m *Manager) Start(ctx context.Context) {
	m.lifecycleMu.Lock()
	if m.stopped {
		m.lifecycleMu.Unlock()
		return
	}
	if m.background == nil {
		m.background = lifecycle.NewGroup(ctx)
		m.ready = make(chan struct{})
		if !m.background.Go("intel-refresh", func(ctx context.Context) {
			m.refreshAll(ctx)
			close(m.ready)
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					m.refreshAll(ctx)
				}
			}
		}) {
			close(m.ready)
		}
	}
	ready := m.ready
	m.lifecycleMu.Unlock()
	<-ready
}

// Stop cancels and joins refreshes. Use Shutdown for a bounded wait.
func (m *Manager) Stop() {
	_ = m.Shutdown(context.Background())
}

// Shutdown cancels startup HTTP work and periodic refreshes, then joins them
// within ctx's deadline. It is safe concurrently and can be retried on timeout.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.closing.Store(true)
	m.lifecycleMu.Lock()
	m.stopped = true
	g := m.background
	m.lifecycleMu.Unlock()
	if g == nil {
		return nil
	}
	return g.Stop(ctx)
}

// BadIPs returns a snapshot of currently known-bad IPs.
func (m *Manager) BadIPs() []net.IP {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]net.IP, 0, len(m.badIPs))
	for ipStr := range m.badIPs {
		ip := net.ParseIP(ipStr)
		if ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

// IsBad returns true if ip is in the threat-intel set.
func (m *Manager) IsBad(ip net.IP) bool {
	if m == nil || ip == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.isBadLocked(ip)
}

func (m *Manager) isBadLocked(ip net.IP) bool {
	_, ok := m.badIPs[ip.String()]
	if ok {
		return true
	}
	address, valid := netip.AddrFromSlice(ip)
	if !valid {
		return false
	}
	address = address.Unmap()
	for bits := address.BitLen(); bits >= 0; bits-- {
		if _, ok := m.badPrefixes[netip.PrefixFrom(address, bits).Masked()]; ok {
			return true
		}
	}
	return false
}

func (m *Manager) refreshAll(ctx context.Context) {
	for _, f := range m.feeds {
		if ctx.Err() != nil {
			return
		}
		if err := m.refreshFeed(ctx, f); err != nil {
			m.log.Warn("intel refresh failed", "feed", f.Name, "err", err)
		} else {
			m.log.Info("intel refreshed", "feed", f.Name)
		}
	}
}

func (m *Manager) refreshFeed(ctx context.Context, f Feed) (result error) {
	startedWall, startedBoot, clockErr := m.sourceTime()
	contentHash := ""
	recorded := false
	defer func() {
		if !recorded {
			m.recordFeedState(f, startedWall, startedBoot, contentHash, clockErr, result)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// Parse bounded input before taking the hot-path lookup lock. A stalled or
	// malformed feed must not stall event processing or partially import data.
	reader := io.LimitReader(resp.Body, (4<<20)+1)
	data, err := io.ReadAll(reader)
	if err != nil || len(data) > 4<<20 {
		return fmt.Errorf("intel feed unavailable or oversized")
	}
	contentHash = sourceHash(struct{ Endpoint, Type, Body string }{f.URL, f.Type, sourceHash(data)})
	ips := map[string]struct{}{}
	prefixes := map[netip.Prefix]struct{}{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		// Spamhaus format: "1.2.3.0/24 ; SBL12345"
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		cidr := fields[0]
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			// Try plain IP
			ip := net.ParseIP(cidr)
			if ip == nil {
				return fmt.Errorf("malformed intel feed indicator")
			}
			ips[ip.String()] = struct{}{}
		} else {
			if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			prefix = prefix.Masked()
			prefixes[prefix] = struct{}{}
			ips[prefix.Addr().String()] = struct{}{}
		}
		if len(ips)+len(prefixes) > maxStaticSHA256 {
			return fmt.Errorf("intel feed indicator capacity exceeded")
		}
	}
	if len(ips)+len(prefixes) == 0 {
		return fmt.Errorf("empty intel feed cannot qualify freshness")
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("malformed intel feed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	newIPs, newPrefixes := 0, 0
	for ip := range ips {
		if _, ok := m.badIPs[ip]; !ok {
			newIPs++
		}
	}
	for prefix := range prefixes {
		if _, ok := m.badPrefixes[prefix]; !ok {
			newPrefixes++
		}
	}
	if len(m.badIPs)+len(m.badPrefixes)+newIPs+newPrefixes > maxStaticSHA256 {
		return fmt.Errorf("intel source set capacity exceeded")
	}
	if m.badPrefixes == nil {
		m.badPrefixes = map[netip.Prefix]struct{}{}
	}
	if newIPs+newPrefixes > 0 && !m.advanceNegativeLocked() {
		return fmt.Errorf("negative intelligence revision exhausted")
	}
	for ip := range ips {
		m.badIPs[ip] = struct{}{}
	}
	for prefix := range prefixes {
		m.badPrefixes[prefix] = struct{}{}
	}
	m.recordFeedStateLocked(f, startedWall, startedBoot, contentHash, clockErr, nil)
	recorded = true
	return nil
}

// AddStatic seeds the bad-IP set from a slice of literal IP strings.
// Used to bake in known-malicious indicators (campaign C2 servers,
// commodity-malware infrastructure) so the rule fires without
// waiting for an external feed refresh. Idempotent.
//
// Invalid entries are silently ignored — these files are operator-
// editable and a typo shouldn't stop the daemon.
func (m *Manager) AddStatic(values []string) int {
	if m == nil || len(values) > maxStaticSHA256 {
		return 0
	}
	parsed := map[string]struct{}{}
	for _, v := range values {
		if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
			parsed[ip.String()] = struct{}{}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	added := 0
	for ip := range parsed {
		if _, ok := m.badIPs[ip]; !ok {
			added++
		}
	}
	if len(m.badIPs)+len(m.badPrefixes)+added > maxStaticSHA256 || added > 0 && !m.advanceNegativeLocked() {
		return 0
	}
	for ip := range parsed {
		m.badIPs[ip] = struct{}{}
	}
	return added
}
