// Package dnsexfil detects DNS-based command-and-control and data
// exfiltration.
//
// Why DNS: even paranoid networks let outbound DNS through, and
// recursive resolvers happily forward arbitrary subdomain queries to
// the attacker's authoritative server. So:
//
//	data exfiltration: encode payload as base32/64 in subdomain labels
//	                   e.g. ZGF0YQ.attacker.example.com
//	C2 over DNS:        TXT record responses carry commands
//	tunneling:          high query rate to a single domain, often
//	                   with TXT record responses
//
// We catch this without DPI by watching the rhythm and shape of DNS
// queries, per registered domain (effective TLD + 1):
//
//	query rate          legitimate domains: 1-100/min spread.
//	                    DNS tunnel: 1000+/min concentrated on one.
//	label entropy       legitimate labels: low entropy (real words).
//	                    encoded payload: high entropy (≈4.5 bits/byte).
//	label length        legitimate: 5-25 chars typically.
//	                    payload: 20+ chars, often max-length 63.
//	TXT response %      legitimate: rare for most users.
//	                    C2: TXT-heavy.
//
// The shape signal alone is enough to flag the most common DNS
// tunnels (dnscat2, iodine, custom Go implants). Operators tune
// thresholds for their environment.
package dnsexfil

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

const (
	maxTrackedDomains   = 1024
	maxSamplesPerDomain = 256
	maxVerdictRecords   = 1024
	domainStateBytes    = 512
	sampleStateBytes    = 64
	verdictStateBytes   = 512
	domainResource      = "dns-exfil.domains"
	sampleResource      = "dns-exfil.samples"
	verdictResource     = "dns-exfil.verdicts"
)

// Event is one DNS query we observed.
type Event struct {
	Domain string // the FULL queried name, e.g. "AAAABBBB.evil.com"
	QType  string // "A", "AAAA", "TXT", ...
	At     time.Time
}

// Verdict is what the detector returns when a domain crosses thresholds.
type Verdict struct {
	RegDomain   string   // the registered domain, e.g. "evil.com"
	Reasons     []string // human-readable signals
	Queries     int
	WindowSpan  time.Duration
	AvgLabelLen float64
	AvgEntropy  float64
	TxtFraction float64
}

// Config tunes the detector.
type Config struct {
	// Window is the rolling-window length. Older events drop out.
	// Default: 5 minutes.
	Window time.Duration
	// MinQueriesPerWindow before we even consider firing.
	// Default: 30.
	MinQueriesPerWindow int
	// MaxLabelLen — average label length above which we suspect
	// encoding. Default: 25.
	MaxLabelLen float64
	// MaxEntropy — Shannon entropy of label characters above which
	// labels look like base32/64 payload. Range 0..log2(N) where N
	// is alphabet size. ASCII-letters labels typically come in around
	// 3.5 bits; base32 is ≈4.0; base64 ≈4.5; random hex ≈4.0.
	// Default: 3.8.
	MaxEntropy float64
	// MaxTxtFraction — fraction of queries that are TXT. Default 0.4.
	MaxTxtFraction float64
	// MinReasonsToFire — N of (rate, label-len, entropy, txt-frac)
	// that must trigger before we emit. Default 2.
	MinReasonsToFire int
}

// Detector keeps per-registered-domain rolling stats.
type Detector struct {
	cfg                      Config
	mu                       sync.Mutex
	by                       map[string]*window
	verdicts                 map[string]time.Time
	inventory                *budget.Inventory
	maxDomains               int
	maxSamples               int
	maxVerdicts              int
	observed                 uint64
	domainAdmissionAttempts  uint64
	domainAdmissionRejected  uint64
	malformedDomains         uint64
	verdictAdmissionRejected uint64
}

type window struct {
	events          []sample
	totalLabelLen   int
	totalEntropySum float64
	txtCount        int
}

type sample struct {
	at       time.Time
	labelLen int
	entropy  float64
	isTXT    bool
}

// Stats reports retained state and detector-local admission loss.
type Stats struct {
	Domains                  int    `json:"domains"`
	DomainCapacity           int    `json:"domain_capacity"`
	Samples                  int    `json:"samples"`
	SampleCapacity           int    `json:"sample_capacity"`
	VerdictRecords           int    `json:"verdict_records"`
	VerdictCapacity          int    `json:"verdict_capacity"`
	Observed                 uint64 `json:"observed"`
	DomainAdmissionAttempts  uint64 `json:"domain_admission_attempts"`
	DomainAdmissionRejected  uint64 `json:"domain_admission_rejected"`
	MalformedDomains         uint64 `json:"malformed_domains"`
	VerdictAdmissionRejected uint64 `json:"verdict_admission_rejected"`
}

func New(cfg Config) *Detector {
	if cfg.Window == 0 {
		cfg.Window = 5 * time.Minute
	}
	if cfg.MinQueriesPerWindow == 0 {
		cfg.MinQueriesPerWindow = 30
	}
	if cfg.MaxLabelLen == 0 {
		cfg.MaxLabelLen = 25
	}
	if cfg.MaxEntropy == 0 {
		cfg.MaxEntropy = 3.8
	}
	if cfg.MaxTxtFraction == 0 {
		cfg.MaxTxtFraction = 0.4
	}
	if cfg.MinReasonsToFire == 0 {
		cfg.MinReasonsToFire = 2
	}
	return &Detector{cfg: cfg, by: map[string]*window{}, verdicts: map[string]time.Time{}, maxDomains: maxTrackedDomains, maxSamples: maxSamplesPerDomain, maxVerdicts: maxVerdictRecords}
}

// NewWithInventory creates a detector whose retained domain, sample, and
// verdict state is charged to the shared engine resource inventory.
func NewWithInventory(cfg Config, inventory *budget.Inventory) (*Detector, error) {
	if inventory == nil {
		return nil, errors.New("dnsexfil: resource inventory required")
	}
	d := New(cfg)
	if d.cfg.MinQueriesPerWindow > d.maxSamples {
		return nil, fmt.Errorf("dnsexfil: min_queries_per_window %d exceeds bounded sample capacity %d", d.cfg.MinQueriesPerWindow, d.maxSamples)
	}
	registrations := []struct {
		name  string
		unit  string
		limit uint64
	}{
		{budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes},
		{domainResource, "entries", maxTrackedDomains},
		{sampleResource, "entries", maxTrackedDomains * maxSamplesPerDomain},
		{verdictResource, "entries", maxVerdictRecords},
	}
	for _, registration := range registrations {
		if err := inventory.RegisterCeiling(registration.name, registration.unit, registration.limit); err != nil {
			return nil, err
		}
	}
	d.inventory = inventory
	return d, nil
}

func (d *Detector) Stats() Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Stats{
		Domains: len(d.by), DomainCapacity: d.maxDomains,
		VerdictRecords: len(d.verdicts), VerdictCapacity: d.maxVerdicts,
		Observed: d.observed, DomainAdmissionAttempts: d.domainAdmissionAttempts,
		DomainAdmissionRejected: d.domainAdmissionRejected,
		MalformedDomains:        d.malformedDomains, VerdictAdmissionRejected: d.verdictAdmissionRejected,
	}
	for _, w := range d.by {
		s.Samples += len(w.events)
	}
	s.SampleCapacity = d.maxDomains * d.maxSamples
	return s
}

// Observe records a DNS query and may return a Verdict.
func (d *Detector) Observe(e Event) *Verdict {
	if e.Domain == "" {
		return nil
	}
	if len(e.Domain) > 255 {
		d.mu.Lock()
		d.malformedDomains++
		d.mu.Unlock()
		return nil
	}
	reg := registeredDomain(e.Domain)
	if reg == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.observed++
	w, ok := d.by[reg]
	if !ok {
		d.domainAdmissionAttempts++
		if len(d.by) >= d.maxDomains {
			d.rejectDomainAdmissionLocked()
			return nil
		}
		if d.inventory != nil {
			if err := d.inventory.Acquire(map[string]uint64{
				budget.EngineEstimatedBytesResource: d.domainReservationBytes(),
				domainResource:                      1,
				sampleResource:                      uint64(d.maxSamples),
			}); err != nil {
				d.domainAdmissionRejected++
				return nil
			}
		}
		w = &window{events: make([]sample, 0, d.maxSamples)}
		d.by[reg] = w
	}
	// Trim old events outside the window.
	cutoff := e.At.Add(-d.cfg.Window)
	expired := 0
	for expired < len(w.events) && w.events[expired].at.Before(cutoff) {
		expired++
	}
	if expired > 0 {
		w.dropOldest(expired)
	}
	if len(w.events) >= d.maxSamples {
		w.dropOldest(1)
	}
	s := sample{at: e.At, labelLen: maxLabelLen(e.Domain), entropy: maxLabelEntropy(e.Domain), isTXT: e.QType == "TXT"}
	w.events = append(w.events, s)
	w.totalLabelLen += s.labelLen
	w.totalEntropySum += s.entropy
	if s.isTXT {
		w.txtCount++
	}

	if len(w.events) < d.cfg.MinQueriesPerWindow {
		return nil
	}

	avgLen := float64(w.totalLabelLen) / float64(len(w.events))
	avgEnt := w.totalEntropySum / float64(len(w.events))
	txtFrac := float64(w.txtCount) / float64(len(w.events))
	span := w.events[len(w.events)-1].at.Sub(w.events[0].at)
	// Guard against same-timestamp bursts (common in tests, also seen
	// when an event source delivers batches with identical .At). A
	// zero span used to divide to +Inf, spuriously contributing the
	// "rate" reason. Treat zero-span as rate=0 — if the burst pattern
	// itself is suspicious, the other features (entropy/label-len)
	// will catch it on their own merits.
	rate := 0.0
	if span > 0 {
		rate = float64(len(w.events)) / span.Minutes()
	}

	var reasons []string
	if rate >= 60 {
		reasons = append(reasons, "rate")
	}
	if avgLen >= d.cfg.MaxLabelLen {
		reasons = append(reasons, "label_len")
	}
	if avgEnt >= d.cfg.MaxEntropy {
		reasons = append(reasons, "entropy")
	}
	if txtFrac >= d.cfg.MaxTxtFraction {
		reasons = append(reasons, "txt")
	}
	if len(reasons) < d.cfg.MinReasonsToFire {
		return nil
	}
	if last, ok := d.verdicts[reg]; ok && e.At.Sub(last) < d.cfg.Window {
		return nil
	}
	if _, ok := d.verdicts[reg]; !ok {
		if len(d.verdicts) >= d.maxVerdicts {
			d.verdictAdmissionRejected++
		} else if d.inventory != nil {
			if err := d.inventory.Acquire(map[string]uint64{budget.EngineEstimatedBytesResource: verdictStateBytes, verdictResource: 1}); err != nil {
				d.verdictAdmissionRejected++
			} else {
				d.verdicts[reg] = e.At
			}
		} else {
			d.verdicts[reg] = e.At
		}
	} else {
		d.verdicts[reg] = e.At
	}
	return &Verdict{
		RegDomain:   reg,
		Reasons:     reasons,
		Queries:     len(w.events),
		WindowSpan:  span,
		AvgLabelLen: avgLen,
		AvgEntropy:  avgEnt,
		TxtFraction: txtFrac,
	}
}

func (w *window) dropOldest(n int) {
	if n <= 0 || n > len(w.events) {
		return
	}
	for _, old := range w.events[:n] {
		w.totalLabelLen -= old.labelLen
		w.totalEntropySum -= old.entropy
		if old.isTXT {
			w.txtCount--
		}
	}
	remaining := len(w.events) - n
	copy(w.events[:remaining], w.events[n:])
	w.events = w.events[:remaining]
}

// Sweep purges idle windows.
func (d *Detector) Sweep(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var expiredDomains uint64
	var stale []string
	for k, w := range d.by {
		if len(w.events) == 0 || now.Sub(w.events[len(w.events)-1].at) > 2*d.cfg.Window {
			stale = append(stale, k)
			expiredDomains++
		}
	}
	if len(stale) > 0 && d.inventory != nil {
		if err := d.inventory.Adjust(map[string]uint64{
			budget.EngineEstimatedBytesResource: expiredDomains * d.domainReservationBytes(),
			domainResource:                      expiredDomains,
			sampleResource:                      expiredDomains * uint64(d.maxSamples),
		}, nil); err != nil {
			return
		}
	}
	for _, k := range stale {
		delete(d.by, k)
	}
	var expiredVerdicts uint64
	var staleVerdicts []string
	for k, t := range d.verdicts {
		if now.Sub(t) > 24*time.Hour {
			staleVerdicts = append(staleVerdicts, k)
			expiredVerdicts++
		}
	}
	if expiredVerdicts > 0 && d.inventory != nil {
		if err := d.inventory.Adjust(map[string]uint64{budget.EngineEstimatedBytesResource: expiredVerdicts * verdictStateBytes, verdictResource: expiredVerdicts}, nil); err != nil {
			return
		}
	}
	for _, k := range staleVerdicts {
		delete(d.verdicts, k)
	}
}

func (d *Detector) rejectDomainAdmissionLocked() {
	d.domainAdmissionRejected++
	if d.inventory != nil {
		// At the detector's hard cap the registered domain budget is also
		// exhausted, so this failed reservation makes the shared health fault
		// explicit without retaining the rejected key.
		_ = d.inventory.Acquire(map[string]uint64{
			budget.EngineEstimatedBytesResource: d.domainReservationBytes(),
			domainResource:                      1,
			sampleResource:                      uint64(d.maxSamples),
		})
	}
}

func (d *Detector) domainReservationBytes() uint64 {
	return domainStateBytes + uint64(d.maxSamples)*sampleStateBytes
}

// registeredDomain returns the eTLD+1 for a query. We use a tiny
// built-in suffix list — this is intentionally simplistic. Operators
// who need real public-suffix-list support can wrap with a richer
// resolver; for detection purposes the simple "last two labels"
// heuristic catches the vast majority of cases.
//
// Special cases: foo.co.uk → co.uk + foo? We handle a small set of
// known double-suffix TLDs.
func registeredDomain(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return ""
	}
	// Heuristic: if the last two labels are a known double-suffix,
	// take the last three. Otherwise last two.
	doubleTLDs := map[string]bool{
		"co.uk": true, "ac.uk": true, "gov.uk": true, "org.uk": true,
		"com.au": true, "net.au": true, "org.au": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.br": true, "com.cn": true, "com.hk": true,
		"co.za": true, "co.in": true,
	}
	if len(parts) >= 3 {
		tail := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if doubleTLDs[tail] {
			return parts[len(parts)-3] + "." + tail
		}
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// maxLabelLen returns the longest label in the qname (registered
// domain stripped). This focuses the metric on the dynamic part —
// payload-bearing labels — rather than the static "evil.com".
func maxLabelLen(name string) int {
	name = strings.TrimSuffix(name, ".")
	max := 0
	for _, l := range strings.Split(name, ".") {
		if len(l) > max {
			max = len(l)
		}
	}
	return max
}

// maxLabelEntropy returns the highest Shannon entropy across labels.
func maxLabelEntropy(name string) float64 {
	name = strings.TrimSuffix(name, ".")
	max := 0.0
	for _, l := range strings.Split(name, ".") {
		if len(l) < 8 {
			continue // short labels aren't meaningful
		}
		e := shannon(l)
		if e > max {
			max = e
		}
	}
	return max
}

func shannon(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
