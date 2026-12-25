package cagepivot

import (
	"math"
	"strings"
	"time"
)

// A caged workload that is allowed to talk to a resolver can encode data in
// the names it asks for. The cage cannot see that (it is IP:port:proto); this
// can. Per workload, over a sliding window, for each registered domain:
//
//	unique subdomains   a tunnel needs a new name per chunk, ordinary use asks
//	                    for a few names over and over
//	label entropy+len   encoded payload (base32/64/hex) is long and random,
//	                    service names are short words
//	non-address types   TXT/NULL/MX-heavy lookups are how tunnels read data back
//
// A finding needs the unique-name rate AND one encoding signal. The rate
// threshold is per workload: it is raised above twice the largest plain
// (non-encoded) unique count the workload has produced, so a workload that
// legitimately sweeps many names is not reported for doing so.

// DNSQuery is one query a caged workload sent.
type DNSQuery struct {
	Workload string
	Name     string // the full queried name
	QType    string // "A", "TXT", ...
	At       time.Time
}

// TunnelConfig tunes the detector; zero values select the defaults.
type TunnelConfig struct {
	Window       time.Duration // sliding window; default 60s
	MinUnique    int           // unique subdomains of one registered domain in the window; default 40
	MinEntropy   float64       // mean Shannon entropy (bits/char) of the subdomain part; default 3.5
	MinLen       float64       // mean length of the subdomain part with MinEntropy; default 16
	LongLen      float64       // mean subdomain length that is a signal by itself; default 30
	TxtFraction  float64       // fraction of non-address queries that is a signal; default 0.5
	AlertEvery   time.Duration // one finding per workload and domain per this long; default 5m
	MaxWorkloads int           // tracked workloads; default 64
	MaxSamples   int           // samples kept per workload; default 512
}

func (c TunnelConfig) withDefaults() TunnelConfig {
	if c.Window <= 0 {
		c.Window = 60 * time.Second
	}
	if c.MinUnique <= 0 {
		c.MinUnique = 40
	}
	if c.MinEntropy <= 0 {
		c.MinEntropy = 3.5
	}
	if c.MinLen <= 0 {
		c.MinLen = 16
	}
	if c.LongLen <= 0 {
		c.LongLen = 30
	}
	if c.TxtFraction <= 0 {
		c.TxtFraction = 0.5
	}
	if c.AlertEvery <= 0 {
		c.AlertEvery = 5 * time.Minute
	}
	if c.MaxWorkloads <= 0 {
		c.MaxWorkloads = 64
	}
	if c.MaxSamples <= 0 {
		c.MaxSamples = 512
	}
	return c
}

// TunnelFinding is what Observe reports.
type TunnelFinding struct {
	Workload    string
	RegDomain   string
	Queries     int
	Unique      int
	AvgSubLen   float64
	AvgEntropy  float64
	NonAddrFrac float64
	Reasons     []string
}

type dnsSample struct {
	at       time.Time
	reg, sub string
	entropy  float64
	nonAddr  bool
}

type wlState struct {
	samples  []dnsSample
	benign   int // largest unique count seen without an encoding signal (capped, decays)
	benignAt time.Time
	alerted  map[string]time.Time
	last     time.Time
}

// Tunnel is the detector. It is single-goroutine by use (the pipeline), but
// the caller may share it; guard it with its own lock if it does.
type Tunnel struct {
	cfg TunnelConfig
	by  map[string]*wlState
}

// NewTunnel builds a detector.
func NewTunnel(cfg TunnelConfig) *Tunnel {
	return &Tunnel{cfg: cfg.withDefaults(), by: map[string]*wlState{}}
}

func (t *Tunnel) size() (workloads, samples int) {
	for _, w := range t.by {
		samples += len(w.samples)
	}
	return len(t.by), samples
}

// Observe records one query and returns a finding when this query makes its
// workload's window look like a tunnel (at most once per AlertEvery per
// workload and domain).
func (t *Tunnel) Observe(q DNSQuery) *TunnelFinding {
	reg, sub := splitName(q.Name)
	if q.Workload == "" || reg == "" {
		return nil
	}
	w := t.by[q.Workload]
	if w == nil {
		if len(t.by) >= t.cfg.MaxWorkloads {
			t.evictOldest()
		}
		w = &wlState{alerted: map[string]time.Time{}}
		t.by[q.Workload] = w
	}
	w.last = q.At
	// Slide the window, then append (dropping the oldest when full).
	cut := 0
	for cut < len(w.samples) && q.At.Sub(w.samples[cut].at) > t.cfg.Window {
		cut++
	}
	if cut > 0 {
		w.samples = append(w.samples[:0], w.samples[cut:]...)
	}
	if len(w.samples) >= t.cfg.MaxSamples {
		w.samples = append(w.samples[:0], w.samples[1:]...)
	}
	nonAddr := q.QType != "A" && q.QType != "AAAA" && q.QType != "CNAME" && q.QType != ""
	w.samples = append(w.samples, dnsSample{at: q.At, reg: reg, sub: sub, entropy: entropy(sub), nonAddr: nonAddr})
	if sub == "" {
		return nil
	}

	uniq := map[string]struct{}{}
	var n, nonAddrN int
	var sumLen, sumEnt float64
	for _, s := range w.samples {
		if s.reg != reg || s.sub == "" {
			continue
		}
		n++
		if s.nonAddr {
			nonAddrN++
		}
		if _, dup := uniq[s.sub]; dup {
			continue
		}
		uniq[s.sub] = struct{}{}
		sumLen += float64(len(s.sub))
		sumEnt += s.entropy
	}
	u := len(uniq)
	if u == 0 {
		return nil
	}
	avgLen, avgEnt := sumLen/float64(u), sumEnt/float64(u)
	nonAddrFrac := float64(nonAddrN) / float64(n)

	var enc []string
	if avgEnt >= t.cfg.MinEntropy && avgLen >= t.cfg.MinLen {
		enc = append(enc, "high_entropy_labels")
	}
	if avgLen >= t.cfg.LongLen {
		enc = append(enc, "long_labels")
	}
	if nonAddrFrac >= t.cfg.TxtFraction && n >= t.cfg.MinUnique {
		enc = append(enc, "txt_heavy")
	}
	// The workload's own normal sweep raises the bar, but only within bounds
	// the workload cannot push past: the learned count is capped at
	// MinUnique (so need <= 3*MinUnique, reachable within MaxSamples) and
	// forgotten after 10 windows, so a priming burst of plain names cannot
	// switch the detector off, only delay it.
	if w.benign > 0 && q.At.Sub(w.benignAt) > 10*t.cfg.Window {
		w.benign = 0
	}
	if len(enc) == 0 && u > w.benign {
		w.benign = u
		if w.benign > t.cfg.MinUnique {
			w.benign = t.cfg.MinUnique
		}
		w.benignAt = q.At
	}
	need := t.cfg.MinUnique + w.benign
	if max := t.cfg.MaxSamples / 2; need > max {
		need = max
	}
	if u < need || len(enc) == 0 {
		return nil
	}
	if last, ok := w.alerted[reg]; ok && q.At.Sub(last) < t.cfg.AlertEvery {
		return nil
	}
	if len(w.alerted) >= 64 {
		w.alerted = map[string]time.Time{}
	}
	w.alerted[reg] = q.At
	return &TunnelFinding{Workload: q.Workload, RegDomain: reg, Queries: n, Unique: u, AvgSubLen: avgLen, AvgEntropy: avgEnt,
		NonAddrFrac: nonAddrFrac, Reasons: append([]string{"unique_subdomain_rate"}, enc...)}
}

func (t *Tunnel) evictOldest() {
	var oldest string
	var at time.Time
	for k, w := range t.by {
		if oldest == "" || w.last.Before(at) {
			oldest, at = k, w.last
		}
	}
	delete(t.by, oldest)
}

// splitName lowercases a query name and splits it into its registered domain
// and the subdomain part (labels joined by "."). Not a public-suffix list:
// two labels, or three under a two-letter ccTLD with a generic second level.
func splitName(name string) (reg, sub string) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	labels := strings.Split(name, ".")
	if name == "" || len(labels) == 0 {
		return "", ""
	}
	keep := 2
	if n := len(labels); n >= 3 && len(labels[n-1]) == 2 {
		switch labels[n-2] {
		case "co", "com", "net", "org", "gov", "edu", "ac":
			keep = 3
		}
	}
	if keep > len(labels) {
		keep = len(labels)
	}
	return strings.Join(labels[len(labels)-keep:], "."), strings.Join(labels[:len(labels)-keep], ".")
}

func registeredDomain(name string) string { r, _ := splitName(name); return r }

// entropy is the Shannon entropy in bits per character of s, ignoring dots.
func entropy(s string) float64 {
	var cnt [256]int
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			continue
		}
		cnt[s[i]]++
		n++
	}
	if n == 0 {
		return 0
	}
	var h float64
	for _, c := range cnt {
		if c > 0 {
			p := float64(c) / float64(n)
			h -= p * math.Log2(p)
		}
	}
	return h
}
