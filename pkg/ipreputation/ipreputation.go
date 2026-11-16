// Package ipreputation is an OPTIONAL, default-OFF external IP-reputation
// client (VirusTotal / AbuseIPDB). It exists so an operator can enrich
// egress destinations with third-party reputation — at the explicit cost
// of sending destination IPs to that third party.
//
// SAFETY CONTRACT: when the checker is disabled (the default), Check makes
// ZERO network calls and returns (Verdict{}, false) immediately. This is
// asserted by a test. xhelix stays offline-first unless an operator opts in.
//
// A valid provider observation is enrichment, never proof of benign behavior,
// source freshness, or authority to block. VT Score counts malicious engines;
// AbuseIPDB Score preserves its 0–100 abuse-confidence value. Callers must apply
// an explicit action policy rather than compare these unlike scores directly.
// Responses are bounded and matched to the queried IP. No cache, retry worker or
// daemon integration is supplied by this package.
//
// Provider schema references:
// https://docs.virustotal.com/reference/ip-object
// https://docs.abuseipdb.com/#check-endpoint
package ipreputation

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// Verdict is the reputation result for an IP.
type Verdict struct {
	Suspicious bool   // VirusTotal reported suspicious engines; separate from malicious
	Listed     bool   // true if the provider flags the IP as malicious/abusive
	Score      int    // VT malicious-engine count or AbuseIPDB abuse confidence (0–100)
	Source     string // provider name that produced the verdict
}

// Doer is the minimal HTTP interface (http.Client satisfies it). Injectable
// for tests so the off-path can be proven to make no call.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Checker performs optional reputation lookups. The zero value is a safe,
// disabled checker.
type Checker struct {
	enabled  bool
	provider string
	apiKey   string
	http     Doer
	calls    atomic.Uint64 // external requests actually issued
}

// New builds a checker. When enabled is false, no Doer is needed and Check
// never calls out. provider is "virustotal" or "abuseipdb".
func New(enabled bool, provider, apiKey string, doer Doer) *Checker {
	if doer == nil {
		doer = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &Checker{enabled: enabled, provider: provider, apiKey: apiKey, http: doer}
}

// Enabled reports whether external lookups are turned on.
func (c *Checker) Enabled() bool { return c != nil && c.enabled }

// Calls returns the number of external requests issued (0 while disabled).
func (c *Checker) Calls() uint64 {
	if c == nil {
		return 0
	}
	return c.calls.Load()
}

// Check returns the reputation verdict for ip. When the checker is disabled
// (the default), it returns (Verdict{}, false) and makes NO network call.
func (c *Checker) Check(ip net.IP) (Verdict, bool) {
	return c.CheckContext(context.Background(), ip)
}

// CheckContext returns ok only for a structurally valid provider observation
// bound to the requested IP. ok=true with Listed=false is no reported malicious
// signal, never proof of benignity or source freshness. Failures remain unknown.
// Doer implementations must respect the request context, as http.Client does.
func (c *Checker) CheckContext(parent context.Context, ip net.IP) (Verdict, bool) {
	if c == nil || !c.enabled || parent == nil || strings.TrimSpace(c.apiKey) == "" || strings.ContainsAny(c.apiKey, "\r\n") {
		return Verdict{}, false
	}
	address, valid := netip.AddrFromSlice(ip)
	if !valid {
		return Verdict{}, false
	}
	address = address.Unmap()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return Verdict{}, false
	}
	req, err := c.buildRequest(net.IP(address.AsSlice()))
	if err != nil {
		return Verdict{}, false
	}
	req = req.WithContext(ctx)
	c.calls.Add(1)
	resp, err := c.http.Do(req)
	if err != nil || resp == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return Verdict{}, false
	}
	if resp.Body == nil {
		return Verdict{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxResponseBytes {
		return Verdict{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes || ctx.Err() != nil || validateJSON(raw) != nil {
		return Verdict{}, false
	}
	var verdict Verdict
	var ok bool
	switch c.provider {
	case "virustotal":
		verdict, ok = parseVirusTotal(raw, address)
	case "abuseipdb":
		verdict, ok = parseAbuseIPDB(raw, address)
	}
	if ctx.Err() != nil {
		return Verdict{}, false
	}
	return verdict, ok
}

func (c *Checker) buildRequest(ip net.IP) (*http.Request, error) {
	switch c.provider {
	case "virustotal":
		r, err := http.NewRequest(http.MethodGet, "https://www.virustotal.com/api/v3/ip_addresses/"+ip.String(), nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("x-apikey", c.apiKey)
		r.Header.Set("Accept", "application/json")
		return r, nil
	case "abuseipdb":
		r, err := http.NewRequest(http.MethodGet, "https://api.abuseipdb.com/api/v2/check?"+url.Values{"ipAddress": {ip.String()}, "maxAgeInDays": {"30"}}.Encode(), nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("Key", c.apiKey)
		r.Header.Set("Accept", "application/json")
		return r, nil
	default:
		return nil, fmt.Errorf("unknown reputation provider %q", c.provider)
	}
}
