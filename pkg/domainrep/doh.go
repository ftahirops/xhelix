package domainrep

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsAnswer is the subset of a DNS response the oracles classify on.
type dnsAnswer struct {
	RCode   dnsmessage.RCode
	Addrs   []netip.Addr
	HasSOA  bool // SOA in authority section (genuine NXDOMAIN carries one)
	EDE     int  // RFC 8914 Extended DNS Error info-code, -1 if absent
	Answers int  // total answer RRs (incl. CNAME)
}

func (a dnsAnswer) resolves() bool {
	if a.RCode != dnsmessage.RCodeSuccess {
		return false
	}
	for _, ip := range a.Addrs {
		if !ip.IsUnspecified() {
			return true
		}
	}
	return false
}

func (a dnsAnswer) sinkholed() bool {
	if a.RCode != dnsmessage.RCodeSuccess || len(a.Addrs) == 0 {
		return false
	}
	for _, ip := range a.Addrs {
		if !ip.IsUnspecified() {
			return false
		}
	}
	return true
}

// dohClient speaks RFC 8484 (POST application/dns-message). Bootstrap,
// when set, is the IP:port dialled for every request regardless of what
// the system resolver says about the DoH hostname — avoids a circular
// dependency on local DNS and on a tampered resolver (on the dev box the
// system resolver returned an unreachable AAAA for dns.quad9.net).
type dohClient struct {
	url  string
	http *http.Client
}

func newDoHClient(url, bootstrap string, timeout time.Duration) *dohClient {
	d := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy:                 nil, // never route resolver queries via an env proxy
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   2,
	}
	if bootstrap != "" {
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, bootstrap)
		}
	} else {
		tr.DialContext = d.DialContext
	}
	return &dohClient{url: url, http: &http.Client{Timeout: timeout, Transport: tr}}
}

func buildQuery(name string, qtype dnsmessage.Type) ([]byte, error) {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true}) // ID 0 per RFC 8484 §4.1
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func parseAnswer(msg []byte) (dnsAnswer, error) {
	out := dnsAnswer{EDE: -1}
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return out, err
	}
	out.RCode = h.RCode
	if err := p.SkipAllQuestions(); err != nil {
		return out, err
	}
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return out, err
		}
		out.Answers++
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return out, err
			}
			out.Addrs = append(out.Addrs, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return out, err
			}
			out.Addrs = append(out.Addrs, netip.AddrFrom16(r.AAAA))
		default:
			if err := p.SkipAnswer(); err != nil {
				return out, err
			}
		}
	}
	for {
		rh, err := p.AuthorityHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return out, err
		}
		if rh.Type == dnsmessage.TypeSOA {
			out.HasSOA = true
		}
		if err := p.SkipAuthority(); err != nil {
			return out, err
		}
	}
	for {
		rh, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return out, err
		}
		if rh.Type != dnsmessage.TypeOPT {
			if err := p.SkipAdditional(); err != nil {
				return out, err
			}
			continue
		}
		opt, err := p.OPTResource()
		if err != nil {
			return out, err
		}
		for _, o := range opt.Options {
			if o.Code == 15 && len(o.Data) >= 2 { // EDE
				out.EDE = int(o.Data[0])<<8 | int(o.Data[1])
			}
		}
	}
	return out, nil
}

func (c *dohClient) query(ctx context.Context, name string, qtype dnsmessage.Type) (dnsAnswer, error) {
	q, err := buildQuery(name, qtype)
	if err != nil {
		return dnsAnswer{EDE: -1}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(q))
	if err != nil {
		return dnsAnswer{EDE: -1}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.http.Do(req)
	if err != nil {
		return dnsAnswer{EDE: -1}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return dnsAnswer{EDE: -1}, err
	}
	if resp.StatusCode != http.StatusOK {
		return dnsAnswer{EDE: -1}, fmt.Errorf("doh HTTP %d", resp.StatusCode)
	}
	return parseAnswer(body)
}
