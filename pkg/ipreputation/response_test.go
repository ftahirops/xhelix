package ipreputation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type responseDoer func(*http.Request) (*http.Response, error)

func (f responseDoer) Do(r *http.Request) (*http.Response, error) { return f(r) }
func vtBody(ip string, malicious, suspicious, harmless, undetected, timeout int) string {
	return fmt.Sprintf(`{"data":{"id":%q,"type":"ip_address","attributes":{"last_analysis_stats":{"malicious":%d,"suspicious":%d,"harmless":%d,"undetected":%d,"timeout":%d}}}}`, ip, malicious, suspicious, harmless, undetected, timeout)
}
func abuseBody(ip string, score, reports int) string {
	return fmt.Sprintf(`{"data":{"ipAddress":%q,"abuseConfidenceScore":%d,"totalReports":%d}}`, ip, score, reports)
}
func checkResponse(t *testing.T, provider, body string, status int) (Verdict, bool) {
	t.Helper()
	c := New(true, provider, "fixture-key", responseDoer(func(r *http.Request) (*http.Response, error) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Fatal("request has no deadline")
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Fatal("missing Accept header")
		}
		if provider == "abuseipdb" && (r.URL.Query().Get("ipAddress") != "203.0.113.7" || r.URL.Query().Get("maxAgeInDays") != "30") {
			t.Fatal("incorrect IP parameters", r.URL)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	}))
	return c.Check(net.ParseIP("203.0.113.7"))
}
func TestProviderResultsRequireActualEvidenceAndBoundAddress(t *testing.T) {
	cases := []struct {
		name, provider, body      string
		listed, suspicious, known bool
		score                     int
	}{
		{"vt-malicious", "virustotal", vtBody("203.0.113.7", 2, 0, 20, 5, 0), true, false, true, 2},
		{"vt-harmless", "virustotal", vtBody("203.0.113.7", 0, 0, 20, 5, 0), false, false, true, 0},
		{"vt-suspicious", "virustotal", vtBody("203.0.113.7", 0, 2, 0, 5, 0), false, true, true, 0},
		{"vt-undetected", "virustotal", vtBody("203.0.113.7", 0, 0, 0, 5, 0), false, false, true, 0},
		{"vt-empty-analysis", "virustotal", vtBody("203.0.113.7", 0, 0, 0, 0, 0), false, false, false, 0},
		{"vt-timeouts", "virustotal", vtBody("203.0.113.7", 0, 0, 0, 0, 20), false, false, false, 0},
		{"vt-other-ip", "virustotal", vtBody("203.0.113.8", 2, 0, 0, 0, 0), false, false, false, 0},
		{"vt-negative-count", "virustotal", vtBody("203.0.113.7", -1, 0, 5, 0, 0), false, false, false, 0},
		{"vt-wrong-type", "virustotal", strings.Replace(vtBody("203.0.113.7", 2, 0, 0, 0, 0), "ip_address", "domain", 1), false, false, false, 0},
		{"vt-missing-counts", "virustotal", `{"data":{"id":"203.0.113.7","type":"ip_address","attributes":{"last_analysis_stats":{"malicious":2}}}}`, false, false, false, 0},
		{"abuse-reported", "abuseipdb", abuseBody("203.0.113.7", 90, 3), true, false, true, 90},
		{"abuse-zero", "abuseipdb", abuseBody("203.0.113.7", 0, 0), false, false, true, 0},
		{"abuse-zero-historical", "abuseipdb", abuseBody("203.0.113.7", 0, 4), false, false, true, 0},
		{"abuse-mismatch", "abuseipdb", abuseBody("203.0.113.8", 90, 3), false, false, false, 0},
		{"abuse-invalid-score", "abuseipdb", abuseBody("203.0.113.7", 101, 3), false, false, false, 0},
		{"abuse-no-reports", "abuseipdb", abuseBody("203.0.113.7", 90, 0), false, false, false, 0},
		{"abuse-negative-reports", "abuseipdb", abuseBody("203.0.113.7", 0, -1), false, false, false, 0},
		{"abuse-missing-score", "abuseipdb", `{"data":{"ipAddress":"203.0.113.7","totalReports":0}}`, false, false, false, 0},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			v, ok := checkResponse(t, tt.provider, tt.body, 200)
			if ok != tt.known || v.Listed != tt.listed || v.Suspicious != tt.suspicious || v.Score != tt.score {
				t.Fatalf("response misclassified: %+v known=%t", v, ok)
			}
		})
	}
}
func TestMalformedUnavailableAndAmbiguousResponsesStayUnknown(t *testing.T) {
	valid := abuseBody("203.0.113.7", 90, 3)
	for _, body := range []string{"", `{}`, `null`, `{"data":null}`, `{"errors":[{"detail":"rate limit"}]}`, valid + valid, strings.Replace(valid, `"abuseConfidenceScore":90`, `"abuseConfidenceScore":90,"ABUSECONFIDENCESCORE":0`, 1), strings.Replace(valid, `"abuseConfidenceScore":90`, `"abuseConfidenceScore":90,"abuseConfidenceScore":0`, 1), strings.Repeat("[", 40) + strings.Repeat("]", 40), strings.Repeat(" ", maxResponseBytes+1), string([]byte{0xff})} {
		v, ok := checkResponse(t, "abuseipdb", body, 200)
		if ok || v.Listed {
			t.Fatalf("malformed response qualified: len=%d %+v", len(body), v)
		}
	}
	for _, status := range []int{204, 301, 401, 403, 404, 429, 500} {
		v, ok := checkResponse(t, "abuseipdb", valid, status)
		if ok || v.Listed {
			t.Fatal("non-success verdict admitted", status)
		}
	}
}
func TestDisabledUnconfiguredInvalidAndCanceledMakeNoCall(t *testing.T) {
	for _, key := range []string{"", " ", "invalid\r\nheader"} {
		d := &countingDoer{}
		c := New(true, "abuseipdb", key, d)
		if _, ok := c.Check(net.ParseIP("203.0.113.7")); ok || d.calls != 0 {
			t.Fatal("unconfigured key sent external query")
		}
	}
	d := &countingDoer{}
	c := New(true, "abuseipdb", "key", d)
	if _, ok := c.Check(net.IP{1, 2, 3}); ok || d.calls != 0 {
		t.Fatal("invalid IP made call")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := c.CheckContext(ctx, net.ParseIP("203.0.113.7")); ok || d.calls != 0 {
		t.Fatal("canceled request made call")
	}
	c = New(true, "unknown", "key", d)
	if _, ok := c.Check(net.ParseIP("203.0.113.7")); ok || d.calls != 0 {
		t.Fatal("unknown provider made call")
	}
	var zero Checker
	if _, ok := zero.Check(net.ParseIP("203.0.113.7")); ok {
		t.Fatal("zero checker qualified")
	}
}

type closeBody struct {
	io.Reader
	closed bool
}

func (b *closeBody) Close() error { b.closed = true; return nil }
func TestBodiesCloseOnFailuresAndCanceledChecks(t *testing.T) {
	for _, mode := range []string{"error", "oversize", "status", "valid", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			b := &closeBody{Reader: strings.NewReader(abuseBody("203.0.113.7", 90, 3))}
			c := New(true, "abuseipdb", "key", responseDoer(func(r *http.Request) (*http.Response, error) {
				resp := &http.Response{StatusCode: 200, Body: b}
				switch mode {
				case "error":
					return resp, errors.New("network failed")
				case "oversize":
					resp.ContentLength = maxResponseBytes + 1
				case "status":
					resp.StatusCode = 429
				case "cancel":
					cancel()
				}
				return resp, nil
			}))
			_, ok := c.CheckContext(ctx, net.ParseIP("203.0.113.7"))
			if ok != (mode == "valid") || !b.closed {
				t.Fatal("response/cancellation handling invalid", ok, b.closed)
			}
		})
	}
}
func TestIPv6AndMappedIPBinding(t *testing.T) {
	for _, provider := range []string{"virustotal", "abuseipdb"} {
		for _, address := range []string{"2001:db8::7", "::ffff:203.0.113.7"} {
			t.Run(provider+address, func(t *testing.T) {
				c := New(true, provider, "key", responseDoer(func(r *http.Request) (*http.Response, error) {
					body := vtBody(address, 1, 0, 0, 0, 0)
					if provider == "abuseipdb" {
						body = abuseBody(address, 90, 3)
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
				}))
				if v, ok := c.Check(net.ParseIP(address)); !ok || !v.Listed {
					t.Fatal("canonical IP binding failed", v, ok)
				}
			})
		}
	}
}
func TestConcurrentChecks(t *testing.T) {
	c := New(true, "abuseipdb", "key", responseDoer(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(abuseBody("203.0.113.7", 0, 0)))}, nil
	}))
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, ok := c.Check(net.ParseIP("203.0.113.7"))
			if !ok || v.Listed {
				t.Error("concurrent valid no-listing misclassified")
			}
		}()
	}
	wg.Wait()
	if c.Calls() != 32 {
		t.Fatal("call accounting lost")
	}
}
