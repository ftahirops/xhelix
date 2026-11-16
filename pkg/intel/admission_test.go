package intel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNegativeAdmissionRevisionAndCIDR(t *testing.T) {
	m := NewManager(nil, "", nil)
	rev := func() uint64 {
		t.Helper()
		v, err := m.NegativeRevision()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := rev()
	m.AddStatic([]string{"203.0.113.7"})
	second := rev()
	if second <= first {
		t.Fatal("IP mutation did not advance fence")
	}
	m.AddStatic([]string{"203.0.113.7"})
	if rev() != second {
		t.Fatal("identical negative set churned fence")
	}
	hash := strings.Repeat("ab", 32)
	if _, err := m.AddApprovedSHA256([]string{hash}); err != nil {
		t.Fatal(err)
	}
	if rev() <= second {
		t.Fatal("hash mutation did not advance fence")
	}
	if err := m.CheckAdmission([]string{strings.ToUpper(hash)}, nil); err == nil {
		t.Fatal("known hash admitted")
	}
	if err := m.CheckAdmission(nil, []string{"203.0.113.7"}); err == nil {
		t.Fatal("known IP admitted")
	}
	if err := m.CheckAdmission([]string{strings.Repeat("cd", 32)}, []string{"198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct{ hashes, ips []string }{{[]string{"bad"}, nil}, {nil, []string{"hostname.invalid"}}, {make([]string, 65537), nil}} {
		if m.CheckAdmission(bad.hashes, bad.ips) == nil {
			t.Fatal("invalid admission evidence accepted")
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("2001:db8::/32\n")) }))
	defer srv.Close()
	before := rev()
	if err := m.refreshFeed(context.Background(), Feed{Name: "fixture", URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	if rev() <= before {
		t.Fatal("prefix mutation did not advance fence")
	}
	if err := m.CheckAdmission(nil, []string{"2001:db8:42::7"}); err == nil {
		t.Fatal("CIDR interior admitted")
	}
	if err := m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.NegativeRevision(); err == nil {
		t.Fatal("closed catalog qualified scan")
	}
	if err := m.CheckAdmission(nil, nil); err == nil {
		t.Fatal("closed catalog qualified admission")
	}
	var absent *Manager
	if absent.CheckAdmission(nil, nil) == nil {
		t.Fatal("missing catalog qualified admission")
	}
}
func TestNegativeRevisionExhaustionPreservesPreviousCatalog(t *testing.T) {
	m := NewManager(nil, "", nil)
	m.AddStatic([]string{"203.0.113.7"})
	m.negativeRevision = ^uint64(0)
	if _, err := m.AddApprovedSHA256([]string{strings.Repeat("ab", 32)}); err == nil {
		t.Fatal("revision overflow accepted")
	}
	if m.IsBadSHA256(strings.Repeat("ab", 32)) {
		t.Fatal("failed admission partially imported hash")
	}
	if !m.IsBad(net.ParseIP("203.0.113.7")) {
		t.Fatal("failed revision discarded previous negative")
	}
	if _, err := m.NegativeRevision(); err == nil {
		t.Fatal("overflow did not latch unavailable state")
	}
}
