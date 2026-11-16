package intel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFeedCIDRAdmissionCoversInteriorAddressesAndAtomicFailure(t *testing.T) {
	var body atomic.Value
	body.Store("203.0.113.0/24 ; feed\n2001:db8::/32\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body.Load().(string))) }))
	defer srv.Close()
	m := NewManager(nil, "", nil)
	if err := m.refreshFeed(context.Background(), Feed{Name: "fixture", URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"203.0.113.7", "2001:db8:42::7"} {
		if !m.IsBad(net.ParseIP(ip)) {
			t.Fatal("CIDR only matched its network address", ip)
		}
	}
	if m.IsBad(net.ParseIP("203.0.114.7")) || m.IsBad(net.ParseIP("2001:db9::7")) {
		t.Fatal("prefix escaped its network")
	}
	body.Store("198.51.100.7\n" + strings.Repeat("x", 70<<10))
	if err := m.refreshFeed(context.Background(), Feed{Name: "fixture", URL: srv.URL}); err == nil {
		t.Fatal("truncated/malformed feed accepted")
	}
	if m.IsBad(net.ParseIP("198.51.100.7")) {
		t.Fatal("failed feed partially imported")
	}
	if !m.IsBad(net.ParseIP("203.0.113.7")) {
		t.Fatal("failed refresh discarded previous negative evidence")
	}
}

func TestSlowFeedDoesNotHoldLookupLock(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		select {
		case <-resume:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	m := NewManager(nil, "", nil)
	m.AddStatic([]string{"203.0.113.7"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer close(resume)
	done := make(chan error, 1)
	go func() { done <- m.refreshFeed(ctx, Feed{Name: "fixture", URL: srv.URL}) }()
	<-started
	lookup := make(chan bool, 1)
	go func() { lookup <- m.IsBad(net.ParseIP("203.0.113.7")) }()
	select {
	case matched := <-lookup:
		if !matched {
			t.Fatal("existing indicator lost")
		}
	case <-time.After(time.Second):
		t.Fatal("slow feed held admission lookup lock")
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("canceled feed reported healthy refresh")
	}
}
