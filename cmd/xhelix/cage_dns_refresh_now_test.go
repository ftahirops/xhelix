package main

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

type nowLookup struct{}

func (nowLookup) LookupAddrs(context.Context, string) ([]netip.Addr, time.Duration, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, time.Minute, nil
}

type nowUpdater struct {
	mu   sync.Mutex
	sets [][]egressguard.Endpoint
}

func (u *nowUpdater) ReplaceAllows(_ string, eps []egressguard.Endpoint) error {
	u.mu.Lock()
	u.sets = append(u.sets, eps)
	u.mu.Unlock()
	return nil
}

// Arming must resolve the new cage's names at once (refreshCageDNSNow), not at
// the next ticker run; with refresh off it must do nothing.
func TestRefreshCageDNSNowAppliesNamesImmediately(t *testing.T) {
	cageDNSRefresher.Store(nil)
	refreshCageDNSNow() // off: must not panic

	up := &nowUpdater{}
	ref, err := cagedns.NewRefresher(cagedns.RefresherOptions{
		Resolver: cagedns.NewResolver(cagedns.ResolverOptions{Lookup: nowLookup{}}),
		Updater:  up,
		Policy: func(string) (cagedns.Allowed, error) {
			return cagedns.Allowed{Names: []cagedns.Name{{Host: "example.test", Port: 443, Proto: "tcp"}}}, nil
		},
		Armed: func() []string { return []string{"app4"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	cageDNSRefresher.Store(ref)
	t.Cleanup(func() { cageDNSRefresher.Store(nil) })
	refreshCageDNSNow()
	up.mu.Lock()
	defer up.mu.Unlock()
	if len(up.sets) != 1 || len(up.sets[0]) != 1 || up.sets[0][0].IP.String() != "93.184.216.34" {
		t.Fatalf("names were not applied immediately: %v", up.sets)
	}
}
