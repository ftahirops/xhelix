//go:build domainrep_live

// Live sanity check of the resolver oracles against the vendors'
// official TEST domains only. Not run by default (needs network):
//
//	go test -tags domainrep_live -run TestLiveOracles -v ./pkg/domainrep/
package domainrep

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

func TestLiveOracles(t *testing.T) {
	set := buildOracles(OracleConfig{Enabled: true, Quad9: true, Cloudflare: true, Timeout: 8 * time.Second}, slog.Default(), time.Now)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	set.selfTest(ctx)
	for _, st := range set.status() {
		t.Logf("self-test %s: %s (%s)", st.Name, st.State, st.SelfTestDetail)
		if st.State != OracleOK {
			t.Errorf("%s self-test failed", st.Name)
		}
	}
	for _, s := range set.states {
		for _, n := range []string{"isitblocked.org", "malware.testcategory.com", "phishing.testcategory.com", "example.com"} {
			r := set.query(ctx, s, n)
			t.Logf("%-10s %-28s blocked=%v sig=%q err=%q", s.o.id(), n, r.Blocked, r.Signature, r.Error)
		}
	}
}
