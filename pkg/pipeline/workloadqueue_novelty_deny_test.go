package pipeline

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// A denied egress key carries a transport suffix (ip|port|tcp|udp|unknown).
// It must still remove the matching allow entry from the novelty set so the
// denied behaviour is stored, not skipped as known. A concrete denial of one
// transport leaves the other transport's entry alone.
func TestNoveltyDeniedEgressKeyWithTransport(t *testing.T) {
	cases := []struct {
		key      string
		wantSkip bool
	}{
		{"egress:10.0.0.5|443|tcp", false},
		{"egress:10.0.0.5|443|unknown", false},
		{"egress:10.0.0.5|443", false},
		{"egress:10.0.0.5|0443|tcp", false},
		{"egress:10.0.0.5|443|udp", true}, // a udp rejection does not deny tcp
		{"egress:10.0.0.6|443|tcp", true}, // other ip
	}
	for _, c := range cases {
		p := nvPolicy(t)
		p.NotAllowed = []cagepolicy.Denied{{Key: c.key, Marker: cagepolicy.MarkerExplicitDeny}}
		p.Hash = p.ComputeHash()
		f, _ := nvFilter(t, 0)
		if err := f.SetPolicy("web", p); err != nil {
			t.Fatal(err)
		}
		f.Skip(withWL(nvConnect(), "web"), 0) // first sight
		if got := f.Skip(withWL(nvConnect(), "web"), 0); got != c.wantSkip {
			t.Errorf("denied %q: skipped=%v want %v", c.key, got, c.wantSkip)
		}
	}
}

func TestDeniedIDParsesEgressForms(t *testing.T) {
	for key, want := range map[string]string{
		"egress:10.0.0.5|443":             "egress|10.0.0.5|443|",
		"egress:10.0.0.5|0443|udp":        "egress|10.0.0.5|443|udp",
		"egress:2001:db8::1|443|unknown":  "egress|2001:db8::1|443|unknown",
		"egress:name:api.example.com|443": "egress:name:api.example.com|443",
	} {
		if got := deniedID(key); got != want {
			t.Errorf("deniedID(%q)=%q want %q", key, got, want)
		}
	}
}
