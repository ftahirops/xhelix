//go:build linux

package intel

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStaticSourceValidityAndRollback(t *testing.T) {
	m := NewManager(nil, "", nil)
	wall, boot := sourceClock(m)
	path := filepath.Join(t.TempDir(), "iocs.yaml")
	req := []SourceRequirement{{Name: "static:operator", MaxAge: time.Hour}}
	load := func(body string) StaticIndicators {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		d, err := LoadStaticIndicators(path)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	v1 := load("version: 1\nips: [203.0.113.7]\n")
	if _, _, err := m.ImportStaticIndicators("static:operator", v1); err != nil {
		t.Fatal(err)
	}
	if !m.IsBad(net.ParseIP("203.0.113.7")) || m.AdmissionEvidence(req).Ready {
		t.Fatal("v1 confused negative evidence with qualified freshness")
	}
	makeV2 := func(revision int, ip string) StaticIndicators {
		return load(fmt.Sprintf("version: 2\nrevision: %d\nreviewed_at: %s\nexpires_at: %s\nips: [%s]\n", revision, wall.Format(time.RFC3339), wall.Add(30*time.Minute).Format(time.RFC3339), ip))
	}
	doc := makeV2(2, "203.0.113.7")
	if _, _, err := m.ImportStaticIndicators("static:operator", doc); err != nil {
		t.Fatal(err)
	}
	if !m.AdmissionEvidence(req).Ready {
		t.Fatal("v2 qualified policy rejected")
	}
	changed := doc
	changed.IPs = append([]string(nil), doc.IPs...)
	changed.IPs[0] = "198.51.100.7"
	if _, _, err := m.ImportStaticIndicators("static:operator", changed); err == nil {
		t.Fatal("mutated loader snapshot accepted")
	}
	if m.IsBad(net.ParseIP("198.51.100.7")) || m.AdmissionEvidence(req).Ready {
		t.Fatal("failed import changed map or remained healthy")
	}
	if _, _, err := m.ImportStaticIndicators("static:operator", doc); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []StaticIndicators{makeV2(1, "203.0.113.7"), makeV2(2, "198.51.100.7"), v1} {
		if _, _, err := m.ImportStaticIndicators("static:operator", bad); err == nil {
			t.Fatal("rollback/conflict accepted")
		}
	}
	if m.IsBad(net.ParseIP("198.51.100.7")) {
		t.Fatal("conflict partially imported")
	}
	*wall = wall.Add(30 * time.Minute)
	*boot += uint64(30 * time.Minute)
	if _, _, err := m.ImportStaticIndicators("static:operator", doc); err != nil {
		t.Fatal(err)
	}
	if m.AdmissionEvidence(req).Ready {
		t.Fatal("reimport renewed expired reviewed policy")
	}
}
