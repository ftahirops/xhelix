package review

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

const (
	tUnit = "web.service"
	tSHA  = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
	tMach = "machine:0123456789abcdef0123456789abcdef"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func mkItem(kind tier.Kind, key string, t tier.Tier, ev map[string]string, reasons ...tier.Reason) Item {
	it := Item{Kind: kind, Key: key, Tier: t, Rubric: "l3.v3", Reasons: reasons, Evidence: ev, FirstSeen: t0.AddDate(0, 0, -10), LastSeen: t0}
	it.Finish()
	return it
}

func readyReadiness() Readiness {
	return Readiness{Ready: true, LearningStarted: t0.AddDate(0, 0, -10), LastSeen: t0, DaysElapsed: 10, ActiveDays: 8, ObservedDays: 9, CompleteWindows: 150}
}

func mkSnap(items ...Item) Snapshot {
	return Snapshot{Unit: tUnit, SHA256: tSHA, Rubric: "l3.v3", MachineID: tMach, Now: t0, Readiness: readyReadiness(), Items: items,
		ItemLog: LogHead{OK: true, LastSeq: 42, Hash: strings.Repeat("c", 64)}}
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), tMach, LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

var (
	safeItem = func() Item {
		return mkItem(tier.KindEgress, "egress:10.0.0.5|5432", tier.Safe, map[string]string{"dest": "10.0.0.5:5432", "active_days": "9"})
	}
	neutralItem = func() Item {
		return mkItem(tier.KindEgress, "egress:93.184.216.34|443", tier.Neutral, map[string]string{"dest": "93.184.216.34:443", "names": "example.com", "active_days": "9"})
	}
	warnItem = func() Item {
		return mkItem(tier.KindEgress, "egress:203.0.113.9|443", tier.Warn, map[string]string{"dest": "203.0.113.9:443", "active_days": "6"}, tier.Reason{Signal: "tls_no_sni", Value: "3", Effect: tier.EffectWarn})
	}
	critItem = func() Item {
		return mkItem(tier.KindEgress, "egress:198.51.100.66|443", tier.Critical, map[string]string{"dest": "198.51.100.66:443"}, tier.Reason{Signal: "intel_threat_list", Value: "feodo", Effect: tier.EffectCritical})
	}
)

func decideAll(t *testing.T, s *Store, snap Snapshot) {
	t.Helper()
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: ExpectFor(snap, ScopeSafe), By: "local-root"}, t0); err != nil {
		t.Fatal(err)
	}
}

func mustStart(t *testing.T, s *Store, snap Snapshot) Meta {
	t.Helper()
	m, _, err := s.Start(snap, "local-root", t0)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
