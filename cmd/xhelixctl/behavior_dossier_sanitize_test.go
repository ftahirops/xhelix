package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
)

// Untrusted dossier strings (paths, names, shapes, reasons) must not reach
// the terminal as control sequences or forged lines.
func TestRenderDossierEscapesControlChars(t *testing.T) {
	esc := "\x1b[2J\x1b]0;owned\x07"
	c1 := "\xc2\x9b31m" // U+009B CSI (C1)
	raw := "\x9b"       // invalid UTF-8 byte that 8-bit terminals read as CSI
	nl := "x\nFAKE LINE"
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	d := &baseline.UnitDossier{
		Unit: "web" + esc + ".service", Assurance: "a" + c1, Policy: "p" + raw, HistoryErrors: []string{"e" + esc},
		Profiles: []*baseline.ProfileDossier{{
			Readiness:      baseline.ProfileReadiness{SHA256: "s" + esc, ProfileID: "id" + nl, Blockers: []string{"b" + esc}, IncompleteReasons: map[string]int{"r" + esc: 1}, ExclusionReasons: map[string]int{"x" + c1: 1}},
			ExePaths:       []string{"/usr/bin/x" + esc},
			ShaSources:     map[string]uint64{"src" + esc: 1},
			Outbound:       []*baseline.DestSummary{{IP: "1.2.3.4", Port: 443, Names: []string{"n" + esc}, SNIs: []string{"s" + raw}, NameMatch: "m" + esc, Reputation: []*baseline.ReputationNote{{Query: "q" + esc, Strength: "none", Lists: []string{"l" + esc}}}}},
			Inbound:        []*baseline.InboundSummary{{Proto: "tcp", PeerClass: "c" + esc, Bucket: "b" + esc}},
			Execs:          []*baseline.ExecSummary{{Path: "/bin/sh" + esc, SHA256: "h" + esc, ParentComms: []string{"pc" + esc}, Shapes: map[string]uint64{"shape" + esc: 1}}},
			FileAccess:     []baseline.CountSummary{{Key: "k" + esc, Count: 1}},
			SensitiveFiles: []baseline.SensitiveFileSummary{{Path: "/etc/" + esc, Class: "c" + nl}},
			DBOps:          []baseline.CountSummary{{Key: "mysql|SELECT|t" + esc, Count: 1}},
			Incomplete:     []baseline.IncompleteWindow{{Hour: now, Reasons: []string{"w" + esc}, Excluded: "ex" + esc}},
			Truncated:      map[string]uint64{"t" + esc: 1},
		}},
	}
	var out bytes.Buffer
	renderDossier(&out, d, now)
	reply := &unitAPIReply{Units: &baseline.UnitsReport{Assurance: "a" + esc, Policy: "p" + esc, HistoryErrors: []string{"h" + esc}, Units: []*baseline.UnitSummary{{Unit: "u" + esc, Profiles: []*baseline.ProfileReadiness{{SHA256: "s" + esc}}}}}}
	renderUnits(&out, reply)
	s := out.String()
	for i := 0; i < len(s); i++ {
		if b := s[i]; (b < 0x20 && b != '\n' && b != '\t') || b == 0x7f || b == 0x9b && (i == 0 || s[i-1] != 0xc2) {
			t.Fatalf("raw control byte 0x%02x at %d in output:\n%q", b, i, s)
		}
	}
	if strings.Contains(s, "\u009b") || strings.Contains(s, "\nFAKE LINE") {
		t.Fatalf("C1 control or forged line rendered:\n%q", s)
	}
	if !strings.Contains(s, `web\x1b[2J\x1b]0;owned\x07.service`) || !strings.Contains(s, `\u009b`) || !strings.Contains(s, `\x9b`) {
		t.Fatalf("escapes not visible:\n%s", s)
	}
}

func TestRenderDossierShowsProcBootstrapSource(t *testing.T) {
	d := &baseline.UnitDossier{Unit: "web.service", Profiles: []*baseline.ProfileDossier{{ExePaths: []string{"/usr/sbin/nginx"}, ShaSources: map[string]uint64{baseline.UnitShaSourceProcBootstrap: 3, "exec_bound": 1}}}}
	var out bytes.Buffer
	renderDossier(&out, d, time.Now())
	if !strings.Contains(out.String(), "digest source exec_bound:1 proc_bootstrap:3") {
		t.Fatalf("bootstrap source not shown:\n%s", out.String())
	}
}
