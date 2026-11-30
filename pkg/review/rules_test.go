package review

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/tier"
)

func TestAllowedMatrix(t *testing.T) {
	owner := neutralItem()
	owner.Owner = &OwnerSpec{Kind: "egress"}
	cases := []struct {
		name   string
		it     Item
		act    Action
		mode   Mode
		reason string
		want   string // "" = allowed, else substring of the error
	}{
		{"critical accept explicit", critItem(), ActionAccept, ModeExplicit, "I know this host", "LOCKED"},
		{"critical accept with long reason", critItem(), ActionAccept, ModeExplicit, strings.Repeat("x", 400), "LOCKED"},
		{"critical accept bulk safe", critItem(), ActionAccept, ModeBulkSafe, "", "LOCKED"},
		{"critical reject", critItem(), ActionReject, ModeExplicit, "", ""},
		{"critical defer", critItem(), ActionDefer, ModeExplicit, "", ""},
		{"warn accept no reason", warnItem(), ActionAccept, ModeExplicit, "", "written per-item reason"},
		{"warn accept blank reason", warnItem(), ActionAccept, ModeExplicit, "   ", "written per-item reason"},
		{"warn accept with reason", warnItem(), ActionAccept, ModeExplicit, "vendor API, ticket 123", ""},
		{"warn bulk safe", warnItem(), ActionAccept, ModeBulkSafe, "r", "cannot be bulk"},
		{"warn bulk neutral", warnItem(), ActionAccept, ModeBulkNeutral, "r", "cannot be bulk"},
		{"warn reason too long", warnItem(), ActionAccept, ModeExplicit, strings.Repeat("x", 513), "exceeds"},
		{"warn reason control char", warnItem(), ActionAccept, ModeExplicit, "ok\x1b[31m", "control character"},
		{"warn reason newline", warnItem(), ActionAccept, ModeExplicit, "a\nb", "control character"},
		{"warn reason bidi", warnItem(), ActionAccept, ModeExplicit, "a‮b", "control character"},
		{"warn reason invalid utf8", warnItem(), ActionAccept, ModeExplicit, "a\xffb", "UTF-8"},
		{"neutral explicit", neutralItem(), ActionAccept, ModeExplicit, "", ""},
		{"neutral bulk neutral", neutralItem(), ActionAccept, ModeBulkNeutral, "", ""},
		{"neutral via safe confirmation", neutralItem(), ActionAccept, ModeBulkSafe, "", "never part of the SAFE"},
		{"safe explicit", safeItem(), ActionAccept, ModeExplicit, "", ""},
		{"safe bulk safe", safeItem(), ActionAccept, ModeBulkSafe, "", ""},
		{"safe via all-neutral", safeItem(), ActionAccept, ModeBulkNeutral, "", "is SAFE, not NEUTRAL"},
		{"owner mode on learned item", safeItem(), ActionAccept, ModeOwnerAdded, "r", "only to owner-added"},
		{"owner item needs reason when re-accepted", owner, ActionAccept, ModeExplicit, "", "needs a written reason"},
		{"owner item re-accepted with reason", owner, ActionAccept, ModeExplicit, "still needed", ""},
		{"owner item owner_added", owner, ActionAccept, ModeOwnerAdded, "needed", ""},
		{"bulk reject", safeItem(), ActionReject, ModeBulkSafe, "", "explicitly"},
		{"unknown action", safeItem(), Action("allow"), ModeExplicit, "", "unknown action"},
		{"unknown mode", safeItem(), ActionAccept, Mode("yolo"), "", "unknown decision mode"},
		{"untiered", mkItem(tier.KindEgress, "egress:1.1.1.1|1", tier.Untiered, nil), ActionAccept, ModeExplicit, "", "untiered"},
	}
	for _, c := range cases {
		err := Allowed(c.it, c.act, c.mode, c.reason)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: unexpected refusal %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: want error containing %q, got %v", c.name, c.want, err)
		}
	}
}

func TestStatusOfInvalidation(t *testing.T) {
	it := warnItem()
	d := Decision{ItemID: it.ID, Tier: it.Tier, Rubric: it.Rubric, EvidenceHash: it.EvidenceHash, Action: ActionAccept, Mode: ModeExplicit, Reason: "vendor ticket 1"}
	if st, _ := StatusOf(it, &d); st != StatusAccepted {
		t.Fatalf("status %s", st)
	}
	// tier change after the decision
	moved := it
	moved.Tier = tier.Neutral
	moved.Finish()
	if st, why := StatusOf(moved, &d); st != StatusStale || !strings.Contains(why, "WARN -> NEUTRAL") {
		t.Fatalf("tier change: %s %q", st, why)
	}
	// evidence change (a new resolved name appears) with the same tier
	ev := it
	ev.Evidence = map[string]string{"dest": "203.0.113.9:443", "names": "new.example.net"}
	ev.Finish()
	if st, why := StatusOf(ev, &d); st != StatusStale || !strings.Contains(why, "evidence") {
		t.Fatalf("evidence change: %s %q", st, why)
	}
	// rubric change
	rb := it
	rb.Rubric = "l3.v9"
	rb.Finish()
	if st, why := StatusOf(rb, &d); st != StatusStale || !strings.Contains(why, "rubric") {
		t.Fatalf("rubric change: %s %q", st, why)
	}
	// a stored decision that violates the rules (rewritten log) is not accepted
	bad := d
	bad.Reason = ""
	if st, why := StatusOf(it, &bad); st != StatusStale || !strings.Contains(why, "violates") {
		t.Fatalf("violating decision: %s %q", st, why)
	}
	// CRITICAL is always locked, even with a (forged) accept
	c := critItem()
	forged := Decision{ItemID: c.ID, Tier: c.Tier, Rubric: c.Rubric, EvidenceHash: c.EvidenceHash, Action: ActionAccept, Mode: ModeExplicit}
	if st, _ := StatusOf(c, &forged); st != StatusLocked {
		t.Fatalf("critical %s", st)
	}
}

func TestEvidenceHashIgnoresVolatileCounters(t *testing.T) {
	a := mkItem(tier.KindEgress, "egress:1.2.3.4|443", tier.Neutral, map[string]string{"dest": "1.2.3.4:443", "names": "b.example,a.example", "bytes_out": "10", "connects": "3", "windows": "4", "active_days": "5", "signals": "beacon=2"},
		tier.Reason{Signal: "dga_high", Value: "0.71", Effect: tier.EffectWarn})
	b := mkItem(tier.KindEgress, "egress:1.2.3.4|443", tier.Neutral, map[string]string{"dest": "1.2.3.4:443", "names": "a.example,b.example", "bytes_out": "99999", "connects": "300", "windows": "40", "active_days": "9", "signals": "beacon=77"},
		tier.Reason{Signal: "dga_high", Value: "0.93", Effect: tier.EffectWarn})
	if a.EvidenceHash != b.EvidenceHash {
		t.Fatal("counters/score values must not change the evidence hash")
	}
	c := mkItem(tier.KindEgress, "egress:1.2.3.4|443", tier.Neutral, map[string]string{"dest": "1.2.3.4:443", "names": "a.example,b.example", "signals": "beacon=2,tls_no_sni=1"},
		tier.Reason{Signal: "dga_high", Value: "0.71", Effect: tier.EffectWarn})
	if c.EvidenceHash == a.EvidenceHash {
		t.Fatal("a new signal flag must change the evidence hash")
	}
	if a.ID != ItemID(tier.KindEgress, "egress:1.2.3.4|443") || len(a.ID) != 16 {
		t.Fatalf("id %q", a.ID)
	}
}

func TestCleanTextAndESC(t *testing.T) {
	got := CleanText("evil\x1b[2J\x1b]0;pwn\x07.example‮", 0)
	if strings.ContainsAny(got, "\x1b\x07") || strings.Contains(got, "‮") || !strings.HasSuffix(got, ".example?") {
		t.Fatalf("cleaned %q", got)
	}
	if got := CleanText(strings.Repeat("é", 400), 100); len(got) > 100 || got == "" {
		t.Fatalf("len %d", len(got))
	}
	it := mkItem(tier.KindEgress, "egress:1.1.1.1|443", tier.Neutral, map[string]string{"names": "a\x1b[31m.example"}, tier.Reason{Signal: "x\x1b", Value: "v\x00", Effect: "info"})
	if strings.ContainsAny(it.Evidence["names"]+it.Reasons[0].Signal+it.Reasons[0].Value, "\x1b\x00") {
		t.Fatalf("not sanitised: %+v", it)
	}
}

func TestCheckBlockers(t *testing.T) {
	decide := func(it Item, a Action, m Mode, r string) Decision {
		return Decision{ItemID: it.ID, Tier: it.Tier, Rubric: it.Rubric, EvidenceHash: it.EvidenceHash, Action: a, Mode: m, Reason: r}
	}
	s1, n1, w1 := safeItem(), neutralItem(), warnItem()
	okDec := map[string]Decision{s1.ID: decide(s1, ActionAccept, ModeBulkSafe, ""), n1.ID: decide(n1, ActionAccept, ModeExplicit, ""), w1.ID: decide(w1, ActionReject, ModeExplicit, "")}
	good := func() CheckInput {
		dec := map[string]Decision{}
		for k, v := range okDec {
			dec[k] = v
		}
		return CheckInput{Snap: mkSnap(s1, n1, w1), Decision: dec, StartRubric: "l3.v3", DecisionLog: LogHead{OK: true}}
	}
	if r := Check(good()); len(r.Blockers) != 0 {
		t.Fatalf("clean review blocked: %+v", r.Blockers)
	}
	codes := func(in CheckInput) string {
		var cs []string
		for _, b := range Check(in).Blockers {
			cs = append(cs, b.Code)
		}
		return strings.Join(cs, ",")
	}
	// readiness
	in := good()
	in.Snap.Readiness = Readiness{Blockers: []string{"learning duration 3.00 days < 7 required"}}
	if c := codes(in); !strings.Contains(c, "readiness") {
		t.Fatalf("readiness: %s", c)
	}
	in = good()
	in.Snap.Readiness.Ready = false
	if c := codes(in); c != "readiness" {
		t.Fatalf("not ready without detail: %s", c)
	}
	// open incident
	in = good()
	in.Snap.Readiness.OpenIncidents = []string{"INC-1"}
	if c := codes(in); c != "open_incident" {
		t.Fatalf("incident: %s", c)
	}
	// item log + decision log failures
	in = good()
	in.Snap.ItemLog = LogHead{Err: "head missing"}
	in.DecisionLog = LogHead{Err: "hash mismatch"}
	if c := codes(in); c != "item_log,decision_log" {
		t.Fatalf("logs: %s", c)
	}
	// undecided
	in = good()
	delete(in.Decision, n1.ID)
	if r := Check(in); len(r.Blockers) != 1 || r.Blockers[0].Code != "undecided" || r.Blockers[0].Items[0] != n1.ID {
		t.Fatalf("undecided: %+v", r.Blockers)
	}
	// stale: tier changed after decision; counted
	in = good()
	moved := warnItem()
	moved.Tier = tier.Critical
	moved.Finish()
	in.Snap = mkSnap(s1, n1, moved)
	r := Check(in)
	if c := codes(in); c != "critical" || r.Stale != 0 {
		t.Fatalf("now-critical item: %s", c)
	}
	n2 := neutralItem()
	n2.Reasons = append(n2.Reasons, tier.Reason{Signal: "nrd", Effect: tier.EffectWarn})
	n2.Finish()
	in.Snap = mkSnap(s1, n2, w1)
	if r := Check(in); r.Stale != 1 || codes(in) != "stale" {
		t.Fatalf("stale: %s %d", codes(in), r.Stale)
	}
	// deferred blocks unless allowed
	in = good()
	in.Decision[n1.ID] = decide(n1, ActionDefer, ModeExplicit, "")
	if c := codes(in); c != "deferred" {
		t.Fatalf("deferred: %s", c)
	}
	in.AllowDeferred = true
	if c := codes(in); c != "" {
		t.Fatalf("allow-deferred: %s", c)
	}
	// CRITICAL present blocks even when rejected, and lists the item
	in = good()
	c1 := critItem()
	in.Snap = mkSnap(s1, n1, w1, c1)
	in.Decision[c1.ID] = decide(c1, ActionReject, ModeExplicit, "")
	r = Check(in)
	if len(r.Blockers) != 1 || r.Blockers[0].Code != "critical" || r.Blockers[0].Items[0] != c1.ID {
		t.Fatalf("critical: %+v", r.Blockers)
	}
	// a forged accept of a CRITICAL item never unblocks
	in.Decision[c1.ID] = decide(c1, ActionAccept, ModeExplicit, "")
	if c := codes(in); c != "critical" {
		t.Fatalf("forged critical accept: %s", c)
	}
	// forged WARN accept without a reason is stale (rules re-checked)
	in = good()
	in.Decision[w1.ID] = decide(w1, ActionAccept, ModeExplicit, "")
	if c := codes(in); c != "stale" {
		t.Fatalf("forged warn accept: %s", c)
	}
	// rubric changed since start; history errors; truncated dossier; capacity
	in = good()
	in.StartRubric = "l3.v2"
	in.Snap.HistoryErrors = []string{"2026-11-28.jsonl: bad"}
	in.Snap.Truncated = map[string]uint64{"outbound": 3}
	if c := codes(in); c != "history,truncated,rubric_changed" {
		t.Fatalf("misc: %s", c)
	}
}
