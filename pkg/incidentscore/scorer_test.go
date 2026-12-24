package incidentscore

import (
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/chainkey"
	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestLabelKeepsSafeCharsAndBounds(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"abc-1.2_3:x", 64, "abc-1.2_3:x"},
		{"a b\n\"<script>\x00é", 64, "abscript"},
		{"abcdefgh", 3, "abc"},
		{"", 5, ""},
		{"!!!!", 10, ""},
	}
	for _, c := range cases {
		if got := Label(c.in, c.max); got != c.want {
			t.Errorf("Label(%q,%d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestCleanIPTagAndShortGen(t *testing.T) {
	if cleanIPTag("203.0.113.9") != "203.0.113.9" || cleanIPTag("2001:db8:0:0::1") != "2001:db8::1" {
		t.Error("valid IP not normalised")
	}
	for _, bad := range []string{"", "1.2.3.4; rm", "999.1.1.1", "evil.example"} {
		if cleanIPTag(bad) != "" {
			t.Errorf("cleanIPTag(%q) accepted", bad)
		}
	}
	if shortGen("12.345.6.7") != "12.345" || shortGen("12.345") != "12.345" || shortGen("12") != "" || shortGen("") != "" {
		t.Error("shortGen")
	}
}

func TestTreeHint(t *testing.T) {
	s := &Scorer{}
	if s.treeHint(5) != "" {
		t.Error("nil Ancestors must give no hint")
	}
	s.Ancestors = func(pid uint32, depth int) []model.ProcNode {
		if depth != 16 {
			t.Errorf("depth=%d", depth)
		}
		return []model.ProcNode{{PID: 50, StartNs: 1}, {PID: 7, StartNs: 99}}
	}
	if got := s.treeHint(5); got != "7.99" {
		t.Errorf("hint = %q, want topmost ancestor 7.99", got)
	}
	if s.treeHint(0) != "" {
		t.Error("pid 0 must give no hint")
	}
	s.Ancestors = func(uint32, int) []model.ProcNode { return nil }
	if s.treeHint(5) != "" {
		t.Error("no ancestors must give no hint")
	}
}

func alertWith(tags map[string]string) model.Alert {
	ev := model.NewEvent("ebpf", model.SeverityHigh)
	ev.PID = 4242
	ev.Time = time.Unix(1700000000, 0)
	for k, v := range tags {
		ev.Tags[k] = v
	}
	return model.Alert{Event: ev, RuleID: "r.test", Reason: "because"}
}

const chainHex = "0123456789abcdef0123456789abcdef"

func TestSignalForRootedRequestSanitisesContext(t *testing.T) {
	a := alertWith(map[string]string{
		"chain_id": chainHex, "root_type": "runtime_request", "phase": "request",
		"request_id": "req-1\n<b>x</b>", "ingress_conn_level": "true",
		"ingress_ip": "198.51.100.4", "ingress_port": "443",
		"kind": "net_connect", "dst_ip": "8.8.8.8", "dst_port": "53",
	})
	sig := (&Scorer{}).SignalFor(a, 30)
	if sig.KeyKind != string(chainkey.KindRequest) || sig.PID != 4242 || sig.Weight != 30 || sig.RuleID != "r.test" || sig.Reason != "because" {
		t.Fatalf("signal = %+v", sig)
	}
	if strings.ContainsAny(sig.Ctx.RequestID, "\n<>/ ") || sig.Ctx.RequestID != "req-1bxb" {
		t.Errorf("request id not sanitised: %q", sig.Ctx.RequestID)
	}
	if sig.Ctx.Ingress != "198.51.100.4:443" || sig.Ctx.RootType != "runtime_request" || sig.Ctx.Phase != "request" {
		t.Errorf("ctx = %+v", sig.Ctx)
	}
	if sig.Conn != "8.8.8.8:53" {
		t.Errorf("conn = %q", sig.Conn)
	}
	if !sig.PublicDst {
		t.Error("8.8.8.8 should be a public destination")
	}
}

func TestSignalForIngressNeedsConnLevelAndValidIP(t *testing.T) {
	base := map[string]string{"chain_id": chainHex, "root_type": "runtime_request", "phase": "request",
		"request_id": "r", "ingress_ip": "198.51.100.4"}
	if sig := (&Scorer{}).SignalFor(alertWith(base), 1); sig.Ctx.Ingress != "" {
		t.Errorf("ingress used without conn-level flag: %q", sig.Ctx.Ingress)
	}
	base["ingress_conn_level"] = "true"
	base["ingress_ip"] = "not-an-ip"
	if sig := (&Scorer{}).SignalFor(alertWith(base), 1); sig.Ctx.Ingress != "" {
		t.Errorf("invalid ingress ip accepted: %q", sig.Ctx.Ingress)
	}
}

func TestSignalForUnrootedUsesFallbackAndNoCampaign(t *testing.T) {
	a := alertWith(map[string]string{"ingress_ip": "198.51.100.4"})
	s := &Scorer{Ancestors: func(uint32, int) []model.ProcNode { return []model.ProcNode{{PID: 7, StartNs: 99}} }}
	sig := s.SignalFor(a, 5)
	if sig.KeyKind == string(chainkey.KindRequest) || sig.Linked {
		t.Errorf("unrooted event got chain kind: %+v", sig)
	}
	if sig.Campaign != "" {
		t.Errorf("fallback-keyed event joined campaign %q", sig.Campaign)
	}
	if sig.Ctx.RequestID != "" || sig.Ctx.RootType != "" {
		t.Errorf("unrooted event carries chain context: %+v", sig.Ctx)
	}
}

func TestObserveEscalatesAcrossSignals(t *testing.T) {
	eng := lineagescore.New(lineagescore.Opts{Threshold: 50})
	s := &Scorer{Eng: eng}
	var got *lineagescore.Verdict
	for i := 0; i < 4 && got == nil; i++ {
		a := alertWith(map[string]string{"chain_id": chainHex, "root_type": "runtime_request", "phase": "request", "request_id": "r1"})
		a.RuleID = "r." + string(rune('a'+i)) // distinct rules so signals are not duplicates
		a.Event.Time = a.Event.Time.Add(time.Duration(i) * time.Second)
		got, _ = s.Observe(a, 30)
	}
	if got == nil {
		t.Fatal("accumulated weight over threshold produced no chain verdict")
	}
}
