package lineagescore

import (
	"strings"
	"testing"
	"time"
)

var cc0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func st(sec int, rule, kind, gen string) Step {
	return Step{At: cc0.Add(time.Duration(sec) * time.Second), Sensor: "s", Kind: kind, RuleID: rule, PIDGen: gen}
}
func pub(s Step) Step  { s.PublicDst = true; return s }
func sens(s Step) Step { s.Sensitive = true; return s }

func ids(cs []Combo) string {
	var o []string
	for _, c := range cs {
		o = append(o, c.ID)
	}
	return strings.Join(o, ",")
}

func TestChainCombos_Table(t *testing.T) {
	long := []Step{}
	// 60 filler steps then nothing: the combo-forming read is pushed out of the 50 cap
	long = append(long, st(0, "redzone_read_shadow", "file_open", "1.1"))
	for i := 1; i <= 55; i++ {
		long = append(long, st(i, "noise", "proc_spawn", "1.1"))
	}
	long = append(long, pub(st(100, "net.x", "net_connect", "1.1")))
	tests := []struct {
		name string
		kind string
		in   []Step
		want string
	}{
		{"a positive", "request", []Step{st(0, "redzone_read_shadow", "file_open", "1.1"), pub(st(3, "net.x", "net_connect", "2.2"))}, ComboSecretReadConnect},
		{"a sensitive file_open stamped", "session", []Step{sens(st(0, "file.x", "file_open", "1.1")), pub(st(1, "net.x", "net_connect", "1.1"))}, ComboSecretReadConnect},
		{"a wrong order", "request", []Step{pub(st(0, "net.x", "net_connect", "1.1")), st(3, "redzone_read_shadow", "file_open", "1.1")}, ""},
		{"a private dest", "request", []Step{st(0, "redzone_read_shadow", "file_open", "1.1"), st(3, "net.x", "net_connect", "1.1")}, ""},
		{"a sensitive flag on a connect is not a read", "request", []Step{sens(pub(st(0, "net.x", "net_connect", "1.1"))), pub(st(1, "net.y", "net_connect", "1.1"))}, ""},
		{"b positive same gen", "dropped_chain", []Step{st(0, "download_then_run", "proc_spawn", "1.1"), st(1, "file.w", "file_write", "1.1"), st(2, "dropped_file_exec", "proc_spawn", "9.9"), st(3, "n", "net_connect", "9.9")}, ComboDroppedExecConn},
		{"b connect by other generation", "dropped_chain", []Step{st(2, "dropped_file_exec", "proc_spawn", "9.9"), st(3, "n", "net_connect", "1.1")}, ""},
		{"b connect before exec", "request", []Step{st(0, "n", "net_connect", "9.9"), st(2, "dropped_file_exec", "proc_spawn", "9.9")}, ""},
		{"c positive any gen", "request", []Step{st(0, "web_server_spawns_shell", "proc_spawn", "1.1"), st(2, "n", "net_connect", "5.5")}, ComboWebShellConnect},
		{"c wrong order", "request", []Step{st(0, "n", "net_connect", "5.5"), st(2, "web_server_spawns_shell", "proc_spawn", "1.1")}, ""},
		{"d persistence after c", "request", []Step{st(0, "web_server_spawns_shell", "proc_spawn", "1.1"), st(2, "n", "net_connect", "5.5"), st(3, "cron_new_unit", "file_write", "5.5")}, ComboWebShellConnect + "," + ComboPersistenceAfter},
		{"d persistence before chain is not after", "request", []Step{st(0, "cron_new_unit", "file_write", "5.5"), st(1, "web_server_spawns_shell", "proc_spawn", "1.1"), st(2, "n", "net_connect", "5.5")}, ComboWebShellConnect},
		{"d persistence alone", "request", []Step{st(0, "x", "proc_spawn", "1.1"), st(1, "cron_new_unit", "file_write", "1.1")}, ""},
		{"e positive", "job", []Step{st(0, "beacon.detected", "net_connect", "1.1"), st(5, "messaging_platform_egress", "net_connect", "1.1")}, ComboBeaconMessaging},
		{"e wrong order", "job", []Step{st(0, "messaging_platform_egress", "net_connect", "1.1"), st(5, "beacon.periodic_callback", "net_connect", "1.1")}, ""},
		{"unrooted fallback_pid: none", "fallback_pid", []Step{st(0, "web_server_spawns_shell", "proc_spawn", "1.1"), st(2, "n", "net_connect", "5.5")}, ""},
		{"unrooted fallback_tree: none", "fallback_tree", []Step{st(0, "beacon.detected", "x", "1"), st(1, "messaging_platform_egress", "net_connect", "1")}, ""},
		{"coarse root: none", "root_coarse", []Step{st(0, "web_server_spawns_shell", "proc_spawn", "1.1"), st(2, "n", "net_connect", "5.5")}, ""},
		{"unkeyed: none", "unkeyed", []Step{st(0, "beacon.detected", "x", "1"), st(1, "messaging_platform_egress", "net_connect", "1")}, ""},
		{"benign negative", "request", []Step{st(0, "lolbin.suspicious", "proc_spawn", "1.1"), st(1, "net.new_endpoint", "net_connect", "1.1")}, ""},
		{"single step", "request", []Step{st(0, "web_server_spawns_shell", "proc_spawn", "1.1")}, ""},
		{"beyond 50 cap: read cut out", "request", long, ""},
	}
	for _, tc := range tests {
		got := ids(ChainCombos(tc.kind, tc.in))
		if got != tc.want {
			t.Errorf("%s: combos=%q want %q", tc.name, got, tc.want)
		}
	}
}

func TestChainCombos_EvidenceGapsAndGens(t *testing.T) {
	steps := []Step{st(0, "download_then_run", "proc_spawn", "1.1"), st(2, "f", "file_write", "1.1"), st(5, "dropped_file_exec", "proc_spawn", "9.9"), st(9, "n", "net_connect", "9.9")}
	cs := ChainCombos("request", steps)
	if len(cs) != 1 || cs[0].ID != ComboDroppedExecConn || cs[0].Confidence != "observed_order" {
		t.Fatalf("%+v", cs)
	}
	c := cs[0]
	if len(c.Evidence) != 4 || c.Evidence[0].Role != "download" || c.Evidence[3].Index != 3 {
		t.Fatalf("evidence %+v", c.Evidence)
	}
	if len(c.GapsMS) != 3 || c.GapsMS[0] != 2000 || c.GapsMS[1] != 3000 || c.GapsMS[2] != 4000 {
		t.Fatalf("gaps %v", c.GapsMS)
	}
	if len(c.PIDGens) != 2 {
		t.Fatalf("gens %v", c.PIDGens)
	}
}

func TestChainCombos_DifferentChainsDoNotCombine(t *testing.T) {
	// the read is on chain A, the connect on chain B: each chain alone has no combo
	a := []Step{st(0, "redzone_read_shadow", "file_open", "1.1")}
	b := []Step{pub(st(1, "net.x", "net_connect", "2.2"))}
	if len(ChainCombos("request", a)) != 0 || len(ChainCombos("request", b)) != 0 {
		t.Fatal("chains must not combine")
	}
}

func TestChainCombos_Cap(t *testing.T) {
	var steps []Step
	for i := 0; i < 80; i++ {
		steps = append(steps, st(i, "noise", "proc_spawn", "1.1"))
	}
	steps = append(steps, st(100, "web_server_spawns_shell", "proc_spawn", "1.1"), st(101, "n", "net_connect", "1.1"))
	cs := ChainCombos("request", steps)
	if len(cs) != 1 {
		t.Fatalf("%+v", cs)
	}
	// evidence indexes are relative to the capped (newest 50) list
	if cs[0].Evidence[0].Index != 48 || cs[0].Evidence[1].Index != 49 {
		t.Fatalf("indexes %+v", cs[0].Evidence)
	}
}

func TestPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{"203.0.113.9": true, "8.8.8.8": true, "10.0.0.1": false, "127.0.0.1": false, "192.168.1.1": false,
		"169.254.1.1": false, "100.64.0.1": false, "::1": false, "fe80::1": false, "": false, "evil.example": false, "2606:4700::1": true} {
		if PublicIP(ip) != want {
			t.Errorf("%q = %v want %v", ip, !want, want)
		}
	}
}

func TestEngineCountsCombosAndNarrative(t *testing.T) {
	e := New(Opts{Threshold: 1000, Window: time.Hour})
	sig := func(sec int, rule, kind, gen string, pubDst bool) Signal {
		return Signal{Key: "c:aa", KeyKind: "request", RuleID: rule, Weight: 10, At: cc0.Add(time.Duration(sec) * time.Second), Sensor: "s", Kind: kind, PIDGen: gen, PublicDst: pubDst}
	}
	e.Observe(sig(0, "web_server_spawns_shell", "proc_spawn", "1.1", false))
	e.Observe(sig(1, "n.a", "net_connect", "1.1", false))
	e.Observe(sig(2, "n.b", "net_connect", "1.1", false))
	if got := e.Stats().ChainCombos[ComboWebShellConnect]; got != 1 {
		t.Fatalf("counted once per state, got %d", got)
	}
	n, ok := e.Narrative("c:aa")
	if !ok || len(n.Combos) != 1 {
		t.Fatalf("%+v", n)
	}
	// fallback key never counts
	e.Observe(Signal{Key: "f:1", KeyKind: "fallback_pid", RuleID: "web_server_spawns_shell", Weight: 10, At: cc0, Kind: "proc_spawn", PIDGen: "1.1"})
	e.Observe(Signal{Key: "f:1", KeyKind: "fallback_pid", RuleID: "n.c", Weight: 10, At: cc0.Add(time.Second), Kind: "net_connect", PIDGen: "1.1"})
	if got := e.Stats().ChainCombos[ComboWebShellConnect]; got != 1 {
		t.Fatalf("fallback key counted: %d", got)
	}
}
