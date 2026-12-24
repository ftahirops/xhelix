package rules

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// Found 2026-12-24 (DENY agent, confirmed here): the CEL environment has no
// int(string) overload, so `int(event.tags["x"])` errors at match time and the rule
// can NEVER fire. Three shipped rules used it, including a high-severity webshell
// rule. They must be written int(string(event.tags["x"])).
func TestRulesThatParseNumericTagsActuallyFire(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]int{}
	eng, err := NewEngine(func(a model.Alert) { fired[a.RuleID]++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatal(err)
	}
	ev := model.NewEvent("fim.scanner", model.SeverityWarn)
	ev.Tags["webshell_match"], ev.Tags["score"] = "true", "9"
	eng.Eval(context.Background(), ev)

	ev = model.NewEvent("fim", model.SeverityWarn)
	ev.Tags["cron_suspicion"] = "80"
	eng.Eval(context.Background(), ev)

	ev = model.NewEvent("ebpf.net", model.SeverityWarn)
	ev.Tags["kind"], ev.Tags["flow_out_bytes_window"] = "net_connect", "99999999"
	eng.Eval(context.Background(), ev)

	for _, id := range []string{"webshell_heuristic", "cron_malware_shape", "high_volume_outbound_burst"} {
		if fired[id] != 1 {
			t.Errorf("rule %s did not fire (fired=%d): its numeric-tag comparison cannot be evaluated", id, fired[id])
		}
	}
	// and below-threshold values must NOT fire them
	fired = map[string]int{}
	ev = model.NewEvent("fim.scanner", model.SeverityWarn)
	ev.Tags["webshell_match"], ev.Tags["score"] = "true", "2"
	eng.Eval(context.Background(), ev)
	if fired["webshell_heuristic"] != 0 {
		t.Errorf("webshell_heuristic fired below its threshold")
	}
}

// No rule may use the unevaluable bare int() on a tag.
func TestNoRuleUsesBareIntOfAStringTag(t *testing.T) {
	bare := regexp.MustCompile(`int\(\s*(event|parent)\.tags`)
	files, _ := filepath.Glob("../../ruleset/*/*.yaml")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			if bare.MatchString(l) {
				t.Errorf("%s:%d uses bare int() on a string tag (never matches); use int(string(...)): %s", f, i+1, strings.TrimSpace(l))
			}
		}
	}
}
