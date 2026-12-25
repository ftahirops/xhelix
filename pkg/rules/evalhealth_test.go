package rules

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// A rule that errors at match time (a missing map key, a bad cast) used to be
// skipped silently: the rule looked loaded and never fired. The engine must
// count the errors per rule and keep the first message.
func TestEvalErrorsAreCountedPerRule(t *testing.T) {
	var fired int
	e, err := NewEngine(func(model.Alert) { fired++ })
	if err != nil {
		t.Fatal(err)
	}
	rs := []model.Rule{
		{ID: "good", Match: `event.sensor == "x"`},
		{ID: "errors_at_match", Match: `event.tags["no_such_tag"] == "v"`},
	}
	if err := e.Load(rs); err != nil {
		t.Fatal(err)
	}
	ev := model.NewEvent("x", model.SeverityInfo)
	for i := 0; i < 5; i++ {
		e.Eval(context.Background(), ev)
	}
	h := e.Health()
	if h.Evaluations != 10 {
		t.Fatalf("evaluations=%d, want 10", h.Evaluations)
	}
	if h.Errors != 5 || len(h.Failing) != 1 {
		t.Fatalf("errors=%d failing=%+v, want 5 errors in one rule", h.Errors, h.Failing)
	}
	f := h.Failing[0]
	if f.Rule != "errors_at_match" || f.Errors != 5 || f.FirstError == "" {
		t.Fatalf("bad failing entry: %+v", f)
	}
	if fired != 5 {
		t.Fatalf("the good rule fired %d times, want 5 (an erroring rule must not stop others)", fired)
	}
}
