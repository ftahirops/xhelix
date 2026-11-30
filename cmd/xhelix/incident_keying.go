package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/incidentscore"
	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/model"
)

// P2b-H: chain-keyed incident scoring. The scorer buckets scored signals by
// chainkey.Of (dropped-file link > own chain > labelled fallbacks) instead of
// the source anchor / topmost ancestor. EVIDENCE ONLY: it emits
// verdict.incident / verdict.campaign alerts and never requests a response.

// incidentScorer wraps incidentscore.Scorer with the alert synthesis.
type incidentScorer struct {
	eng       *lineagescore.Engine
	ancestors func(pid uint32, depth int) []model.ProcNode
}

// score observes a weighted alert. It returns the chain verdict alert (nil if
// none) and the campaign verdict alert (nil if none).
func (s *incidentScorer) score(a model.Alert, w int) (chainAlert, campAlert *model.Alert) {
	if isSynthVerdict(a.RuleID) {
		return nil, nil // a synthesized verdict is never evidence for another verdict
	}
	sc := incidentscore.Scorer{Eng: s.eng, Ancestors: s.ancestors}
	cv, kv := sc.Observe(a, w)
	if cv != nil {
		chainAlert = synthVerdictAlert(a, cv)
	}
	if kv != nil {
		campAlert = synthVerdictAlert(a, kv)
	}
	return
}

const maxStepTagBytes = 3000

func stepsTag(steps []lineagescore.Step) string {
	var b strings.Builder
	for i, st := range steps {
		if i > 0 {
			b.WriteByte(';')
		}
		item := fmt.Sprintf("%s %s/%s %s(+%d) %s", st.At.UTC().Format(time.RFC3339), incidentscore.Label(st.Sensor, 32), incidentscore.Label(st.Kind, 32), incidentscore.Label(st.RuleID, 64), st.Weight, incidentscore.Label(st.PIDGen, 40))
		if b.Len()+len(item) > maxStepTagBytes {
			b.WriteString("...")
			break
		}
		b.WriteString(item)
	}
	return b.String()
}

// isSynthVerdict: the alerts this scorer itself synthesizes. They must never be
// scored again (they would feed back into chains and campaigns).
func isSynthVerdict(ruleID string) bool {
	return ruleID == "verdict.incident" || ruleID == "verdict.campaign"
}

// emitCampaign enqueues a campaign verdict through send (the bus's direct
// enqueue) and re-arms the campaign in the scorer if send refuses it, so a
// dropped campaign alert is retried by the next qualifying signal instead of
// being suppressed for the campaign window. It reports whether it was accepted.
func emitCampaign(send func(model.Alert) bool, eng *lineagescore.Engine, campAlert *model.Alert) bool {
	if campAlert == nil {
		return true
	}
	if send(*campAlert) {
		return true
	}
	eng.RearmCampaign(campAlert.Event.Tags["incident_key"])
	return false
}
