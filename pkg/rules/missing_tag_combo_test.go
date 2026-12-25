package rules

import (
	"math/rand"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

var (
	tagKeyRe    = regexp.MustCompile(`tags\["([^"]+)"\]|tags\.([A-Za-z_][A-Za-z0-9_]*)`)
	tagStrLitRe = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	sensorRe    = regexp.MustCompile(`sensor\s*==\s*"([^"]+)"`)
	sensorInR   = regexp.MustCompile(`sensor\s+in\s+\[([^\]]*)\]`)
)

// ruleShape pulls the tag keys, string literals and sensors out of a match expr.
func ruleShape(match string) (keys, lits, sensors []string) {
	seenK, seenL, seenS := map[string]bool{}, map[string]bool{}, map[string]bool{"": true}
	sensors = []string{""}
	for _, m := range tagKeyRe.FindAllStringSubmatch(match, -1) {
		k := m[1] + m[2]
		if !seenK[k] {
			seenK[k] = true
			keys = append(keys, k)
		}
	}
	for _, m := range tagStrLitRe.FindAllStringSubmatch(match, -1) {
		if !seenL[m[1]] {
			seenL[m[1]] = true
			lits = append(lits, m[1])
		}
	}
	for _, m := range sensorRe.FindAllStringSubmatch(match, -1) {
		if !seenS[m[1]] {
			seenS[m[1]] = true
			sensors = append(sensors, m[1])
		}
	}
	for _, m := range sensorInR.FindAllStringSubmatch(match, -1) {
		for _, l := range tagStrLitRe.FindAllStringSubmatch(m[1], -1) {
			if !seenS[l[1]] {
				seenS[l[1]] = true
				sensors = append(sensors, l[1])
			}
		}
	}
	for _, v := range []string{"true", "false", "", "1"} {
		if !seenL[v] {
			lits = append(lits, v)
		}
	}
	sort.Strings(keys)
	return
}

// Drives every rule with every combination of present/absent tags (exhaustive for
// small key sets, seeded sampling for large ones), values drawn from the rule's own
// string literals, and fails on any "no such key" error. Other error classes are
// not reported here.
func TestShippedRulesNoSuchKeyAnyTagCombination(t *testing.T) {
	eng := loadShipped(t)
	rng := rand.New(rand.NewSource(1))
	bad := map[string]string{}
	for _, c := range eng.compiled {
		keys, lits, sensors := ruleShape(c.rule.Match)
		n := len(keys)
		var masks []uint32
		if n <= 11 {
			for m := uint32(0); m < 1<<uint(n); m++ {
				masks = append(masks, m)
			}
		} else {
			for i := 0; i < 4000; i++ {
				masks = append(masks, rng.Uint32())
			}
			for i := 0; i < n && i < 32; i++ {
				masks = append(masks, ^uint32(0)&^(1<<uint(i)))
			}
		}
		for _, sensor := range sensors {
			for rot := 0; rot < 8; rot++ {
				for _, m := range masks {
					ev := model.NewEvent(sensor, model.SeverityWarn)
					for i, k := range keys {
						if m&(1<<uint(i%32)) != 0 {
							ev.Tags[k] = lits[(i+rot*3)%len(lits)]
						}
					}
					_, _, err := c.program.Eval(buildVars(ev, nil))
					if err != nil && strings.Contains(err.Error(), "no such key") {
						if _, ok := bad[c.rule.ID]; !ok {
							bad[c.rule.ID] = err.Error()
						}
					}
				}
			}
		}
	}
	var ids []string
	for id := range bad {
		ids = append(ids, id+": "+bad[id])
	}
	sort.Strings(ids)
	if len(ids) > 0 {
		t.Errorf("%d rules can raise 'no such key' for some tag combination:\n%s", len(ids), strings.Join(ids, "\n"))
	}
}
