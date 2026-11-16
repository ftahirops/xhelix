package baseline

import (
	"github.com/xhelix/xhelix/pkg/model"
	"math"
)

// DatabaseUsage counts terminal reports once, independently of attempts and
// connection events. Unknown volume is explicit and never imputed as zero.
type DatabaseUsage struct {
	Resource       model.DatabaseMeasurement `json:"resource"`
	Results        uint64                    `json:"results"`
	Rows           uint64                    `json:"rows"`
	Bytes          uint64                    `json:"bytes"`
	UnknownRows    uint64                    `json:"unknown_rows"`
	UnknownBytes   uint64                    `json:"unknown_bytes"`
	PartialResults uint64                    `json:"partial_results"`
	ErrorResults   uint64                    `json:"error_results"`
}

func (a *Aggregator) observeDatabaseUsage(w *Window, e model.Event) {
	d, key, ok := model.RuntimeDatabaseMeasurement(e)
	if !ok {
		return
	}
	a.observedFeatures++
	if w.DatabaseUsage == nil {
		w.DatabaseUsage = map[string]*DatabaseUsage{}
	}
	u := w.DatabaseUsage[key]
	if u == nil {
		reserve := uint64(512 + len(key) + len(d.System) + len(d.Database) + len(d.Principal) + len(d.Object) + len(d.Verb) + len(d.RowsKind) + len(d.StatementShape))
		if len(key) > 4096 || len(w.DatabaseUsage) >= a.cfg.MaxKeysPerWindow || a.memoryBytes+reserve > uint64(a.cfg.MaxBytes) {
			a.lostFeature(w)
			return
		}
		resource := d
		resource.Rows = 0
		resource.Bytes = 0
		resource.RowsKnown = false
		resource.BytesKnown = false
		resource.Outcome = ""
		resource.ResultState = ""
		u = &DatabaseUsage{Resource: resource}
		w.DatabaseUsage[key] = u
		w.reservedBytes += reserve
		a.memoryBytes += reserve
	}
	add := func(dst *uint64, n uint64) {
		if math.MaxUint64-*dst < n {
			*dst = math.MaxUint64
			a.lostFeature(w)
		} else {
			*dst += n
		}
	}
	add(&u.Results, 1)
	if d.RowsKnown {
		add(&u.Rows, d.Rows)
	} else {
		add(&u.UnknownRows, 1)
	}
	if d.BytesKnown {
		add(&u.Bytes, d.Bytes)
	} else {
		add(&u.UnknownBytes, 1)
	}
	if d.ResultState != "complete" {
		add(&u.PartialResults, 1)
	}
	if d.Outcome != "success" {
		add(&u.ErrorResults, 1)
	}
}
