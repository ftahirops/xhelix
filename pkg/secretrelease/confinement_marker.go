package secretrelease

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// The marker is intentionally private and minted only inside actual measured
// kernel admission. A public provider-pointer getter establishes affinity, not
// evidence that a guard actually entered that provider's protected callback.
type measuredAdmissionKey struct{}
type measuredAdmissionToken struct {
	provider *AppArmorConfinement
	original context.Context
	grant    [32]byte
	identity [32]byte
	nonce    string
	serial   uint64
	live     atomic.Bool
	used     atomic.Bool
}
type measuredAdmissionContext struct {
	context.Context
	token *measuredAdmissionToken
}

func (c measuredAdmissionContext) Value(key any) any {
	if _, ok := key.(measuredAdmissionKey); ok {
		return c.token
	}
	return c.Context.Value(key)
}
func measuredAdmissionDigest(v any) [32]byte { raw, _ := json.Marshal(v); return sha256.Sum256(raw) }

// propagateMeasuredAdmission transfers ONLY the private marker. All caller
// values/deadlines/cancellation retain the base context's normal precedence.
func propagateMeasuredAdmission(base, source context.Context) context.Context {
	if base == nil || source == nil {
		return base
	}
	token, _ := source.Value(measuredAdmissionKey{}).(*measuredAdmissionToken)
	if token == nil {
		return base
	}
	return measuredAdmissionContext{Context: base, token: token}
}
func (c *AppArmorConfinement) takeMeasuredAdmission(ctx context.Context, id workloadidentity.ObservedProcess, g Grant) error {
	if c == nil || ctx == nil || g.Version != 2 || !id.Workload.Authenticated {
		return fmt.Errorf("actual measured confinement admission required")
	}
	token, _ := ctx.Value(measuredAdmissionKey{}).(*measuredAdmissionToken)
	if token == nil || token.provider != c || !token.live.Load() || token.original == nil || token.grant != measuredAdmissionDigest(g) || token.identity != measuredAdmissionDigest(id) {
		return fmt.Errorf("missing, escaped or mismatched actual measured admission")
	}
	// Do not reacquire the lifecycle read lock: the real provider already retains
	// it, and a queued closing writer must not deadlock a nested reader.
	unlock, err := c.lockBindingsContext(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if c.bindingErr != nil || c.closing.Load() || !token.live.Load() || c.bindingActive[token.nonce] == nil || c.bindingActive[token.nonce][token.serial] == nil {
		return fmt.Errorf("measured confinement admission withdrawn")
	}
	if err := token.original.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !token.used.CompareAndSwap(false, true) {
		return fmt.Errorf("measured confinement admission callback already consumed")
	}
	// Recheck the original independently retained cancellation after consuming.
	// A caller-created context cannot manufacture health/lifetime eligibility.
	return token.original.Err()
}
