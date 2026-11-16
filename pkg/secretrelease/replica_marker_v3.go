package secretrelease

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type replicaAdmissionKey struct{}
type replicaAdmissionToken struct {
	provider        *NativeReplicaProvider
	pin             *PinnedPeer
	original        context.Context
	identity, grant [32]byte
	serial          uint64
	live, used      atomic.Bool
}
type replicaAdmissionContext struct {
	context.Context
	token *replicaAdmissionToken
}

func (c replicaAdmissionContext) Value(key any) any {
	if _, ok := key.(replicaAdmissionKey); ok {
		return c.token
	}
	return c.Context.Value(key)
}
func propagateReplicaAdmission(base, source context.Context) context.Context {
	if base == nil || source == nil {
		return base
	}
	token, _ := source.Value(replicaAdmissionKey{}).(*replicaAdmissionToken)
	if token == nil {
		return base
	}
	return replicaAdmissionContext{base, token}
}
func (p *NativeReplicaProvider) withReplicaAdmission(ctx context.Context, pin *PinnedPeer, id workloadidentity.ObservedReplicaProcess, g NativeGrantV3, action func(context.Context, workloadidentity.ObservedReplicaProcess) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.activeMu.Lock()
	if p.closing.Load() || len(p.active) >= 128 || p.serial == ^uint64(0) {
		p.activeMu.Unlock()
		return fmt.Errorf("replica admission owner unavailable or capacity exhausted")
	}
	p.serial++
	token := &replicaAdmissionToken{provider: p, pin: pin, original: ctx, identity: measuredAdmissionDigest(id), grant: measuredAdmissionDigest(g), serial: p.serial}
	token.live.Store(true)
	p.active[token.serial] = token
	p.activeMu.Unlock()
	defer func() {
		token.live.Store(false)
		p.activeMu.Lock()
		delete(p.active, token.serial)
		p.activeMu.Unlock()
	}()
	admitted := replicaAdmissionContext{ctx, token}
	if err := admitted.Err(); err != nil {
		return err
	}
	if err := action(admitted, id); err != nil {
		return err
	}
	return admitted.Err()
}

// Only the actual final gate consumes the one-use proof. The original physical
// context remains independently live and cannot be replaced with Background.
func (p *NativeReplicaProvider) takeReplicaAdmission(ctx context.Context, id workloadidentity.ObservedReplicaProcess, g NativeGrantV3) error {
	if p == nil || ctx == nil {
		return fmt.Errorf("actual replica provider admission required")
	}
	token, _ := ctx.Value(replicaAdmissionKey{}).(*replicaAdmissionToken)
	if token == nil || token.provider != p || token.pin == nil || token.original == nil || !token.live.Load() || token.identity != measuredAdmissionDigest(id) || token.grant != measuredAdmissionDigest(g) {
		return fmt.Errorf("missing, escaped or mismatched replica admission")
	}
	p.activeMu.Lock()
	active := p.active[token.serial] == token
	p.activeMu.Unlock()
	if !active || p.closing.Load() || p.ctx == nil || p.ctx.Err() != nil {
		return fmt.Errorf("replica provider admission withdrawn")
	}
	if err := token.original.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !token.used.CompareAndSwap(false, true) {
		return fmt.Errorf("replica admission already consumed")
	}
	return token.original.Err()
}
