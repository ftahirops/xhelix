package workloadidentity

import (
	"context"
	"fmt"
	"sync"
)

const maxReplicaBorrowedUses = 128

// Caller holds ledger.mu after the actual common resolver joined migration,
// kernel, role and lease authority. This function adds lifecycle accounting
// only; possession of its returned context grants no resource permission.
func (r *ReplicaStore) borrowReplicaIntentLocked(ctx context.Context, target ReplicaTarget, binding string) (context.Context, func(), error) {
	if len(r.borrowed) >= maxReplicaBorrowedUses {
		return nil, nil, fmt.Errorf("replica joined use capacity exhausted")
	}
	child, releaseIntent, e := r.trackIntentLocked(ctx, target, binding)
	if e != nil {
		return nil, nil, e
	}
	id := r.nextIntent
	if r.borrowed == nil {
		r.borrowed = map[uint64]context.CancelFunc{}
	}
	if r.borrowedChanged == nil {
		r.borrowedChanged = make(chan struct{})
	}
	r.borrowed[id] = r.active[id].cancel
	var once sync.Once
	release := func() {
		once.Do(func() {
			releaseIntent()
			r.mu.Lock()
			delete(r.borrowed, id)
			close(r.borrowedChanged)
			r.borrowedChanged = make(chan struct{})
			r.mu.Unlock()
		})
	}
	return child, release, nil
}
