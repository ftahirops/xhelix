//go:build linux

package workloadidentity

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestReplicaObservationProjectionLockfreeRetainsOwnedPIDs(t *testing.T) {
	f := newReplicaStoreFixture(t)
	if state := f.store.replicaObservationSnapshot(); !state.Available || state.OwnedPIDs != 0 {
		t.Fatal(state)
	}
	a := f.bind(1)
	f.store.mu.Lock()
	result := make(chan error, 1)
	go func() {
		state := f.store.replicaObservationSnapshot()
		if !state.Available || state.OwnedPIDs != 1 || !f.store.observesReplicaPID(a.Payload.Process.PID) || f.store.observesReplicaPID(999999) {
			result <- fmt.Errorf("projection does not match retained ownership: %+v", state)
			return
		}
		result <- nil
	}()
	select {
	case e := <-result:
		f.store.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		f.store.mu.Unlock()
		t.Fatal("metadata projection blocked on held ledger mutex")
	}
	stop := make(chan struct{})
	joined := make(chan struct{})
	failure := make(chan error, 1)
	go func() {
		defer close(joined)
		for {
			select {
			case <-stop:
				return
			default:
			}
			state := f.store.replicaObservationSnapshot()
			if state.OwnedPIDs < 1 || state.OwnedPIDs > 2 || state.Available && state.Error != "" || f.store.observesReplicaPID(999999) {
				select {
				case failure <- fmt.Errorf("inconsistent concurrent projection: %+v", state):
				default:
				}
				return
			}
		}
	}()
	defer func() { close(stop); <-joined }()
	b := f.bind(2)
	revoke := f.revoke(a)
	if _, e := f.store.ApplyBinding(context.Background(), revoke); e != nil {
		t.Fatal(e)
	}
	if !f.store.observesReplicaPID(a.Payload.Process.PID) || !f.store.observesReplicaPID(b.Payload.Process.PID) {
		t.Fatal("retirement removed owned PID from high-water projection")
	}
	if e := f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	state := f.store.replicaObservationSnapshot()
	if state.Available || state.OwnedPIDs != 2 || !f.store.observesReplicaPID(a.Payload.Process.PID) {
		t.Fatal("closed projection cleared ownership tombstones", state)
	}
	select {
	case e := <-failure:
		t.Fatal(e)
	default:
	}
}
