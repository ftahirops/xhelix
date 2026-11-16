package secretrelease

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type withdrawingSealer struct {
	*credbroker.AESGCMSealer
	revoke   context.CancelFunc
	borrowed []byte
}

func (s *withdrawingSealer) UnsealAAD(ciphertext, aad []byte) ([]byte, error) {
	pt, err := s.AESGCMSealer.UnsealAAD(ciphertext, aad)
	s.borrowed = pt
	s.revoke()
	return pt, err
}

func TestWithdrawalDuringDecryptClearsPlaintext(t *testing.T) {
	f := newFixture(t)
	policy, revoke := context.WithCancel(context.Background())
	defer revoke()
	base, err := credbroker.NewAESGCMSealer(bytes.Repeat([]byte{7}, 32), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	sealer := &withdrawingSealer{AESGCMSealer: base, revoke: revoke}
	f.engine.broker = credbroker.NewBroker(sealer, 0)
	f.engine.gate = gateFunc(func(_ context.Context, _ workloadidentity.ObservedProcess, _ Grant, action func(context.Context) error) error {
		return action(policy)
	})
	err = f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error {
		t.Fatal("withdrawn plaintext delivered")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if len(sealer.borrowed) == 0 || !bytes.Equal(sealer.borrowed, make([]byte, len(sealer.borrowed))) {
		t.Fatal("withdrawn plaintext not cleared")
	}
	if f.journal.Stats().Records != 1 {
		t.Fatal("accepted grant not consumed")
	}
}

func TestAdmissionRequiresBothContexts(t *testing.T) {
	for _, which := range []string{"caller", "policy"} {
		t.Run(which, func(t *testing.T) {
			caller, cancelCaller := context.WithCancel(context.Background())
			defer cancelCaller()
			policy, cancelPolicy := context.WithCancel(context.Background())
			defer cancelPolicy()
			ctx, cancel := intersectAdmission(caller, policy)
			defer cancel()
			if which == "caller" {
				cancelCaller()
			} else {
				cancelPolicy()
			}
			// Must hold immediately, independently of AfterFunc scheduling.
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatal("withdrawal not synchronous")
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("blocked IO not awakened")
			}
		})
	}
}

func TestAdmissionDeadlineCannotBeBroadened(t *testing.T) {
	for _, which := range []string{"caller", "policy"} {
		t.Run(which, func(t *testing.T) {
			deadline := time.Now().Add(time.Hour)
			short, stop := context.WithDeadline(context.Background(), deadline)
			defer stop()
			caller, policy := context.Background(), context.Background()
			if which == "caller" {
				caller = short
			} else {
				policy = short
			}
			ctx, cancel := intersectAdmission(caller, policy)
			defer cancel()
			if got, ok := ctx.Deadline(); !ok || !got.Equal(deadline) {
				t.Fatal("earlier deadline lost")
			}
		})
	}
}

func TestGateContextDeniesBeforeConsumption(t *testing.T) {
	for _, mode := range []string{"nil", "policy-canceled", "caller-canceled", "policy-expired"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			caller, cancelCaller := context.WithCancel(context.Background())
			defer cancelCaller()
			f.engine.gate = gateFunc(func(_ context.Context, _ workloadidentity.ObservedProcess, _ Grant, action func(context.Context) error) error {
				policy := context.Background()
				switch mode {
				case "nil":
					policy = nil
				case "caller-canceled":
					cancelCaller()
				case "policy-canceled":
					c, cancel := context.WithCancel(policy)
					cancel()
					policy = c
				case "policy-expired":
					c, cancel := context.WithDeadline(policy, time.Now().Add(-time.Second))
					defer cancel()
					policy = c
				}
				return action(policy)
			})
			if err := f.engine.releaseObserved(caller, f.id, f.signed, f.sf, func(context.Context, []byte) error {
				t.Fatal("withdrawn authority delivered secret")
				return nil
			}); err == nil {
				t.Fatal("withdrawal accepted")
			}
			if f.journal.Stats().Records != 0 {
				t.Fatal("unadmitted grant consumed")
			}
		})
	}
}

func TestAuthorityWithdrawnAfterConsumptionDeniesDelivery(t *testing.T) {
	for _, stage := range []string{"after-accept", "before-delivery"} {
		t.Run(stage, func(t *testing.T) {
			f := newFixture(t)
			policy, revoke := context.WithCancel(context.Background())
			defer revoke()
			f.engine.gate = gateFunc(func(_ context.Context, _ workloadidentity.ObservedProcess, _ Grant, action func(context.Context) error) error {
				return action(policy)
			})
			checks := 0
			f.engine.now = func() time.Time {
				if f.journal.Stats().Records != 0 {
					checks++
					if stage == "after-accept" || checks == 2 {
						revoke()
					}
				}
				return f.now
			}
			err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error {
				t.Fatal("withdrawal ignored after authorization")
				return nil
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("got %v", err)
			}
			if f.journal.Stats().Records != 1 {
				t.Fatal("accepted grant not consumed")
			}
		})
	}
}
