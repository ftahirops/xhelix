//go:build linux

package secretrelease

import (
	"context"
	"testing"
	"time"
)

func TestMeasuredAdmissionMarkerRequiresActualScopedCallbackAndSingleUse(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	if f.c.takeMeasuredAdmission(context.Background(), f.id, f.g) == nil {
		t.Fatal("provider pointer/preflight alone established callback proof")
	}
	var escaped context.Context
	err := f.c.WithAllowedRelease(context.Background(), f.id, f.g, func(ctx context.Context) error {
		escaped = ctx
		bad := f.g
		bad.Binding.SecretID = "other"
		if f.c.takeMeasuredAdmission(ctx, f.id, bad) == nil {
			t.Fatal("marker borrowed by another exact grant")
		}
		foreign := AppArmorConfinement{}
		if (&foreign).takeMeasuredAdmission(ctx, f.id, f.g) == nil {
			t.Fatal("marker borrowed by different provider")
		}
		if err := f.c.takeMeasuredAdmission(ctx, f.id, f.g); err != nil {
			t.Fatal(err)
		}
		if f.c.takeMeasuredAdmission(ctx, f.id, f.g) == nil {
			t.Fatal("measured admission callback consumed twice")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.c.takeMeasuredAdmission(escaped, f.id, f.g) == nil {
		t.Fatal("escaped callback context remained authoritative")
	}
}
func TestMeasuredAdmissionPropagationPreservesCallerValues(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	type key struct{ n int }
	source := context.WithValue(context.Background(), key{1}, "source-value")
	if err := f.c.WithAllowedRelease(source, f.id, f.g, func(ctx context.Context) error {
		base := context.WithValue(context.Background(), key{1}, "caller-value")
		base = context.WithValue(base, key{2}, "caller-only")
		forwarded := propagateMeasuredAdmission(base, ctx)
		if forwarded.Value(key{1}) != "caller-value" || forwarded.Value(key{2}) != "caller-only" {
			t.Fatal("private propagation changed ordinary caller values")
		}
		return f.c.takeMeasuredAdmission(forwarded, f.id, f.g)
	}); err != nil {
		t.Fatal(err)
	}
}
func TestMeasuredAdmissionCannotHideOriginalRetirementCancellation(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	retire := f.retirement(t)
	entered := make(chan struct{})
	retired := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- f.c.WithAllowedRelease(context.Background(), f.id, f.g, func(ctx context.Context) error {
			close(entered)
			<-retired
			detached := context.WithoutCancel(ctx) // preserves values but cannot erase original evidence lifetime
			if f.c.takeMeasuredAdmission(detached, f.id, f.g) == nil {
				t.Error("detached context hid original retirement")
			}
			return ctx.Err()
		})
	}()
	<-entered
	if err := f.c.RetireBinding(context.Background(), retire); err != nil {
		t.Fatal(err)
	}
	close(retired)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("retired callback completed cleanly")
		}
	case <-time.After(time.Second):
		t.Fatal("retired admission did not join")
	}
}
