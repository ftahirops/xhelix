package main

import (
	"context"
	"errors"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
)

// Durable acceptance is the acknowledgement boundary. Live fanout is best
// effort; remote receivers/actions require their own idempotent receipts.
func deliverDatabaseAlerts(ctx context.Context, d *baseline.DatabaseVolumeDetector, inbox *alert.DurableJournal, emit func(model.Alert), fresh []baseline.DatabaseVolumeVerdict, controls ...*baseline.Scorer) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	candidates := append(d.PendingAlerts(128), fresh...)
	seen := map[string]bool{}
	accepted := []string{}
	var deliveryErr error
	for _, v := range candidates {
		id := v.DeliveryID()
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(controls) > 0 {
			if controls[0] == nil {
				deliveryErr = errors.New("persistent detector incident control unavailable")
				break
			}
			if _, err := controls[0].RestrictDatabaseVolume(v); err != nil {
				deliveryErr = err
				break
			}
		}
		a := v.Alert()
		inserted, err := inbox.Accept(ctx, id, a)
		if err != nil {
			deliveryErr = err
			break
		}
		if inserted && emit != nil {
			emit(a)
		}
		accepted = append(accepted, id)
		// Bound producer checkpoint work even for large source batches.
		if len(accepted) == 128 {
			if err := d.AcknowledgeAlerts(accepted); err != nil {
				return err
			}
			accepted = accepted[:0]
		}
	}
	return errors.Join(deliveryErr, d.AcknowledgeAlerts(accepted))
}
