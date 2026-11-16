//go:build linux

package secretrelease

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
)

func TestNativeReplayWithFreshObservationPreservesFirstAuthorizationEvidence(t *testing.T) {
	f := newFixture(t)
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	first, err := f.journal.Recent(context.Background(), 10)
	if err != nil || len(first) != 1 {
		t.Fatal("first authorization evidence missing", err)
	}
	newID := f.id
	newID.Observation.EventBootNS++
	newID.RegistryRevision++
	audit := newNativeAudit(runtimecontext.Credentials{PID: newID.Observation.PID, UID: newID.Observation.UID}, f.cfg.BootID)
	audit.requested(f.signed)
	ctx := context.WithValue(context.Background(), nativeAuditContextKey{}, audit)
	err = f.engine.releaseObserved(ctx, newID, f.signed, f.sf, func(context.Context, []byte) error {
		t.Fatal("a fresher identity observation replayed a consumed secret capability")
		return nil
	})
	if err == nil {
		t.Fatal("replayed capability accepted")
	}
	var record NativeAuditRecord
	projection := audit.alert()
	raw, err := json.Marshal(projection.Event.Raw)
	if err != nil || json.Unmarshal(raw, &record) != nil {
		t.Fatal("terminal record unavailable", err)
	}
	if record.Code != NativeAuditReplayDenied || record.Outcome != "denied" || record.AuthorizationAccepted || record.Effect != "not_attempted" || projection.Class != 1 {
		t.Fatalf("fresh observation turned replay into an operational/storage failure: %+v", record)
	}
	remaining, err := f.journal.Recent(context.Background(), 10)
	if err != nil || len(remaining) != 1 || string(remaining[0].Alert) != string(first[0].Alert) {
		t.Fatal("replay replaced original authorization evidence", err)
	}
	var original model.Alert
	if err := json.Unmarshal(remaining[0].Alert, &original); err != nil || original.RuleID != "secret.release_authorized" {
		t.Fatal("original receipt changed", err)
	}
	if stats := f.journal.Stats(); stats.Errors != 0 {
		t.Fatalf("expected nonce rejection poisoned evidence health: %+v", stats)
	}
}
