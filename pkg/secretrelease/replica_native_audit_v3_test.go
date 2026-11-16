package secretrelease

import (
	"context"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"testing"
)

func TestReplicaNativeAuditCapturesIntentWithoutInventingLegacyOrOriginProof(t *testing.T) {
	id, _, _, _, _ := replicaProviderIdentityFixture(t)
	a := newNativeAudit(runtimecontext.Credentials{PID: id.Observation.PID, UID: id.Observation.UID}, id.BootID)
	ctx := context.WithValue(context.Background(), nativeAuditContextKey{}, a)
	captureReplicaNativeAuditActor(ctx, id)
	actor := a.record.Actor
	if actor.BindingID != id.Binding.Payload.BindingID || actor.RoleEpoch != id.Binding.Payload.RoleEpoch || actor.OriginReference != id.Lease.Payload.OriginDigest || actor.MigrationDigest != id.MigrationDigest || actor.RegistryRevision != id.RegistryRevision {
		t.Fatal("actual replica attribution missing")
	}
	if actor.ManifestHash != "" || a.event.Workload != nil || a.event.Tags["learnable"] != "false" {
		t.Fatal("replica audit fabricated legacy binding or learning authority")
	}
	if a.record.AuthorizationAccepted || a.record.AuthorizationID != "" {
		t.Fatal("intent attribution fabricated resource acceptance")
	}
	ambiguous := id
	ambiguous.Observation.Ambiguous = true
	ambiguous.Binding.Payload.BindingID = "untrusted"
	captureReplicaNativeAuditActor(ctx, ambiguous)
	if a.record.Actor.BindingID != actor.BindingID {
		t.Fatal("ambiguous observation replaced actual actor")
	}
}
