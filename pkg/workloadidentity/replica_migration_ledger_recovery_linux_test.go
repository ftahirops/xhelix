//go:build linux

package workloadidentity

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReplicaMigrationLedgerRecoveryMustStillBeLiveAtAppend(t *testing.T) {
	f, legacy, _, mode := pendingRecoveryFixture(t)
	recovery := signPendingRecovery(t, f, legacy, mode, func(p *ReplicaModeRecoveryV2) { p.ExpiresAt = f.now.Add(time.Second) })
	if _, e := legacy.StageReplicaMigrationRecovery(context.Background(), recovery, f.store); e != nil {
		t.Fatal(e)
	}
	before := f.store.state.Hash
	f.now = recovery.Payload.ExpiresAt
	if _, e := legacy.CommitReplicaMigration(context.Background(), mode, f.store); e == nil {
		t.Fatal("earlier recovery acceptance substituted for current append authorization")
	}
	if f.store.state.Hash != before || len(f.store.view.migrations) != 0 {
		t.Fatal("expired recovery partially committed namespace")
	}
	retained := legacy.state.ReplicaModes[mode.Payload.Target.Scope.key()]
	if retained.State != "legacy_withdrawn" || retained.LedgerCommitDigest != "" {
		t.Fatal("expired recovery activated root half")
	}
}
func TestReplicaMigrationLedgerRecoveryWitnessTamperingCannotReplay(t *testing.T) {
	for _, kind := range []string{"prior-envelope", "accepted-after-expiry", "partial-pointer", "original-witness"} {
		t.Run(kind, func(t *testing.T) {
			f, legacy, _, mode := pendingRecoveryFixture(t)
			recovery := signPendingRecovery(t, f, legacy, mode, nil)
			if _, e := legacy.StageReplicaMigrationRecovery(context.Background(), recovery, f.store); e != nil {
				t.Fatal(e)
			}
			if _, e := legacy.CommitReplicaMigration(context.Background(), mode, f.store); e != nil {
				t.Fatal(e)
			}
			if e := f.store.Close(context.Background()); e != nil {
				t.Fatal(e)
			}
			state := f.store.snapshot()
			previous := replicaStoreHash(state)
			changed := false
			for index := range state.Records {
				record := &state.Records[index]
				if record.Kind == "migration" {
					var migration replicaMigrationRecord
					if e := json.Unmarshal(record.Payload, &migration); e != nil {
						t.Fatal(e)
					}
					if migration.Recovery == nil || migration.RecoveryAppliedAt == nil {
						t.Fatal("actual public recovered commit omitted recovery lineage")
					}
					switch kind {
					case "prior-envelope":
						migration.Recovery.Payload.PriorTransitionDigest = strings.Repeat("9", 64)
					case "accepted-after-expiry":
						accepted := migration.Recovery.Payload.ExpiresAt
						migration.RecoveryAppliedAt = &accepted
					case "partial-pointer":
						migration.RecoveryAppliedAt = nil
					case "original-witness":
						migration.WithdrawalDigest = strings.Repeat("8", 64)
					}
					record.Payload, _ = json.Marshal(migration)
					changed = true
				}
				record.PreviousHash = previous
				record.Hash = replicaRecordHash(state.Instance, *record)
				previous = record.Hash
			}
			if !changed {
				t.Fatal("corruption fixture did not find actual migration record")
			}
			state.Hash = previous
			raw, e := json.Marshal(state)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(f.cfg.Directory, replicaStoreFile), raw, 0600); e != nil {
				t.Fatal(e)
			}
			if opened, e := OpenReplicaStore(f.cfg); e == nil {
				_ = opened.Close(context.Background())
				t.Fatal("self-consistent local checkpoint hashes washed reviewed recovery lineage")
			}
		})
	}
}
