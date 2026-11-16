//go:build linux

package workloadidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func legacyModeFixture(t *testing.T) (*Registry, Config, *ReplicaStore, ed25519.PrivateKey, ed25519.PrivateKey, SignedManifest, *uint64) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected root-owned mode custody requires root")
	}
	r, cfg, deployer, boot := roleFixture(t)
	intent := applyRole(t, r, deployer, "web", 1234, *boot)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(cfg.Path), 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	target := ReplicaTarget{NodeID: cfg.NodeID, BootID: cfg.BootID, Scope: intent.Manifest.Scope}
	floor := ReplicaGenerationFloor{Generation: 1, GenerationDigest: strings.Repeat("a", 64), DeploymentDigest: "sha256:" + strings.Repeat("a", 64), UID: 1000, GID: 1000, ConfinementFloorDigest: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), AppSHA256: strings.Repeat("d", 64), CgroupIDs: []uint64{99}}
	policy := ReplicaTrustPolicy{Version: 2, Keys: map[string]ReplicaTrustGrant{"migration": {PublicKey: pub, Purposes: []ReplicaPurpose{ReplicaPurposeMode}, Floors: []ReplicaTrustFloor{{Target: target, RoleEpoch: 1, Generations: []ReplicaGenerationFloor{floor}}}, MaxValidity: time.Hour, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}}
	cfg.ReplicaTrust = &policy
	r, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.bootNow = func() (uint64, error) { return *boot, nil }
	t.Cleanup(func() { _ = r.Close() })
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ledger, err := OpenReplicaStore(ReplicaStoreConfig{Directory: dir, NodeID: cfg.NodeID, BootID: cfg.BootID, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close(context.Background()) })
	return r, cfg, ledger, key, deployer, intent, boot
}

func modeApproval(t *testing.T, r *Registry, ledger *ReplicaStore, key ed25519.PrivateKey, scope Scope, legacyHash string) SignedReplicaModeTransitionV2 {
	t.Helper()
	snapshot, err := r.LegacyRoleSnapshot(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	head, err := ledger.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if legacyHash == "" {
		legacyHash = snapshot.Hash
	}
	now := time.Now().UTC()
	signed, err := SignReplicaModeTransitionV2(ReplicaModeTransitionV2{Version: 2, Target: snapshot.Target, RoleEpoch: 1, From: "legacy_v1", To: "replica_v2", LegacyHash: legacyHash, Fence: ReplicaFence{StoreInstance: head.Instance, ExpectedRevision: head.Revision, ExpectedHash: head.Hash}, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(10 * time.Minute)}, "migration", key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestReplicaMigrationDurablyWithdrawsEveryLegacyAdmissionAndAlias(t *testing.T) {
	r, cfg, ledger, key, deployer, intent, boot := legacyModeFixture(t)
	ctx := context.Background()
	// A valid signer cannot omit historical ownership by reviewing only intent.
	bad := modeApproval(t, r, ledger, key, intent.Manifest.Scope, Hash(intent))
	if _, err := r.StageReplicaMigration(ctx, bad, ledger); err == nil {
		t.Fatal("incomplete legacy snapshot authorized withdrawal")
	}
	approval := modeApproval(t, r, ledger, key, intent.Manifest.Scope, "")
	fence, err := r.StageReplicaMigration(ctx, approval, ledger)
	if err != nil || fence.State != "legacy_withdrawn" {
		t.Fatal(fence, err)
	}
	if len(ledger.state.Records) != 0 {
		t.Fatal("legacy withdrawal silently activated replica state")
	}
	committed, err := r.CommitReplicaMigration(ctx, approval, ledger)
	if err != nil || committed.State != "replica_committed" || !replicaProtocolHex(committed.LedgerCommitDigest) {
		t.Fatal("joined namespace commit failed", committed, err)
	}
	if len(ledger.state.Records) != 1 || ledger.state.Records[0].Kind != "migration" || ledger.state.Records[0].Hash != committed.LedgerCommitDigest {
		t.Fatal("namespace halves do not match actual signed ledger record")
	}
	if _, err := r.CommitReplicaMigration(ctx, approval, ledger); err != nil || len(ledger.state.Records) != 1 {
		t.Fatal("exact commit duplicated or lost namespace lineage", err)
	}
	if _, err := r.Apply(intent); !errors.Is(err, ErrLegacyReplicaModeWithdrawn) {
		t.Fatal("idempotent legacy bind bypassed mode fence", err)
	}
	if err := r.ValidateIntent(ctx, intent); !errors.Is(err, ErrLegacyReplicaModeWithdrawn) {
		t.Fatal("preflight bypassed mode fence", err)
	}
	*boot++
	e := event(1234, 10, 99, *boot)
	e.UID = 1000
	r.ObserveAndEnrich(&e)
	if e.Workload != nil || e.Tags["learnable"] != "false" {
		t.Fatal("legacy event remained eligible after withdrawal")
	}
	if _, err := r.AuthorizeReportedProcess(cfg.NodeID, cfg.BootID, intent.Manifest.Scope, 1, intent.Manifest.Processes[0], *boot); !errors.Is(err, ErrLegacyReplicaModeWithdrawn) {
		t.Fatal("legacy SDK assertion bypassed mode fence", err)
	}
	if err := r.WithObservedProcess(cfg.BootID, 1234, 1000, *boot-1, func(ObservedProcess) error { t.Fatal("withdrawn actor admitted"); return nil }); !errors.Is(err, ErrLegacyReplicaModeWithdrawn) {
		t.Fatal(err)
	}
	alias := signed(t, deployer, Manifest{Role: "different-role", Processes: []ProcessRef{{PID: 4567, StartBootNS: 12, CgroupID: 99}}})
	if _, err := r.Apply(alias); !errors.Is(err, ErrLegacyReplicaModeWithdrawn) {
		t.Fatal("empty-role alias bypassed withdrawal", err)
	}
	// Independent explicit roles remain usable and may not erase the fence.
	*boot++
	applyRole(t, r, deployer, "db-worker", 1235, *boot)
	if r.state.Version != 2 || len(r.state.ReplicaModes) != 1 {
		t.Fatal("unrelated update dropped schema refusal fence")
	}
	if _, err := r.StageReplicaMigration(ctx, approval, ledger); err != nil {
		t.Fatal("exact pending request not idempotent", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	legacyCfg := cfg
	legacyCfg.ReplicaTrust = nil
	if old, err := Open(legacyCfg); err == nil {
		_ = old.Close()
		t.Fatal("missing migration configuration resumed legacy authority")
	}
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Apply(intent); !errors.Is(err, ErrLegacyReplicaModeWithdrawn) {
		t.Fatal("restart revived withdrawn intent", err)
	}
}

func TestReplicaMigrationRefusesSchemaRollbackAndUncleanCustody(t *testing.T) {
	for _, mode := range []string{"schema-rollback", "unclean"} {
		t.Run(mode, func(t *testing.T) {
			r, cfg, ledger, key, _, intent, _ := legacyModeFixture(t)
			approval := modeApproval(t, r, ledger, key, intent.Manifest.Scope, "")
			if _, err := r.StageReplicaMigration(context.Background(), approval, ledger); err != nil {
				t.Fatal(err)
			}
			if mode == "unclean" {
				r.stateErr = errors.New("owned migration write uncertain")
			}
			if err := r.Close(); (mode == "unclean") != (err != nil) {
				t.Fatal("unclean shutdown outcome hidden or clean close failed", err)
			}
			if mode == "schema-rollback" {
				raw, err := os.ReadFile(cfg.Path)
				if err != nil {
					t.Fatal(err)
				}
				var s diskState
				if err := json.Unmarshal(raw, &s); err != nil {
					t.Fatal(err)
				}
				s.Version = 1
				s.ReplicaModes = nil
				s.Hash = stateHash(s)
				raw, _ = json.Marshal(s)
				if err := os.WriteFile(cfg.Path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if opened, err := Open(cfg); err == nil {
				_ = opened.Close()
				t.Fatal("rollback/unclean session automatically reopened")
			}
		})
	}
}

func TestReplicaMigrationRechecksDefaultMarkersAfterActualWriterLock(t *testing.T) {
	r, cfg, _, _, _, _, _ := legacyModeFixture(t)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	plain := cfg
	plain.ReplicaTrust = nil
	checked, proceed := make(chan struct{}), make(chan struct{})
	type result struct {
		registry *Registry
		err      error
	}
	done := make(chan result, 1)
	go func() {
		opened, err := openRegistryWithLock(plain, func(path string) (func(), int, error) { close(checked); <-proceed; return lockRegistry(path) })
		done <- result{opened, err}
	}()
	<-checked // The nil-config opener observed no markers but has no lock yet.
	trusted, err := Open(cfg)
	if err != nil {
		close(proceed)
		<-done
		t.Fatal(err)
	}
	trusted.stateErr = errors.New("migration persistence became uncertain before schema upgrade")
	if err := trusted.Close(); err == nil {
		close(proceed)
		<-done
		t.Fatal("unclean trusted writer reported success")
	}
	close(proceed)
	resultValue := <-done
	if resultValue.err == nil {
		_ = resultValue.registry.Close()
		t.Fatal("pre-lock marker check bypassed unclean session")
	}
	var state diskState
	raw, err := os.ReadFile(cfg.Path)
	if err != nil || json.Unmarshal(raw, &state) != nil || state.Version != 1 {
		t.Fatal("test did not exercise pre-schema2 failure", err)
	}
}

func TestReplicaMigrationCachedReadDetectsAndLatchesCustodyLoss(t *testing.T) {
	for _, mode := range []string{"directory-permissions", "lock-replacement", "checkpoint-replacement"} {
		t.Run(mode, func(t *testing.T) {
			r, cfg, _, _, _, intent, boot := legacyModeFixture(t)
			*boot++
			e := event(1234, 10, 99, *boot)
			e.UID = 1000
			r.ObserveAndEnrich(&e)
			ref := intent.Manifest.Processes[0]
			if _, err := r.AuthorizeReportedProcess(cfg.NodeID, cfg.BootID, intent.Manifest.Scope, 1, ref, *boot); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "directory-permissions":
				if err := os.Chmod(filepath.Dir(cfg.Path), 0777); err != nil {
					t.Fatal(err)
				}
			case "lock-replacement":
				if err := os.Remove(cfg.Path + ".lock"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfg.Path+".lock", nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "checkpoint-replacement":
				raw, err := os.ReadFile(cfg.Path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfg.Path+".replacement", raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(cfg.Path+".replacement", cfg.Path); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.AuthorizeReportedProcess(cfg.NodeID, cfg.BootID, intent.Manifest.Scope, 1, ref, *boot); err == nil {
				t.Fatal("cached adapter identity ignored lost custody")
			}
			if r.NativeHealth().Ready {
				t.Fatal("custody failure not projected to native health")
			}
			if mode == "directory-permissions" {
				if err := os.Chmod(filepath.Dir(cfg.Path), 0700); err != nil {
					t.Fatal(err)
				}
				if _, err := r.AuthorizeReportedProcess(cfg.NodeID, cfg.BootID, intent.Manifest.Scope, 1, ref, *boot); err == nil {
					t.Fatal("repair silently cleared sticky custody loss")
				}
			}
			if err := r.Close(); err == nil {
				t.Fatal("lost custody reported clean shutdown")
			}
			if opened, err := Open(cfg); err == nil {
				_ = opened.Close()
				t.Fatal("lost custody automatically reopened")
			}
		})
	}
}
