//go:build linux

package nativecontrol

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (f *fixture) crash(t *testing.T) {
	t.Helper()
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if len(f.s.active) != 0 {
		t.Fatal("test must drain actions before simulated process exit")
	}
	if err := f.s.disk.close(false); err != nil {
		t.Fatal(err)
	}
	f.s.closed = true
}
func (f *fixture) inspectSession(t *testing.T) SessionInspection {
	t.Helper()
	v, err := InspectSession(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func (f *fixture) sessionApproval(t *testing.T, v SessionInspection) SessionAuthorization {
	t.Helper()
	now := time.Now().UTC()
	a, err := SignSessionRecovery(SessionAuthorization{Target: f.cfg.Target, ResumeBootID: f.cfg.BootID, SessionHash: v.SessionHash, ExpectedRevision: v.State.Revision, ExpectedHash: v.State.Hash, Reason: "reviewed unclean session; preserve all restrictions", IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "recovery"}, f.recovery)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSessionRecoveryPreservesHoldsAndRequiresIndependentReapproval(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	original := f.hold(t, Scope{Kind: "application", Subject: Subject{Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}}, "original-incident")
	f.crash(t)
	review := f.inspectSession(t)
	if review.Session == nil || review.Session.Version != 1 || !hexString(review.Session.Nonce, 32) {
		t.Fatal("missing unique session identity")
	}
	if err := ValidateSessionInspection(f.cfg, review); err != nil {
		t.Fatal(err)
	}
	a := f.sessionApproval(t, review)
	receipt, err := RecoverSession(f.cfg, a)
	if err != nil {
		t.Fatal(err)
	}
	repaired := f.inspectSession(t)
	if repaired.Session != nil || repaired.State.Epoch != 1 || len(repaired.State.Holds) != 2 || len(repaired.State.SessionRecoveries) != 1 {
		t.Fatal("session repair did not retain a host restriction and epoch")
	}
	if repaired.State.Holds[0] != original {
		t.Fatal("existing hold was modified")
	}
	if again, err := RecoverSession(f.cfg, a); err != nil || again.ID != receipt.ID {
		t.Fatal("completed repair was not idempotent", err)
	}
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("session repair resumed access")
	}
	var recoveryHold Hold
	for _, h := range repaired.State.Holds {
		if h.ID == receipt.HoldID {
			recoveryHold = h
		}
	}
	if err := f.s.Recover(f.recover(t, recoveryHold)); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Recover(f.recover(t, original)); err != nil {
		t.Fatal(err)
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("old ownership survived epoch change")
	}
	oldEpoch := f.lease(t, 2, f.want)
	oldEpoch.Epoch = 0
	oldEpoch, _ = SignLease(oldEpoch, f.owner)
	if err := f.s.ApplyOwnership(oldEpoch); err == nil {
		t.Fatal("old-epoch ownership accepted")
	}
	if err := f.s.ApplyOwnership(f.lease(t, 1, f.want)); err == nil {
		t.Fatal("epoch change reused old ownership generation")
	}
	if err := f.s.ApplyOwnership(f.lease(t, 2, f.want)); err != nil {
		t.Fatal(err)
	}
	if !f.allowed(t, f.subject, f.want) {
		t.Fatal("separate hold recovery and new ownership did not restore eligible access")
	}
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal("retained session receipt failed reload", err)
	}
}

func TestSessionRepairAfterLostHoldWriteNeverRestoresOldAccess(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	f.s.mu.Lock()
	f.s.disk = failingCustody{custody: f.s.disk, failure: errors.New("disk full")}
	f.s.mu.Unlock()
	if _, err := f.s.OpenHold(Scope{Kind: "host"}, "detector", "unpersisted high confidence incident", "lost-incident"); err == nil {
		t.Fatal("failed hold accepted")
	}
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	v := f.inspectSession(t)
	if len(v.State.Holds) != 0 {
		t.Fatal("fixture unexpectedly persisted failed hold")
	}
	r, err := RecoverSession(f.cfg, f.sessionApproval(t, v))
	if err != nil {
		t.Fatal(err)
	}
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("repair resurrected permission after failed hold write")
	}
	state, err := f.s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if state.Epoch != 1 || len(state.Holds) != 1 || state.Holds[0].ID != r.HoldID || state.Holds[0].Scope.Kind != "host" {
		t.Fatal("uncertain incident did not receive conservative host hold")
	}
}

func TestSessionApprovalRejectsStaleWrongAuthorityAndSubstitution(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	f.crash(t)
	v := f.inspectSession(t)
	original := f.sessionApproval(t, v)
	for _, mode := range []string{"state-hash", "revision", "session", "boot", "target", "owner-key", "reason", "expired", "future", "too-long"} {
		t.Run(mode, func(t *testing.T) {
			a := original
			switch mode {
			case "state-hash":
				a.ExpectedHash = strings.Repeat("f", 64)
			case "revision":
				a.ExpectedRevision++
			case "session":
				a.SessionHash = strings.Repeat("f", 64)
			case "boot":
				a.ResumeBootID = "22222222-2222-2222-2222-222222222222"
			case "target":
				a.Target = "other"
			case "reason":
				a.Reason = "modified without signature"
			case "expired":
				a.IssuedAt = time.Now().Add(-2 * time.Minute)
				a.ExpiresAt = a.IssuedAt.Add(time.Minute)
			case "future":
				a.IssuedAt = time.Now().Add(time.Minute)
				a.ExpiresAt = a.IssuedAt.Add(time.Minute)
			case "too-long":
				a.ExpiresAt = a.IssuedAt.Add(16 * time.Minute)
			}
			if mode != "reason" && mode != "too-long" {
				key := f.recovery
				if mode == "owner-key" {
					key = f.owner
				}
				var err error
				a, err = SignSessionRecovery(a, key)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := RecoverSession(f.cfg, a); err == nil {
				t.Fatal("invalid session repair accepted")
			}
			after := f.inspectSession(t)
			if after.State.Hash != v.State.Hash || after.SessionHash != v.SessionHash {
				t.Fatal("denied repair mutated authority")
			}
		})
	}
	if _, err := RecoverSession(f.cfg, original); err != nil {
		t.Fatal(err)
	}
	var err error
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.crash(t)
	newSession := f.inspectSession(t)
	if newSession.SessionHash == v.SessionHash {
		t.Fatal("session identity reused")
	}
	if _, err := RecoverSession(f.cfg, original); err == nil {
		t.Fatal("old approval cleared a newer session")
	}
}

type recoveryFailure struct {
	sessionCustody
	stage string
}

func (d recoveryFailure) write(raw []byte) error {
	if d.stage == "before-write" {
		return errors.New("write unavailable")
	}
	if err := d.sessionCustody.write(raw); err != nil {
		return err
	}
	if d.stage == "after-write" {
		return errors.New("lost write confirmation")
	}
	return nil
}
func (d recoveryFailure) clearSession(hash string) error {
	if d.stage == "before-clear" {
		return errors.New("clear unavailable")
	}
	if err := d.sessionCustody.clearSession(hash); err != nil {
		return err
	}
	if d.stage == "after-clear" {
		return errors.New("lost clear confirmation")
	}
	return nil
}
func TestSessionRepairCrashStagesRetryWithoutDroppingRestrictions(t *testing.T) {
	for _, stage := range []string{"before-write", "after-write", "before-clear", "after-clear"} {
		t.Run(stage, func(t *testing.T) {
			f := newFixture(t)
			f.claim(t)
			f.crash(t)
			v := f.inspectSession(t)
			a := f.sessionApproval(t, v)
			s, disk, session, hash, err := openSessionReview(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			broken := recoveryFailure{disk, stage}
			s.disk = broken
			_, err = recoverSession(s, broken, session, hash, a)
			_ = disk.close(false)
			if err == nil {
				t.Fatal("injected failure lost")
			}
			after := f.inspectSession(t)
			if stage == "before-write" {
				if after.State.Epoch != 0 || after.Session == nil {
					t.Fatal("failed prewrite changed state")
				}
			} else {
				if after.State.Epoch != 1 || len(after.State.Holds) != 1 {
					t.Fatal("ambiguous repair lost required hold")
				}
			}
			r, err := RecoverSession(f.cfg, a)
			if err != nil {
				t.Fatal("same approved repair did not retry", err)
			}
			final := f.inspectSession(t)
			if final.Session != nil || final.State.Epoch != 1 || len(final.State.Holds) != 1 || len(final.State.SessionRecoveries) != 1 || final.State.Holds[0].ID != r.HoldID {
				t.Fatal("repair retry duplicated or dropped restriction")
			}
		})
	}
}

func TestOfflineInspectionDoesNotInitializeOrInterfereWithLiveWriter(t *testing.T) {
	f := newFixture(t)
	if _, err := InspectSession(f.cfg); err == nil {
		t.Fatal("offline inspect accessed live writer")
	}
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := f.inspectSession(t)
	after := f.inspectSession(t)
	if before.Session != nil || after.State.Hash != before.State.Hash || after.State.Revision != before.State.Revision {
		t.Fatal("read-only inspection created state/session mutation")
	}
	cfg := f.cfg
	cfg.Directory = t.TempDir()
	os.Chmod(cfg.Directory, 0700)
	if _, err := InspectSession(cfg); err == nil {
		t.Fatal("inspection initialized missing state")
	}
	entries, err := os.ReadDir(cfg.Directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed inspection wrote files", err)
	}
}

func TestLegacySessionRepairAndReceiptTampering(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	f.crash(t)
	if err := os.WriteFile(filepath.Join(f.cfg.Directory, sessionName), []byte("xhelix.native-control.active.v1\n"+f.cfg.Target+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	v := f.inspectSession(t)
	if v.Session.Version != 0 {
		t.Fatal("legacy session not identified")
	}
	if err := ValidateSessionInspection(f.cfg, v); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverSession(f.cfg, f.sessionApproval(t, v)); err != nil {
		t.Fatal(err)
	}
	state := f.inspectSession(t).State
	state.Holds = nil
	state.Hash = hashState(state)
	raw, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(f.cfg.Directory, stateName), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(f.cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("receipt accepted after its protective hold was removed")
	}
}
