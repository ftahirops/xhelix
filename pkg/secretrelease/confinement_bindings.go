package secretrelease

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func confinementLaunchSignatureDomain(version int) string {
	if version == 2 {
		return "xhelix.confinement.launch-signature.v2"
	}
	return "xhelix.confinement.launch-signature.v1"
}
func validateConfinementV2Config(cfg AppArmorConfinementConfig) error {
	if len(cfg.RoleFloors) == 0 {
		if len(cfg.BindingKeys) > 0 || cfg.BindingStoreDirectory != "" {
			return fmt.Errorf("binding authority requires explicit measured role floors")
		}
		return nil
	}
	if len(cfg.RoleFloors) > 64 || len(cfg.BindingKeys) == 0 || len(cfg.BindingKeys) > 64 || !bootstrapPath(cfg.BindingStoreDirectory) {
		return fmt.Errorf("bounded measured floors, separate deployment keys and protected binding store required")
	}
	keys := map[string]bool{}
	for _, key := range cfg.PolicyKeys {
		keys[string(key)] = true
	}
	for _, key := range cfg.LauncherKeys {
		keys[string(key)] = true
	}
	for name, key := range cfg.BindingKeys {
		if !bounded(name, 128) || len(key) != 32 || keys[string(key)] {
			return fmt.Errorf("binding signer must differ from policy and launcher authority")
		}
		keys[string(key)] = true
	}
	uids := map[uint32]workloadidentity.Scope{}
	profiles := map[string]workloadidentity.Scope{}
	seen := map[string]bool{}
	for _, p := range cfg.Policies {
		uids[p.Policy.Binding.UID] = p.Policy.Binding.Scope
		profiles[p.Policy.Profile] = p.Policy.Binding.Scope
	}
	for _, s := range cfg.RoleFloors {
		f := s.Floor
		if err := VerifyConfinementRoleFloor(s, cfg.PolicyKeys, time.Now()); err != nil {
			return err
		}
		if f.Role.NodeID != cfg.NodeID || f.Role.BootID != cfg.BootID || len(cfg.LauncherKeys[f.LauncherSigner]) != 32 {
			return fmt.Errorf("role floor target or approved launcher mismatch")
		}
		digest := ConfinementRoleFloorDigest(f)
		if seen[digest] {
			return fmt.Errorf("duplicate role floor")
		}
		seen[digest] = true
		if scope, ok := uids[f.Role.UID]; ok && scope != f.Role.Scope {
			return fmt.Errorf("distinct role floors require distinct UIDs")
		}
		uids[f.Role.UID] = f.Role.Scope
		if scope, ok := profiles[f.Profile]; ok && scope != f.Role.Scope {
			return fmt.Errorf("distinct role floors require distinct profiles")
		}
		profiles[f.Profile] = f.Role.Scope
	}
	return nil
}
func confinementKernelPolicies(cfg AppArmorConfinementConfig) []SignedConfinementPolicy {
	out := append([]SignedConfinementPolicy(nil), cfg.Policies...)
	for _, s := range cfg.RoleFloors {
		f := s.Floor
		out = append(out, SignedConfinementPolicy{Policy: ConfinementPolicy{Version: 2, Binding: floorRoleBinding(f, ""), Profile: f.Profile, ProfileDirectory: f.ProfileDirectory, KernelSHA256: f.KernelSHA256, Contract: f.Contract, IssuedAt: f.IssuedAt, ExpiresAt: f.ExpiresAt}})
	}
	return out
}
func (c *AppArmorConfinement) roleFloorLocked(digest string) (ConfinementRoleFloor, bool) {
	for _, s := range c.cfg.RoleFloors {
		if ConfinementRoleFloorDigest(s.Floor) == digest {
			return s.Floor, true
		}
	}
	return ConfinementRoleFloor{}, false
}
func (c *AppArmorConfinement) checkBindingsLocked() error {
	if c.bindingErr != nil {
		return c.bindingErr
	}
	if c.bindingDisk == nil {
		return fmt.Errorf("measured binding custody missing")
	}
	if err := c.bindingDisk.check(); err != nil {
		c.failBindingsLocked(err)
		return c.bindingErr
	}
	now := time.Now()
	for _, s := range c.cfg.RoleFloors {
		if now.Before(s.Floor.IssuedAt) || !now.Before(s.Floor.ExpiresAt) {
			return fmt.Errorf("measured role floor outside approved lifetime")
		}
	}
	return nil
}
func (c *AppArmorConfinement) failBindingsLocked(err error) {
	c.bindingErr = fmt.Errorf("measured binding state unavailable: %w", err)
	if c.bindingDisk != nil {
		c.bindingDisk.fail()
	}
	for _, active := range c.bindingActive {
		for _, cancel := range active {
			cancel()
		}
	}
}
func (c *AppArmorConfinement) BindingState() (ConfinementBindingState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	return c.BindingStateContext(ctx)
}

// SetNativeAdmissionCommitCheck installs a lock-free visibility check. It must
// be wired before serving admission or release requests.
func (c *AppArmorConfinement) SetNativeAdmissionCommitCheck(check func(string) bool) {
	if c != nil {
		c.nativeAdmissionCommitted = check
	}
}

func (c *AppArmorConfinement) BindingStateContext(ctx context.Context) (ConfinementBindingState, error) {
	if c == nil || ctx == nil {
		return ConfinementBindingState{}, fmt.Errorf("confinement unavailable")
	}
	unlockRead, err := c.lockReadContext(ctx)
	if err != nil {
		return ConfinementBindingState{}, err
	}
	defer unlockRead()
	unlockBindings, err := c.lockBindingsContext(ctx)
	if err != nil {
		return ConfinementBindingState{}, err
	}
	defer unlockBindings()
	if err := c.checkBindingsLocked(); err != nil {
		return ConfinementBindingState{}, err
	}
	for _, record := range c.bindingState.Records {
		if record.Retirement == nil && record.AdmissionTransaction != "" && (c.nativeAdmissionCommitted == nil || !c.nativeAdmissionCommitted(record.AdmissionTransaction)) {
			return ConfinementBindingState{}, fmt.Errorf("native launch admission transaction is pending registry commit")
		}
	}
	return cloneBindingState(c.bindingState), nil
}
func validateBindingUnderFloor(a ConfinementBindingApproval, f ConfinementRoleFloor) error {
	if a.FloorDigest != ConfinementRoleFloorDigest(f) || a.Binding != floorRoleBinding(f, a.Binding.ManifestHash) || a.IssuedAt.Before(f.IssuedAt) || a.ExpiresAt.After(f.ExpiresAt) {
		return fmt.Errorf("exact dynamic binding exceeds independently approved role floor")
	}
	return nil
}
func (c *AppArmorConfinement) ApplyBinding(ctx context.Context, s SignedConfinementBinding) error {
	return c.applyBinding(ctx, s, "")
}

// ApplyBindingForNativeAdmission persists a binding tied to one prepared
// workload identity. Exact retries are idempotent, including after a crash.
func (c *AppArmorConfinement) ApplyBindingForNativeAdmission(ctx context.Context, s SignedConfinementBinding, tx string) error {
	want := workloadidentity.NativeAdmissionTransactionID(s.Approval.Binding.ManifestHash, ConfinementBindingDigest(s))
	if tx == "" || tx != want {
		return fmt.Errorf("native binding transaction mismatch")
	}
	return c.applyBinding(ctx, s, tx)
}

func (c *AppArmorConfinement) applyBinding(ctx context.Context, s SignedConfinementBinding, tx string) error {
	if c == nil || ctx == nil {
		return fmt.Errorf("explicit binding admission required")
	}
	unlockRead, err := c.lockReadContext(ctx)
	if err != nil {
		return err
	}
	defer unlockRead()
	unlockBindings, err := c.lockBindingsContext(ctx)
	if err != nil {
		return err
	}
	defer unlockBindings()
	if c.closing.Load() || c.closed {
		return fmt.Errorf("confinement closing")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.checkBindingsLocked(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := VerifyConfinementBinding(s, c.cfg.BindingKeys, now); err != nil {
		return err
	}
	a := s.Approval
	f, ok := c.roleFloorLocked(a.FloorDigest)
	if !ok {
		return fmt.Errorf("independent role floor missing")
	}
	if err := validateBindingUnderFloor(a, f); err != nil {
		return err
	}
	if tx != "" {
		for _, record := range c.bindingState.Records {
			if record.Admission.Approval.SessionNonce == a.SessionNonce || record.Admission.Approval.Process == a.Process {
				if record.AdmissionTransaction == tx && record.Admission == s {
					return nil
				}
				return fmt.Errorf("process lifetime or session nonce already admitted or retired")
			}
		}
	}
	if a.ExpectedRevision != c.bindingState.Revision || a.ExpectedHash != c.bindingState.Hash {
		return fmt.Errorf("stale binding state approval")
	}
	active := 0
	for _, r := range c.bindingState.Records {
		if r.Admission.Approval.SessionNonce == a.SessionNonce || r.Admission.Approval.Process == a.Process {
			return fmt.Errorf("process lifetime or session nonce already admitted or retired")
		}
		if r.Retirement == nil {
			active++
		}
	}
	if active >= maxActiveConfinementBindings || len(c.bindingState.Records) >= maxConfinementBindings {
		return fmt.Errorf("confinement binding history full; explicit archive/provisioning required")
	}
	next := cloneBindingState(c.bindingState)
	next.Revision++
	if next.Revision == 0 {
		return fmt.Errorf("binding revision exhausted")
	}
	next.Records = append(next.Records, ConfinementBindingRecord{Admission: s, AdmittedAt: now, AdmittedRevision: next.Revision, AdmissionTransaction: tx})
	next.Hash = bindingStateHash(next)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.bindingDisk.write(next); err != nil {
		c.failBindingsLocked(err)
		return c.bindingErr
	}
	c.bindingState = next
	return nil
}

// VerifyAdmissionBindingContext reads back the exact persisted transition;
// callers must do this after Apply because a failed fsync may be ambiguous.
func (c *AppArmorConfinement) VerifyAdmissionBindingContext(ctx context.Context, s SignedConfinementBinding, tx string) error {
	if c == nil || ctx == nil || tx == "" || tx != workloadidentity.NativeAdmissionTransactionID(s.Approval.Binding.ManifestHash, ConfinementBindingDigest(s)) {
		return fmt.Errorf("exact native binding transaction required")
	}
	unlockRead, err := c.lockReadContext(ctx)
	if err != nil {
		return err
	}
	defer unlockRead()
	unlockBindings, err := c.lockBindingsContext(ctx)
	if err != nil {
		return err
	}
	defer unlockBindings()
	if err := c.checkBindingsLocked(); err != nil {
		return err
	}
	for _, record := range c.bindingState.Records {
		if record.AdmissionTransaction == tx && record.Admission == s && record.Retirement == nil {
			return nil
		}
	}
	return fmt.Errorf("exact durable native confinement binding not found")
}
func (c *AppArmorConfinement) RetireBinding(ctx context.Context, s SignedConfinementRetirement) error {
	if c == nil || ctx == nil {
		return fmt.Errorf("explicit binding retirement required")
	}
	unlockRead, err := c.lockReadContext(ctx)
	if err != nil {
		return err
	}
	defer unlockRead()
	unlockBindings, err := c.lockBindingsContext(ctx)
	if err != nil {
		return err
	}
	defer unlockBindings()
	if c.closing.Load() || c.closed {
		return fmt.Errorf("confinement closing")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.checkBindingsLocked(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := verifyConfinementRetirement(s, c.cfg.BindingKeys, now); err != nil {
		return err
	}
	a := s.Retirement
	if a.NodeID != c.cfg.NodeID || a.BootID != c.cfg.BootID || a.ExpectedRevision != c.bindingState.Revision || a.ExpectedHash != c.bindingState.Hash {
		return fmt.Errorf("stale or foreign binding retirement")
	}
	next := cloneBindingState(c.bindingState)
	found := -1
	for i, r := range next.Records {
		p := r.Admission.Approval
		if p.SessionNonce == a.SessionNonce && p.Process == a.Process && p.FloorDigest == a.FloorDigest {
			if r.Retirement != nil {
				return fmt.Errorf("binding already retired")
			}
			found = i
			break
		}
	}
	if found < 0 {
		return fmt.Errorf("exact admitted binding missing")
	}
	// Withdraw first: a signed retirement whose persistence later fails must not
	// leave the previously admitted process serving secrets.
	for _, cancel := range c.bindingActive[a.SessionNonce] {
		cancel()
	}
	next.Revision++
	if next.Revision == 0 {
		return fmt.Errorf("binding revision exhausted")
	}
	next.Records[found].Retirement = &s
	next.Records[found].RetiredAt = now
	next.Records[found].RetiredRevision = next.Revision
	next.Hash = bindingStateHash(next)
	if err := c.bindingDisk.write(next); err != nil {
		c.failBindingsLocked(err)
		return c.bindingErr
	}
	c.bindingState = next
	return nil
}
func (c *AppArmorConfinement) validateBindingState(state ConfinementBindingState) error {
	if state.Version != 2 || !hexValue(state.Instance, 64) || state.NodeID != c.cfg.NodeID || state.BootID != c.cfg.BootID || state.Revision == 0 || len(state.Records) > maxConfinementBindings || state.Records == nil || bindingStateHash(state) != state.Hash {
		return fmt.Errorf("invalid retained binding state")
	}
	type event struct {
		revision uint64
		index    int
		retire   bool
	}
	events := []event{}
	seen := map[string]bool{}
	processes := map[workloadidentity.ProcessRef]bool{}
	for i, r := range state.Records {
		a := r.Admission.Approval
		if err := VerifyConfinementBinding(r.Admission, c.cfg.BindingKeys, r.AdmittedAt); err != nil {
			return err
		}
		f, ok := c.roleFloorLocked(a.FloorDigest)
		if !ok {
			return fmt.Errorf("retained binding floor missing")
		}
		if err := validateBindingUnderFloor(a, f); err != nil {
			return err
		}
		if seen[a.SessionNonce] || processes[a.Process] || r.AdmittedRevision < 2 || (r.Retirement == nil) != (r.RetiredAt.IsZero()) || (r.Retirement == nil) != (r.RetiredRevision == 0) || (r.AdmissionTransaction != "" && r.AdmissionTransaction != workloadidentity.NativeAdmissionTransactionID(a.Binding.ManifestHash, ConfinementBindingDigest(r.Admission))) {
			return fmt.Errorf("invalid retained binding identity")
		}
		seen[a.SessionNonce] = true
		processes[a.Process] = true
		events = append(events, event{r.AdmittedRevision, i, false})
		if r.Retirement != nil {
			t := r.Retirement.Retirement
			if verifyConfinementRetirement(*r.Retirement, c.cfg.BindingKeys, r.RetiredAt) != nil || t.NodeID != state.NodeID || t.BootID != state.BootID || t.Process != a.Process || t.SessionNonce != a.SessionNonce || t.FloorDigest != a.FloorDigest || r.RetiredRevision <= r.AdmittedRevision || r.RetiredAt.Before(r.AdmittedAt) {
				return fmt.Errorf("invalid retained retirement")
			}
			events = append(events, event{r.RetiredRevision, i, true})
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].revision < events[j].revision })
	rebuilt := ConfinementBindingState{Instance: state.Instance, Version: 2, NodeID: state.NodeID, BootID: state.BootID, Revision: 1, Records: []ConfinementBindingRecord{}}
	rebuilt.Hash = bindingStateHash(rebuilt)
	for _, e := range events {
		r := state.Records[e.index]
		expectedRevision, expectedHash := r.Admission.Approval.ExpectedRevision, r.Admission.Approval.ExpectedHash
		if e.retire {
			expectedRevision = r.Retirement.Retirement.ExpectedRevision
			expectedHash = r.Retirement.Retirement.ExpectedHash
		}
		if e.revision != rebuilt.Revision+1 || expectedRevision != rebuilt.Revision || expectedHash != rebuilt.Hash {
			return fmt.Errorf("binding history revision/hash chain differs")
		}
		if !e.retire {
			r.Retirement = nil
			r.RetiredAt = time.Time{}
			r.RetiredRevision = 0
			rebuilt.Records = append(rebuilt.Records, r)
		} else {
			found := false
			for i := range rebuilt.Records {
				if rebuilt.Records[i].Admission.Approval.SessionNonce == r.Admission.Approval.SessionNonce {
					rebuilt.Records[i] = r
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("retirement before admission")
			}
		}
		rebuilt.Revision = e.revision
		rebuilt.Hash = bindingStateHash(rebuilt)
	}
	if rebuilt.Revision != state.Revision || rebuilt.Hash != state.Hash {
		return fmt.Errorf("binding state lacks complete signed transition history")
	}
	return nil
}
func (c *AppArmorConfinement) measuredBindingLocked(ctx context.Context, id workloadidentity.ObservedProcess, g Grant, digest string) (SignedConfinementBinding, SignedConfinementLaunch, error) {
	var empty SignedConfinementBinding
	var noLaunch SignedConfinementLaunch
	stageConfinementAudit(ctx, "measured_binding_state")
	if err := c.checkBindingsLocked(); err != nil {
		return empty, noLaunch, err
	}
	stageConfinementAudit(ctx, "measured_role_floor")
	if g.Version != 2 || g.RoleFloorDigest != digest {
		return empty, noLaunch, fmt.Errorf("exact measured v2 grant required")
	}
	f, ok := c.roleFloorLocked(digest)
	if !ok {
		return empty, noLaunch, fmt.Errorf("measured role floor missing")
	}
	stageConfinementAudit(ctx, "measured_binding_identity")
	w := id.Workload
	expected := ConfinementBinding{NodeID: id.NodeID, BootID: id.BootID, Scope: g.Binding.Scope, Generation: w.Generation, DeploymentDigest: w.DeploymentDigest, ManifestHash: w.ManifestHash, UID: id.Observation.UID}
	if !w.Authenticated || id.Observation.Ambiguous || id.Observation.ProcessRef != g.Process || id.Observation.BootID != id.BootID || expected != floorRoleBinding(f, w.ManifestHash) || g.Binding.NodeID != expected.NodeID || g.Binding.BootID != expected.BootID || g.Binding.Generation != expected.Generation || g.Binding.DeploymentDigest != expected.DeploymentDigest || g.Binding.ManifestHash != expected.ManifestHash || g.Binding.UID != expected.UID || expected.Scope.Organization != w.Organization || expected.Scope.Tenant != w.Tenant || expected.Scope.Application != w.Application || expected.Scope.Role != w.Role || w.BindingRole != w.Role {
		return empty, noLaunch, fmt.Errorf("measured grant/registry binding differs from independent floor")
	}
	stageConfinementAudit(ctx, "measured_binding_active_admission")
	var signed SignedConfinementBinding
	found := false
	for _, r := range c.bindingState.Records {
		a := r.Admission.Approval
		if r.Retirement == nil && (r.AdmissionTransaction == "" || c.nativeAdmissionCommitted != nil && c.nativeAdmissionCommitted(r.AdmissionTransaction)) && a.Process == g.Process && a.Binding == expected && a.FloorDigest == digest {
			signed = r.Admission
			found = true
			break
		}
	}
	if !found {
		return empty, noLaunch, fmt.Errorf("exact active deployment binding missing")
	}
	stageConfinementAudit(ctx, "measured_binding_signature")
	if err := VerifyConfinementBinding(signed, c.cfg.BindingKeys, time.Now()); err != nil {
		return empty, noLaunch, err
	}
	stageConfinementAudit(ctx, "measured_receipt_read")
	launch, err := c.kernel.receipt(g.Process)
	if err != nil {
		return empty, noLaunch, err
	}
	p := launch.Launch
	e := p.Evidence
	signature := launch.Signature
	unsigned := launch
	unsigned.Signature = ""
	stageConfinementAudit(ctx, "measured_receipt_version")
	if p.Version != 2 || p.Method != ConfinementMeasuredLaunchMethod || e == nil || launch.Signer != f.LauncherSigner {
		return empty, noLaunch, fmt.Errorf("measured v2 launch evidence required; legacy fallback forbidden")
	}
	stageConfinementAudit(ctx, "measured_receipt_signature")
	if err := verifyConfinementSignature(confinementLaunchSignatureDomain(2), unsigned, launch.Signer, signature, c.cfg.LauncherKeys); err != nil {
		return empty, noLaunch, err
	}
	a := signed.Approval
	now := time.Now()
	stageConfinementAudit(ctx, "measured_receipt_supervisors")
	if err := validateConfinementSupervisors(e, a.Process); err != nil {
		return empty, noLaunch, err
	}
	stageConfinementAudit(ctx, "measured_receipt_binding_evidence")
	if p.Binding != expected || p.Process != a.Process || p.StartTicks != a.StartTicks || p.PolicyDigest != digest || p.IssuedAt.Before(a.IssuedAt) || now.Before(p.IssuedAt) || !now.Before(p.ExpiresAt) || p.ExpiresAt.After(a.ExpiresAt) || e.FloorDigest != digest || e.BindingDigest != ConfinementBindingDigest(signed) || e.SessionNonce != a.SessionNonce || e.HelperSHA256 != f.HelperSHA256 || e.AppSHA256 != f.AppSHA256 || e.ExeInode == 0 || !e.NoNewPrivileges || e.ExecMethod != ConfinementPinnedExecMethod || e.RealUID != f.Role.UID || e.EffectiveUID != f.Role.UID || e.SavedUID != f.Role.UID || e.FilesystemUID != f.Role.UID || e.RealGID != f.Role.GID || e.EffectiveGID != f.Role.GID || e.SavedGID != f.Role.GID || e.FilesystemGID != f.Role.GID || e.CapEffective|e.CapPermitted|e.CapInheritable|e.CapAmbient|e.CapBounding != 0 {
		return empty, noLaunch, fmt.Errorf("measured launcher receipt differs from approved exact origin")
	}
	stageConfinementAudit(ctx, "measured_binding_verified")
	return signed, launch, nil
}
func (c *AppArmorConfinement) withMeasuredReleaseLocked(ctx context.Context, id workloadidentity.ObservedProcess, g Grant, action func(context.Context) error) error {
	// The exact floor is selected from a v2 receipt only as a lookup hint. Neither
	// it nor locally measured hashes create authority; signed state and floor do.
	stageConfinementAudit(ctx, "measured_receipt_floor_lookup")
	receipt, err := c.kernel.receipt(g.Process)
	if err != nil {
		return err
	}
	if receipt.Launch.Version != 2 || receipt.Launch.Evidence == nil {
		return fmt.Errorf("measured v2 launch required")
	}
	digest := receipt.Launch.Evidence.FloorDigest
	unlockBindings, err := c.lockBindingsContext(ctx)
	if err != nil {
		return err
	}
	signed, launch, err := c.measuredBindingLocked(ctx, id, g, digest)
	if err != nil {
		unlockBindings()
		return err
	}
	stageConfinementAudit(ctx, "measured_admission_registration")
	f, _ := c.roleFloorLocked(digest)
	combined, cancelRoot := intersectAdmission(ctx, c.ctx)
	defer cancelRoot()
	deadline := g.ExpiresAt
	for _, d := range []time.Time{signed.Approval.ExpiresAt, launch.Launch.ExpiresAt, f.ExpiresAt, id.BindingExpiresAt} {
		if d.IsZero() {
			unlockBindings()
			return fmt.Errorf("bounded measured admission required")
		}
		if d.Before(deadline) {
			deadline = d
		}
	}
	admitted, cancel := context.WithDeadline(combined, deadline)
	defer cancel()
	activeCallbacks := 0
	for _, set := range c.bindingActive {
		activeCallbacks += len(set)
	}
	if activeCallbacks >= 128 {
		unlockBindings()
		return fmt.Errorf("measured confinement callback capacity exhausted")
	}
	c.bindingSerial++
	serial := c.bindingSerial
	if serial == 0 {
		unlockBindings()
		return fmt.Errorf("binding callback serial exhausted")
	}
	nonce := signed.Approval.SessionNonce
	if c.bindingActive[nonce] == nil {
		c.bindingActive[nonce] = map[uint64]context.CancelFunc{}
	}
	c.bindingActive[nonce][serial] = cancel
	unlockBindings()
	defer func() {
		c.bindingsMu.Lock()
		delete(c.bindingActive[nonce], serial)
		if len(c.bindingActive[nonce]) == 0 {
			delete(c.bindingActive, nonce)
		}
		c.bindingsMu.Unlock()
	}()
	policy := ConfinementPolicy{Version: 2, Binding: signed.Approval.Binding, Profile: f.Profile, ProfileDirectory: f.ProfileDirectory, KernelSHA256: f.KernelSHA256, Contract: f.Contract, IssuedAt: f.IssuedAt, ExpiresAt: f.ExpiresAt}
	stageConfinementAudit(ctx, "confinement_kernel_boundary")
	return c.kernel.withPeer(admitted, id, launch.Launch, policy, func(stable context.Context) error {
		if stable == nil {
			return fmt.Errorf("measured context required")
		}
		if err := admitted.Err(); err != nil {
			return err
		}
		if err := stable.Err(); err != nil {
			return err
		}

		token := &measuredAdmissionToken{provider: c, original: stable, grant: measuredAdmissionDigest(g), identity: measuredAdmissionDigest(id), nonce: nonce, serial: serial}
		token.live.Store(true)
		defer token.live.Store(false)
		return action(measuredAdmissionContext{Context: stable, token: token})
	})
}

// ValidateBinding performs pure authority/state preflight before a daemon
// mutates registry intent. ApplyBinding repeats all checks at durable commit.
func (c *AppArmorConfinement) ValidateBinding(ctx context.Context, s SignedConfinementBinding) error {
	if c == nil || ctx == nil {
		return fmt.Errorf("explicit measured binding required")
	}
	unlockRead, err := c.lockReadContext(ctx)
	if err != nil {
		return err
	}
	defer unlockRead()
	unlockBindings, err := c.lockBindingsContext(ctx)
	if err != nil {
		return err
	}
	defer unlockBindings()
	if c.closing.Load() || c.closed {
		return fmt.Errorf("confinement closing")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.checkBindingsLocked(); err != nil {
		return err
	}
	if err := VerifyConfinementBinding(s, c.cfg.BindingKeys, time.Now()); err != nil {
		return err
	}
	a := s.Approval
	f, ok := c.roleFloorLocked(a.FloorDigest)
	if !ok {
		return fmt.Errorf("independent role floor missing")
	}
	if err := validateBindingUnderFloor(a, f); err != nil {
		return err
	}
	if a.ExpectedRevision != c.bindingState.Revision || a.ExpectedHash != c.bindingState.Hash {
		return fmt.Errorf("stale binding admission")
	}
	active := 0
	for _, r := range c.bindingState.Records {
		if r.Admission.Approval.SessionNonce == a.SessionNonce || r.Admission.Approval.Process == a.Process {
			return fmt.Errorf("binding process/session already used")
		}
		if r.Retirement == nil {
			active++
		}
	}
	if len(c.bindingState.Records) >= maxConfinementBindings || active >= maxActiveConfinementBindings {
		return fmt.Errorf("binding history capacity exhausted")
	}
	return nil
}

func (c *AppArmorConfinement) lockReadContext(ctx context.Context) (func(), error) {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.closing.Load() {
			return nil, fmt.Errorf("confinement closing")
		}
		if c.mu.TryRLock() {
			if c.closed {
				c.mu.RUnlock()
				return nil, fmt.Errorf("confinement closed")
			}
			return c.mu.RUnlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
func (c *AppArmorConfinement) lockBindingsContext(ctx context.Context) (func(), error) {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.closing.Load() {
			return nil, fmt.Errorf("confinement closing")
		}
		if c.bindingsMu.TryLock() {
			return c.bindingsMu.Unlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
