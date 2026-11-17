//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func validateApproval(cfg Config, req ApprovalRequest, a Approval, at time.Time) error {
	if err := secretrelease.VerifyConfinementBinding(a.Binding, cfg.BindingKeys, at); err != nil {
		return err
	}
	floor := cfg.Floor.Floor
	approval := a.Binding.Approval
	m := a.Manifest.Manifest
	if approval.FloorDigest != secretrelease.ConfinementRoleFloorDigest(floor) || approval.Process != req.Process || approval.StartTicks != req.StartTicks || approval.SessionNonce != req.SessionNonce || approval.ExpiresAt.After(floor.ExpiresAt) {
		return fmt.Errorf("independent binding differs from parked launch")
	}
	expected := secretrelease.ConfinementBinding{NodeID: floor.Role.NodeID, BootID: floor.Role.BootID, Scope: floor.Role.Scope, Generation: floor.Role.Generation, DeploymentDigest: floor.Role.DeploymentDigest, UID: floor.Role.UID}
	expected.ManifestHash = approval.Binding.ManifestHash
	if approval.Binding != expected {
		return fmt.Errorf("binding exceeds independently signed role floor")
	}
	if req.EgressPolicy == nil {
		if a.EgressPolicy != nil || m.EgressPolicySHA256 != "" {
			return fmt.Errorf("workload manifest introduced an unprepared egress policy")
		}
	} else {
		r := *req.EgressPolicy
		if !r.Verified() || r.Binary != cfg.EgressPolicyBinary || r.CGroupID != req.Process.CgroupID || r.FloorDigest != approval.FloorDigest || !exactHex(r.PolicySHA256, 64) || m.EgressPolicySHA256 != r.PolicySHA256 || a.EgressPolicy == nil || *a.EgressPolicy != r {
			return fmt.Errorf("signed workload intent does not bind the exact prearmed egress policy")
		}
	}
	if cfg.WorkloadPolicy.Version != 1 || m.Version != 1 || m.NodeID != expected.NodeID || m.BootID != expected.BootID || m.Scope != expected.Scope || m.Role != expected.Scope.Role || m.Generation != expected.Generation || m.DeploymentDigest != expected.DeploymentDigest || m.Action != "bind" || m.Sequence == 0 || len(m.Processes) != 1 || m.Processes[0] != req.Process || (m.Sequence == 1 && m.PreviousHash != "") || (m.Sequence > 1 && !exactHex(m.PreviousHash, 64)) || m.ExpiresAt.Sub(m.IssuedAt) > 24*time.Hour || m.IssuedAt.IsZero() || at.Before(m.IssuedAt) || !at.Before(m.ExpiresAt) || m.ExpiresAt.After(floor.ExpiresAt) || expected.ManifestHash != workloadidentity.Hash(a.Manifest) {
		return fmt.Errorf("signed workload intent differs from exact approved launch")
	}
	grant, ok := cfg.WorkloadPolicy.Signers[a.Manifest.Signer]
	if !ok || len(grant.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("independent workload signer required")
	}
	signature, err := base64.StdEncoding.DecodeString(a.Manifest.Signature)
	unsigned := a.Manifest
	unsigned.Signature = ""
	raw, marshalErr := json.Marshal(unsigned)
	if err != nil || marshalErr != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(grant.PublicKey, append([]byte("xhelix.workload.intent.v1\x00"), raw...), signature) {
		return fmt.Errorf("invalid independent workload signature")
	}
	allowed := false
	for _, f := range grant.Floors {
		if f.Scope == m.Scope && f.BootID == m.BootID {
			for _, cg := range f.CgroupIDs {
				allowed = allowed || cg == req.Process.CgroupID
			}
		}
	}
	if !allowed {
		return fmt.Errorf("workload intent exceeds independent cgroup floor")
	}
	return nil
}

func exactHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
