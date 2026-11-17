package model

import (
	"encoding/hex"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// NativeReplicaIdentity preserves the exact independently authenticated
// workload-V2 lifetime and current intent anchors behind a process observation.
// It is metadata, not a signature verifier or a kernel/native release gate.
// Only the trusted registry/ledger join may set WorkloadContext.Authenticated.
// Request/job/module attribution requires the separate versioned runtime
// report join; that report still does not establish module integrity or effect.
type NativeReplicaIdentity struct {
	Version                  int    `json:"version"`
	NodeID                   string `json:"node_id"`
	BootID                   string `json:"boot_id"`
	Organization             string `json:"organization"`
	Tenant                   string `json:"tenant"`
	Application              string `json:"application"`
	Role                     string `json:"role"`
	DeploymentDigest         string `json:"deployment_digest"`
	Generation               uint64 `json:"generation"`
	RoleEpoch                uint64 `json:"role_epoch"`
	BindingID                string `json:"binding_id"`
	GenerationApprovalDigest string `json:"generation_approval_digest"`
	LifetimeAdmissionDigest  string `json:"lifetime_admission_digest"`
	LeaseDigest              string `json:"lease_digest"`
	MigrationDigest          string `json:"migration_digest"`
	RoleLeaseDigest          string `json:"role_lease_digest"`
	LedgerInstance           string `json:"ledger_instance"`
	LedgerRevision           uint64 `json:"ledger_revision"`
	RegistryRevision         uint64 `json:"registry_revision"`
	PID                      uint32 `json:"pid"`
	UID                      uint32 `json:"uid"`
	CGroupID                 uint64 `json:"cgroup_id"`
	ProcessStartBootNS       uint64 `json:"process_start_boot_ns"`
	EventBootNS              uint64 `json:"event_boot_ns"`
	ValidatedAtBootNS        uint64 `json:"validated_at_boot_ns"`
}

// ReplicaRuntimeReportIdentity is an in-memory receipt that the runtime V2
// receiver verified a report and joined its process assertion to a current
// native replica lifetime. JSON and tags cannot recreate it. It is attribution
// evidence only; the adapter's module/workflow report is not independently
// measured or proof that the reported operation executed.
type ReplicaRuntimeReportIdentity struct {
	Version                  int    `json:"-"`
	BindingID                string `json:"-"`
	RoleEpoch                uint64 `json:"-"`
	Generation               uint64 `json:"-"`
	GenerationApprovalDigest string `json:"-"`
	LifetimeAdmissionDigest  string `json:"-"`
	Session                  string `json:"-"`
	ExecutionID              string `json:"-"`
	BeginSequence            uint64 `json:"-"`
	Sequence                 uint64 `json:"-"`
	ReportEventBootNS        uint64 `json:"-"`
	ReportHash               string `json:"-"`
}

func nativeReplicaText(v string, max int) bool {
	return v != "" && len(v) <= max && utf8.ValidString(v) && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}
func nativeReplicaHex(v string, length int) bool {
	if len(v) != length || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func nativeReplicaBoot(v string) bool {
	return len(v) == 36 && v[8] == '-' && v[13] == '-' && v[18] == '-' && v[23] == '-' && nativeReplicaHex(strings.ReplaceAll(v, "-", ""), 32)
}

func nativeReplicaMatchesEvent(p *NativeReplicaIdentity, w *WorkloadContext, e Event) bool {
	if !nativeReplicaIdentityMatchesWorkload(p, w) {
		return false
	}
	k := e.KernelIdentity
	return k != nil && k.Observed && k.BootID == p.BootID && k.StartBootNS == p.ProcessStartBootNS && k.EventBootNS == p.EventBootNS && e.PID == p.PID && e.UID == p.UID && e.CGroupID == p.CGroupID
}

func nativeReplicaIdentityMatchesWorkload(p *NativeReplicaIdentity, w *WorkloadContext) bool {
	if p == nil || w == nil || p.Version != 2 || !nativeReplicaText(p.NodeID, 128) || !nativeReplicaBoot(p.BootID) || !nativeReplicaText(p.Organization, 256) || !nativeReplicaText(p.Tenant, 256) || !nativeReplicaText(p.Application, 256) || !nativeReplicaText(p.Role, 128) || !strings.HasPrefix(p.DeploymentDigest, "sha256:") || !nativeReplicaHex(strings.TrimPrefix(p.DeploymentDigest, "sha256:"), 64) || p.Generation == 0 || p.RoleEpoch == 0 || p.RegistryRevision == 0 || p.LedgerRevision == 0 || p.PID <= 1 || p.PID > 1<<31-1 || p.UID == 0 || p.CGroupID == 0 || p.ProcessStartBootNS == 0 || p.EventBootNS < p.ProcessStartBootNS || p.ValidatedAtBootNS < p.EventBootNS || p.ValidatedAtBootNS-p.EventBootNS > uint64(30*time.Second) {
		return false
	}
	for _, digest := range []string{p.BindingID, p.GenerationApprovalDigest, p.LifetimeAdmissionDigest, p.LeaseDigest, p.MigrationDigest, p.RoleLeaseDigest, p.LedgerInstance} {
		if !nativeReplicaHex(digest, 64) {
			return false
		}
	}
	if !nativeReplicaText(w.Signer, 128) || w.ManifestHash != "" || w.Organization != p.Organization || w.Tenant != p.Tenant || w.Application != p.Application || w.Role != p.Role || w.BindingRole != p.Role || w.DeploymentDigest != p.DeploymentDigest || w.Generation != p.Generation {
		return false
	}
	return true
}

func nativeReplicaRuntimeMatchesEvent(p *NativeReplicaIdentity, w *WorkloadContext, e Event) bool {
	r, x := w.ReplicaRuntimeReport, e.Execution
	if !nativeReplicaIdentityMatchesWorkload(p, w) || r == nil || x == nil || !x.Authenticated || r.Version != 2 ||
		r.BindingID != p.BindingID || r.RoleEpoch != p.RoleEpoch || r.Generation != p.Generation ||
		r.GenerationApprovalDigest != p.GenerationApprovalDigest || r.LifetimeAdmissionDigest != p.LifetimeAdmissionDigest ||
		r.Session != x.Session || r.ExecutionID != x.ExecutionID || r.BeginSequence != x.BeginSequence || r.Sequence != x.Sequence ||
		r.ReportEventBootNS != x.EventBootNS || r.ReportHash != x.ReportHash || !attributionHash(r.ReportHash) ||
		x.BootID != p.BootID || x.ProcessStartBootNS != p.ProcessStartBootNS || x.EventBootNS < p.EventBootNS || x.EventBootNS > p.ValidatedAtBootNS ||
		e.PID != p.PID || e.UID != p.UID || e.CGroupID != p.CGroupID {
		return false
	}
	return true
}
