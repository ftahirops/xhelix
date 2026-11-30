package model

// KernelIdentity is populated by the kernel sensor backend, never inferred
// from PID/comm or copied from trace headers. StartBootNS identifies the TGID
// leader's lifetime in the current boot, including suspend time.
type KernelIdentity struct {
	Observed       bool   `json:"-"` // trusted sensor boundary; a JSON field/tag cannot establish this
	EventBootNS    uint64 `json:"event_boot_ns"`
	BootID         string `json:"boot_id"`
	StartBootNS    uint64 `json:"process_start_boot_ns"`
	PIDNamespaceID uint64 `json:"pid_namespace_id,omitempty"` // zero means namespace relation is unknown
	// Parent generation as observed by the same kernel record (real_parent's
	// thread-group leader). Zero means unknown; never inferred from PPID alone.
	ParentStartBootNS    uint64 `json:"parent_start_boot_ns,omitempty"`
	ParentPIDNamespaceID uint64 `json:"parent_pid_namespace_id,omitempty"`
	// ParentCGroupID is set only by fork records, whose header described the
	// forking parent itself; exec records leave it zero (unknown).
	ParentCGroupID uint64 `json:"parent_cgroup_id,omitempty"`
	// Audit session identity (task->loginuid / task->sessionid) read by the
	// kernel sensor from the exec'ing task (exec records) or the new child
	// (fork records). AuditSessionObserved is false for records from an older
	// object that does not carry the fields. 0xFFFFFFFF (AuditUnset) in either
	// value means the task has no audit login session. Use AuditSession().
	AuditSessionObserved bool   `json:"audit_session_observed,omitempty"`
	AuditLoginUID        uint32 `json:"audit_loginuid,omitempty"`
	AuditSessionID       uint32 `json:"audit_sessionid,omitempty"`
}

// AuditUnset is the kernel's "no audit login session" value for both
// task->loginuid ((uid_t)-1) and task->sessionid ((unsigned int)-1).
const AuditUnset = ^uint32(0)

// AuditSession returns the kernel audit (loginuid, sessionid) of the process
// when the record came from the trusted sensor boundary AND carried a real
// login session. ok is false when the fields are absent (old object), unset
// (no pam_loginuid login, kernel without audit) or implausible; callers must
// treat that as "unknown session" and never guess.
func (k *KernelIdentity) AuditSession() (loginUID, sessionID uint32, ok bool) {
	if k == nil || !k.Observed || !k.AuditSessionObserved {
		return 0, 0, false
	}
	if k.AuditLoginUID == AuditUnset || k.AuditSessionID == AuditUnset || k.AuditSessionID == 0 {
		return 0, 0, false
	}
	return k.AuditLoginUID, k.AuditSessionID, true
}

// WorkloadContext records authenticated deployment intent. It does not attest
// executable contents, authorize operations, or prove request/module causality.
type WorkloadContext struct {
	Authenticated    bool   `json:"-"` // internal verification result, never accepted from JSON
	Organization     string `json:"organization"`
	Tenant           string `json:"tenant"`
	Application      string `json:"application"`
	DeploymentDigest string `json:"deployment_digest"`
	Generation       uint64 `json:"generation"`
	Role             string `json:"role"`
	// BindingRole is the signed registry partition; empty is a legacy binding.
	BindingRole  string `json:"binding_role,omitempty"`
	ManifestHash string `json:"manifest_hash"`
	Signer       string `json:"signer"`
	// NativeReplica is populated only by the trusted replica identity join.
	// Its presence in JSON/tags supplies no authentication or permission.
	NativeReplica        *NativeReplicaIdentity        `json:"native_replica,omitempty"`
	ReplicaRuntimeReport *ReplicaRuntimeReportIdentity `json:"-"`
}

// CloneWorkloadContext returns a detached copy of workload metadata. Nested
// proof pointers are copied because events cross asynchronous queues and
// retained process graphs.
func CloneWorkloadContext(w *WorkloadContext) *WorkloadContext {
	if w == nil {
		return nil
	}
	out := *w
	if w.NativeReplica != nil {
		proof := *w.NativeReplica
		out.NativeReplica = &proof
	}
	if w.ReplicaRuntimeReport != nil {
		proof := *w.ReplicaRuntimeReport
		out.ReplicaRuntimeReport = &proof
	}
	return &out
}
