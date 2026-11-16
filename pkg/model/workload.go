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
}
