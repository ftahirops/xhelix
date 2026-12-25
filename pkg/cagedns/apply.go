package cagedns

import (
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// Token pins the state a resolution was started against: the signed policy
// hash, the binding (the cage's slice cgroup id) and the receipt generation of
// the kernel allow set. The updater applies a result only while all three still
// match; a result resolved under an older state is DISCARDED (review finding
// 13: the refresher resolves outside every lock, for seconds).
type Token struct {
	PolicyHash string `json:"policy_hash"`
	Binding    uint64 `json:"binding"`
	Generation uint64 `json:"generation"`
	// VerifiedAt is when the kernel state behind the token was last read back.
	VerifiedAt time.Time `json:"verified_at"`
}

// Outcome is the typed result of one allow-set application (finding 15).
type Outcome string

const (
	// OutcomeUnchanged: the kernel already enforces exactly this set (read back).
	OutcomeUnchanged Outcome = "unchanged"
	// OutcomeApplied: the kernel switched, was read back, and the receipt records it.
	OutcomeApplied Outcome = "applied_verified"
	// OutcomeUnrecorded: the kernel switched but the receipt could not be
	// written. The kernel enforces the NEW set; the receipt still names the old
	// one until a reconcile (from kernel readback) records it.
	OutcomeUnrecorded Outcome = "applied_unrecorded"
	// OutcomeUnknown: the kernel state could not be established (readback failed
	// after an attempt). Nothing may be assumed.
	OutcomeUnknown Outcome = "unknown"
	// OutcomeNotApplied: the update was refused or failed and the previous set
	// was read back as still in force.
	OutcomeNotApplied Outcome = "not_applied"
	// OutcomeDiscarded: the token no longer matched current state; nothing was
	// changed. The current receipt stays authoritative.
	OutcomeDiscarded Outcome = "discarded"
)

// ApplyResult is what ApplyAllows reports.
type ApplyResult struct {
	Outcome    Outcome
	Generation uint64 // receipt generation after the call (0 when unknown)
	Err        error  // set for every outcome except Unchanged and Applied
}

// VersionedUpdater is the updater with revision checking. The refresher uses it
// when the configured updater implements it; plain AllowUpdater values (tests,
// fixtures) keep working without the token and report no typed outcome.
type VersionedUpdater interface {
	AllowUpdater
	// Snapshot reconciles any unrecorded switch, verifies the cage against the
	// kernel and returns the token to resolve under.
	Snapshot(workload string) (Token, error)
	// ApplyAllows replaces the allow set only if tok still matches.
	ApplyAllows(workload string, tok Token, endpoints []egressguard.Endpoint) ApplyResult
}
