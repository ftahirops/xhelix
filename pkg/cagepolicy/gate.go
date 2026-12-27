package cagepolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
)

// MinShadowDays is the locked shadow-soak length (owner decision 5).
const MinShadowDays = 7

// GateResult is the verdict of a shadow gate.
type GateResult string

const (
	GatePass GateResult = "pass"
	GateFail GateResult = "fail"
)

// GateReport is what the P5 shadow gate (pkg/shadowgate) produces: the
// outcome of running one compiled policy version as would-block against live
// traffic IN USERSPACE. The daemon signs it (Attest, see gate_attest.go); a
// report with Attestation "daemon-hash-only" is a test fixture and the
// production store (Config.GateAttest) refuses it.
type GateReport struct {
	Format        string      `json:"format"`
	Unit          string      `json:"unit"`
	SHA256        string      `json:"sha256"`
	PolicyVersion int         `json:"policy_version"`
	PolicyHash    string      `json:"policy_hash"`
	ShadowStart   time.Time   `json:"shadow_start"`
	ShadowEnd     time.Time   `json:"shadow_end"`
	Days          float64     `json:"days"`
	ZeroLoss      bool        `json:"zero_loss"`
	DiffVsActive  DiffSummary `json:"diff_vs_active"`
	CriticalCount int         `json:"critical_count"`
	Result        GateResult  `json:"result"`
	Blockers      []string    `json:"blockers,omitempty"`
	Attestation   string      `json:"attestation"` // "daemon-hash-only" (fixture) or "daemon-ed25519" (P5)
	// P5 additions (all omitted by a report that does not carry them, so the
	// hash of an older-shaped report is unchanged).
	MachineID string          `json:"machine_id,omitempty"`
	Shadow    *ShadowEvidence `json:"shadow,omitempty"`
	// GateSchema 2 (GateSchemaCoverage) adds the per-category Coverage
	// section. Both are omitted by a legacy report, so its hash is unchanged.
	GateSchema int           `json:"gate_schema,omitempty"`
	Coverage   *GateCoverage `json:"coverage,omitempty"`
	// Attest is the daemon's Ed25519 signature over Hash. It is EXCLUDED from
	// Hash (a signature cannot cover itself).
	Attest *GateAttest `json:"attest,omitempty"`
	Hash   string      `json:"hash"`
}

// GateReportFormat identifies a gate report.
const GateReportFormat = "xhelix.cage.gate"

// ComputeHash is the report hash (excludes Hash).
func (g GateReport) ComputeHash() string {
	g.Hash = ""
	g.Attest = nil
	raw, err := json.Marshal(g)
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(append([]byte("xhelix.cage.gate.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// Seal fills Hash.
func (g *GateReport) Seal() { g.Hash = g.ComputeHash() }

// GateVerifier produces the shadow-gate report of one policy version; active
// is the currently active policy of the same (unit, sha) the diff is taken
// against (nil when none is active). The
// daemon wires RefuseGate until P5 exists; there is no flag and no
// configuration that swaps it. A fixture gate for tests lives ONLY in
// _test.go files and in internal/testgate (never imported by production
// code; a test scans the whole module for it).
type GateVerifier interface {
	Gate(ctx context.Context, unit, sha string, p Policy, active *Policy) (GateReport, error)
}

// ErrNoGate is returned by RefuseGate.
var ErrNoGate = errors.New("no shadow gate is available: activation of a new version is refused")

// RefuseGate is the production default: it FAILS CLOSED. Every activation
// that needs a gate is refused until a real producer replaces it in code.
type RefuseGate struct{}

// Gate always refuses.
func (RefuseGate) Gate(context.Context, string, string, Policy, *Policy) (GateReport, error) {
	return GateReport{}, ErrNoGate
}

// MaxGateAge is how long before activation (prepare/commit) the shadow
// window may have ended: a gate report is a statement about RECENT traffic,
// not a 2019 soak. GateClockSkew is the tolerated clock difference.
const (
	MaxGateAge    = 24 * time.Hour
	GateClockSkew = time.Minute
)

// gateShape checks everything about a report that can be checked from the
// report and the activation it backs alone: format, hash, binding to
// (unit, sha, version, policy hash), pass result, no CRITICAL, zero loss,
// no blockers, a window of at least MinShadowDays that ends no later than
// `at` (+skew) and no earlier than MaxGateAge before it, and a Days field
// that is the window length (never trusted on its own). Used live
// (CheckGate) and by the offline log verifier (at = commit time).
func gateShape(g GateReport, unit, sha string, version int, policyHash string, at time.Time) []string {
	var bad []string
	add := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	if g.Format != GateReportFormat {
		add("not a gate report")
	}
	if g.Hash == "" || g.Hash != g.ComputeHash() {
		add("gate report hash mismatch")
	}
	if g.Unit != unit || g.SHA256 != sha || g.PolicyVersion != version {
		add("gate report is for a different unit, binary or version")
	}
	if g.PolicyHash != policyHash {
		add("gate report policy_hash does not match the policy")
	}
	if g.Result != GatePass {
		add("gate result is %q, not pass", review.CleanText(string(g.Result), 16))
	}
	if g.CriticalCount != 0 {
		add("gate reports %d CRITICAL item(s)", g.CriticalCount)
	}
	if !g.ZeroLoss {
		add("shadow window had telemetry loss")
	}
	if len(g.Blockers) > 0 {
		add("gate lists %d blocker(s)", len(g.Blockers))
	}
	// A schema-2 report is always checked in full (also offline); a legacy
	// report (schema 0, an already-activated receipt) is not asked for
	// coverage here: the live store requires it (CheckGate).
	bad = append(bad, CoverageProblems(g, false)...)
	window := g.ShadowEnd.Sub(g.ShadowStart)
	if g.ShadowEnd.Before(g.ShadowStart) || window < MinShadowDays*24*time.Hour || g.Days < MinShadowDays {
		add("shadow window shorter than %d days", MinShadowDays)
	}
	if d := window.Hours()/24 - g.Days; d > 0.01 || d < -0.01 {
		add("gate days field (%.2f) does not match the shadow window (%.2f days)", g.Days, window.Hours()/24)
	}
	if g.ShadowEnd.After(at.Add(GateClockSkew)) {
		add("shadow window ends in the future")
	}
	if at.Sub(g.ShadowEnd) > MaxGateAge {
		add("shadow window ended more than %s ago: the report is stale", MaxGateAge)
	}
	return bad
}

// CheckGate validates a report against the policy it claims to gate and the
// diff the store computed itself. It returns every reason it is not
// acceptable; nil means the gate passed. Beyond gateShape it requires the
// shadow window to start no earlier than the policy was compiled (a soak of
// OTHER policies' traffic proves nothing about this one) and the diff
// summary to equal the one the store computed.
func CheckGate(g GateReport, p Policy, want DiffSummary, now time.Time) []string {
	bad := gateShape(g, p.Unit, p.SHA256, p.PolicyVersion, p.Hash, now)
	// Live activation requires the coverage schema. Only a hash-only TEST
	// fixture (refused by the production store's GateAttest) is exempt; a
	// daemon-attested report without coverage is rejected, not accepted.
	if g.Attestation != AttestationHashOnly && g.GateSchema == 0 {
		bad = append(bad, CoverageProblems(g, true)...)
	}
	bad = append(bad, WaiverProblems(g, p)...)
	if g.ShadowStart.Before(p.CreatedAt) {
		bad = append(bad, "shadow window starts before the policy was compiled")
	}
	if g.DiffVsActive != want {
		bad = append(bad, "gate diff summary does not match the diff against the active policy")
	}
	return bad
}
