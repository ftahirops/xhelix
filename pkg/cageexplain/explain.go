package cageexplain

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/review"
)

// DefaultRowLimit bounds the permissions listed by Explain when Input.Limit
// is 0. A workload with more is shown truncated, with a visible marker.
const (
	DefaultRowLimit = 200
	MaxRowLimit     = 5000
	maxEvidenceKeys = 16
)

// Disposition says what the policy does with a permission.
const (
	DispAllowed  = "allowed"
	DispDenied   = "denied"   // owner rejected
	DispDeferred = "deferred" // owner deferred: denied until re-proposed
	DispUnmapped = "unmapped" // accepted but not expressible: NOT allowed
)

// ItemEvidence is what is known about one reviewed item: from the frozen
// review candidate (Source "review candidate") or from the live learned items
// (Source "live learned items"). Keyed by the item key (e.g.
// "egress:203.0.113.5:443").
type ItemEvidence struct {
	Key       string            `json:"key"`
	Evidence  map[string]string `json:"evidence,omitempty"`
	FirstSeen time.Time         `json:"first_seen,omitempty"`
	LastSeen  time.Time         `json:"last_seen,omitempty"`
	DecidedAt time.Time         `json:"decided_at,omitempty"` // candidate only
	Source    string            `json:"source"`
}

// FromCandidate indexes the items of a review candidate by key. The caller
// must have checked that c is the candidate the policy was compiled from.
func FromCandidate(c review.Candidate) map[string]ItemEvidence {
	out := map[string]ItemEvidence{}
	for _, list := range [][]review.CandItem{c.Accepted, c.Rejected, c.Deferred, c.OwnerAdded} {
		for _, it := range list {
			out[it.Key] = ItemEvidence{Key: it.Key, Evidence: it.Evidence, FirstSeen: it.FirstSeen, LastSeen: it.LastSeen, DecidedAt: it.DecidedAt, Source: "review candidate"}
		}
	}
	return out
}

// ExplainInput is everything Explain reads.
type ExplainInput struct {
	Workload cageworkload.Workload
	Policy   cagepolicy.Policy
	// Status is "active" or "candidate" (compiled, not activated).
	Status string
	// Frozen is the evidence of the review candidate the policy was compiled
	// from (nil when it could not be read). Live is the current learned data
	// (nil when unavailable). Frozen wins over Live per key.
	Frozen map[string]ItemEvidence
	Live   map[string]ItemEvidence
	// ExePaths are the executable paths of the policy's profile (learned).
	ExePaths []string
	// Limit bounds the rows (0 = DefaultRowLimit).
	Limit int
}

// Observation is the evidence that a permission was seen.
type Observation struct {
	Present   bool              `json:"present"`
	Source    string            `json:"source,omitempty"`
	FirstSeen time.Time         `json:"first_seen,omitempty"`
	LastSeen  time.Time         `json:"last_seen,omitempty"`
	Evidence  map[string]string `json:"evidence,omitempty"`
	Note      string            `json:"note,omitempty"`
}

// Decision is one review decision behind a permission (a permission can rest
// on several learned items).
type Decision struct {
	ItemID     string    `json:"item_id,omitempty"`
	ItemKey    string    `json:"item_key,omitempty"`
	Tier       string    `json:"tier,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	DecidedBy  string    `json:"decided_by,omitempty"`
	DecidedAt  time.Time `json:"decided_at,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	OwnerAdded bool      `json:"owner_added,omitempty"`
	EvidenceH  string    `json:"evidence_hash,omitempty"`
	Marker     string    `json:"marker,omitempty"`
}

// Permission is one line of the policy with its provenance chain.
type Permission struct {
	Class       string      `json:"class"` // egress | egress_named | listen | exec | file | record
	Disposition string      `json:"disposition"`
	Summary     string      `json:"summary"`
	Names       []string    `json:"names,omitempty"` // display annotations only: they never widen the tuple
	SNIs        []string    `json:"snis,omitempty"`
	Observation Observation `json:"observation"`
	Responsible string      `json:"responsible"`
	Decisions   []Decision  `json:"decisions"`
	Note        string      `json:"note,omitempty"`
}

// Explanation is the provenance report of one workload policy.
type Explanation struct {
	Workload       string            `json:"workload"`
	LearningKey    string            `json:"learning_key"`
	Status         string            `json:"policy_status"` // active | candidate
	PolicyVersion  int               `json:"policy_version"`
	PolicyHash     string            `json:"policy_hash"`
	Executable     string            `json:"executable_sha256"`
	ExePaths       []string          `json:"executable_paths,omitempty"`
	Source         cagepolicy.Source `json:"source_candidate"`
	EvidenceFrozen bool              `json:"frozen_evidence_available"`
	Total          int               `json:"total_permissions"`
	Shown          int               `json:"shown_permissions"`
	TruncatedRows  int               `json:"truncated_rows"`
	Truncated      string            `json:"truncated,omitempty"`
	Permissions    []Permission      `json:"permissions"`
	Notes          []string          `json:"notes,omitempty"`
}

func fmtTuple(ip string, port uint16, proto string) string {
	return ip + ":" + strconv.Itoa(int(port)) + "/" + proto
}

// permissions builds every row of the policy (allowed first, then the items
// that are NOT allowed, so the owner sees what was refused too).
func permissions(in ExplainInput) []Permission {
	p := in.Policy
	var out []Permission
	resp := func(what string) string {
		s := "profile executable " + short(p.SHA256)
		if len(in.ExePaths) > 0 {
			s += " (" + Clean(strings.Join(in.ExePaths, ", ")) + ")"
		}
		return s + "; " + what
	}
	obs := func(bs []cagepolicy.Basis) (Observation, string) {
		o := Observation{Note: "no observation: the policy entry records no item key"}
		parents := ""
		for _, b := range bs {
			ev, ok := in.Frozen[b.Key]
			if !ok {
				ev, ok = in.Live[b.Key]
			}
			if !ok {
				continue
			}
			o = Observation{Present: true, Source: ev.Source, FirstSeen: ev.FirstSeen, LastSeen: ev.LastSeen, Evidence: boundEvidence(ev.Evidence)}
			if pr := ev.Evidence["parents"]; pr != "" {
				parents = pr
			}
			break
		}
		if !o.Present {
			switch {
			case len(bs) == 0:
			case allOwnerAdded(bs):
				o.Note = "no observation: owner-added item, never seen in learning"
			default:
				o.Note = "no observation: the item key is in neither the review candidate nor the current learned items"
			}
		}
		return o, parents
	}
	decs := func(bs []cagepolicy.Basis) []Decision {
		d := []Decision{}
		for _, b := range bs {
			x := Decision{ItemID: b.ItemID, ItemKey: Clean(b.Key), Tier: b.Tier.String(), Mode: string(b.Mode), DecidedBy: Clean(b.DecidedBy),
				Reason: Clean(b.Reason), OwnerAdded: b.OwnerAdded, EvidenceH: b.EvidenceHash}
			if ev, ok := in.Frozen[b.Key]; ok {
				x.DecidedAt = ev.DecidedAt
			}
			d = append(d, x)
		}
		return d
	}
	add := func(class, summary string, names, snis []string, bs []cagepolicy.Basis, what string) {
		o, parents := obs(bs)
		r := resp(what)
		if parents != "" {
			r += "; parent comm(s) seen: " + Clean(parents)
		} else {
			r += "; the learner does not record which process of the profile used this item"
		}
		out = append(out, Permission{Class: class, Disposition: DispAllowed, Summary: Clean(summary), Names: cleanAll(names), SNIs: cleanAll(snis),
			Observation: o, Responsible: r, Decisions: decs(bs)})
	}
	for _, e := range p.Egress {
		add("egress", fmtTuple(e.IP, e.Port, e.Proto), e.Names, e.SNIs, e.Basis, "initiates outbound "+strings.ToUpper(e.Proto))
	}
	for _, e := range p.EgressNamed {
		add("egress_named", fmt.Sprintf("%s:%d/%s", e.Name, e.Port, e.Proto), nil, nil, e.Basis, "hostname allow, applied only by the DNS refresher")
	}
	for _, e := range p.Listen {
		s := fmt.Sprintf("%s/%d", e.Proto, e.Port)
		if e.PeerClass != "" {
			s += " peer=" + e.PeerClass
		}
		add("listen", s, nil, nil, e.Basis, "binds/accepts on a local port")
	}
	for _, e := range p.Exec {
		add("exec", e.Path+" sha256:"+short(e.SHA256), nil, nil, e.Basis, "spawns this binary")
	}
	for _, e := range p.Files {
		k := e.Path
		if k == "" {
			k = "class:" + e.Class
		}
		add("file", k+" "+e.Op, nil, nil, e.Basis, "file access")
	}
	for _, e := range p.Records {
		add("record", string(e.Kind)+" "+e.Key, nil, nil, e.Basis, "recorded for audit only; enforces nothing")
	}
	// not allowed
	notAllowed := func(list []cagepolicy.Denied, disp string) {
		for _, d := range list {
			b := cagepolicy.Basis{ItemID: d.ItemID, Key: d.Key, Tier: d.Tier, Reason: d.Reason, DecidedBy: d.DecidedBy}
			o, _ := obs([]cagepolicy.Basis{b})
			dec := decs([]cagepolicy.Basis{b})
			dec[0].Marker = d.Marker
			out = append(out, Permission{Class: string(d.Kind), Disposition: disp, Summary: Clean(d.Key), Observation: o, Responsible: resp("not allowed"), Decisions: dec,
				Note: "default deny applies: this item grants nothing"})
		}
	}
	notAllowed(p.NotAllowed, DispDenied)
	notAllowed(p.DeferredNotAllowed, DispDeferred)
	for _, u := range p.Unmapped {
		b := cagepolicy.Basis{ItemID: u.ItemID, Key: u.Key, Tier: u.Tier}
		o, _ := obs([]cagepolicy.Basis{b})
		out = append(out, Permission{Class: string(u.Kind), Disposition: DispUnmapped, Summary: Clean(u.Key), Observation: o, Responsible: resp("not allowed"),
			Decisions: decs([]cagepolicy.Basis{b}), Note: "accepted but not expressible as an exact entry, so NOT allowed: " + Clean(u.Why)})
	}
	return out
}

func allOwnerAdded(bs []cagepolicy.Basis) bool {
	for _, b := range bs {
		if !b.OwnerAdded {
			return false
		}
	}
	return len(bs) > 0
}

func cleanAll(l []string) []string {
	var o []string
	for _, s := range l {
		o = append(o, Clean(s))
	}
	return o
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func boundEvidence(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > maxEvidenceKeys {
		keys = keys[:maxEvidenceKeys]
	}
	out := map[string]string{}
	for _, k := range keys {
		out[Clean(k)] = Clean(m[k])
	}
	return out
}

// Explain builds the bounded provenance report.
func Explain(in ExplainInput) Explanation {
	p := in.Policy
	ex := Explanation{Workload: Clean(in.Workload.Name), LearningKey: in.Workload.LearningKey(), Status: in.Status, PolicyVersion: p.PolicyVersion,
		PolicyHash: p.Hash, Executable: p.SHA256, ExePaths: cleanAll(in.ExePaths), Source: p.Source, EvidenceFrozen: in.Frozen != nil, Permissions: []Permission{}}
	all := permissions(in)
	ex.Total = len(all)
	limit := in.Limit
	if limit <= 0 {
		limit = DefaultRowLimit
	}
	if limit > MaxRowLimit {
		limit = MaxRowLimit
	}
	if len(all) > limit {
		ex.TruncatedRows = len(all) - limit
		ex.Truncated = fmt.Sprintf("TRUNCATED: %d of %d permissions shown, %d NOT shown (raise --limit, max %d)", limit, len(all), len(all)-limit, MaxRowLimit)
		all = all[:limit]
	}
	ex.Shown = len(all)
	ex.Permissions = all
	if in.Frozen == nil {
		ex.Notes = append(ex.Notes, "the review candidate this policy was compiled from was not readable: observations come from current learned items only, and decision times are unknown")
	}
	if in.Live == nil && in.Frozen == nil {
		ex.Notes = append(ex.Notes, "no observation source at all: every observation below is reported as 'no observation'")
	}
	return ex
}

// ---------------------------------------------------------------- effective set

// EffectiveEntry is one tuple of a workload's effective allow set.
type EffectiveEntry struct {
	IP     string `json:"ip"`
	Port   uint16 `json:"port"`
	Proto  string `json:"proto"`
	Source string `json:"source"` // why it is in the set, e.g. "policy entry" or "name:payments.example"
}

// EffectiveSource answers "which addresses apply to this workload right now".
// verifiedAt is the time the set was read back and verified against the
// kernel; the zero time means it was NOT verified, and everything derived
// from it is labelled ADVISORY. ok=false means no answer.
type EffectiveSource interface {
	EffectiveSet(workload string) (generation uint64, entries []EffectiveEntry, verifiedAt time.Time, ok bool)
}

// StaticEffective is the default EffectiveSource: it derives the set from the
// policy the receipt names, never from the kernel. It is ADVISORY by
// construction (verifiedAt is always zero).
type StaticEffective struct {
	// Lookup returns the armed receipt's policy generation and the policy it
	// names. ok=false when the workload has no receipt, or the receipt's policy
	// hash does not match the policy found.
	Lookup func(workload string) (generation uint64, p cagepolicy.Policy, ok bool)
}

// EffectiveSet implements EffectiveSource.
func (s StaticEffective) EffectiveSet(workload string) (uint64, []EffectiveEntry, time.Time, bool) {
	if s.Lookup == nil {
		return 0, nil, time.Time{}, false
	}
	gen, p, ok := s.Lookup(workload)
	if !ok {
		return 0, nil, time.Time{}, false
	}
	var out []EffectiveEntry
	for _, e := range p.Egress {
		out = append(out, EffectiveEntry{IP: e.IP, Port: e.Port, Proto: e.Proto, Source: "policy entry"})
	}
	return gen, out, time.Time{}, true
}

// ---------------------------------------------------------------- decision

// ParseTuple parses "ip:port/proto" ("[::1]:443/tcp" for IPv6).
func ParseTuple(s string) (netip.Addr, uint16, string, error) {
	i := strings.LastIndexByte(s, '/')
	if i < 0 {
		return netip.Addr{}, 0, "", fmt.Errorf("want ip:port/proto, got %q", Clean(s))
	}
	proto := strings.ToLower(s[i+1:])
	if proto != "tcp" && proto != "udp" {
		return netip.Addr{}, 0, "", fmt.Errorf("protocol must be tcp or udp, got %q", Clean(proto))
	}
	ap, err := netip.ParseAddrPort(s[:i])
	if err != nil {
		return netip.Addr{}, 0, "", fmt.Errorf("want ip:port/proto: %v", err)
	}
	return ap.Addr().Unmap(), ap.Port(), proto, nil
}

// Answer is the reply to the three operator questions for one tuple.
type Answer struct {
	Tuple         string      `json:"tuple"`
	Owner         string      `json:"owning_workload"`
	OwnerExe      string      `json:"owning_executable_sha256"`
	Justified     bool        `json:"justified_by_policy"`
	Dependency    *Permission `json:"approved_dependency,omitempty"`
	Transport     string      `json:"exact_transport,omitempty"`
	PolicyStatus  string      `json:"policy_status"`
	PolicyVersion int         `json:"policy_version"`
	PolicyHash    string      `json:"policy_hash"`
	Effective     Effective   `json:"effective_address"`
	Verdict       string      `json:"verdict"`
}

// Effective is the effective-address part of an Answer.
type Effective struct {
	Available  bool             `json:"available"`
	Label      string           `json:"label"` // ADVISORY | VERIFIED | UNAVAILABLE
	Generation uint64           `json:"generation,omitempty"`
	VerifiedAt time.Time        `json:"verified_at,omitempty"`
	InSet      bool             `json:"tuple_in_effective_set"`
	Matches    []EffectiveEntry `json:"matching_entries,omitempty"`
	Entries    int              `json:"effective_entries"`
	Note       string           `json:"note"`
}

// Decide answers the three questions for one tuple: which workload owned it,
// which approved dependency and exact transport justified it, and which
// policy and effective address applied. The tuple is matched exactly; names
// and SNIs on a policy entry are display annotations and never match.
func Decide(in ExplainInput, tuple string, eff EffectiveSource) (Answer, error) {
	ip, port, proto, err := ParseTuple(tuple)
	if err != nil {
		return Answer{}, err
	}
	a := Answer{Tuple: fmtTuple(ip.String(), port, proto), Owner: Clean(in.Workload.Name), OwnerExe: in.Policy.SHA256,
		PolicyStatus: in.Status, PolicyVersion: in.Policy.PolicyVersion, PolicyHash: in.Policy.Hash}
	perms := permissions(in)
	for i, e := range in.Policy.Egress {
		eip, err := netip.ParseAddr(e.IP)
		if err != nil {
			continue
		}
		if eip.Unmap() == ip && e.Port == port && e.Proto == proto {
			// Egress rows come first and in policy order, so index i matches.
			pm := perms[i]
			a.Dependency = &pm
			a.Justified = true
			a.Transport = strings.ToUpper(proto) + " port " + strconv.Itoa(int(port)) + " to exactly " + ip.String()
			break
		}
	}
	a.Effective = effective(eff, in.Workload.Name, ip, port, proto)
	switch {
	case a.Justified && a.Effective.Label == "VERIFIED" && a.Effective.InSet:
		a.Verdict = "allowed: justified by the policy entry and present in the verified effective set"
	case a.Justified:
		a.Verdict = "justified by the policy entry; effective set is " + strings.ToLower(a.Effective.Label) + " (" + a.Effective.Note + ")"
	case a.Effective.InSet:
		a.Verdict = "NOT justified by any static policy entry, yet present in the effective set (" + a.Effective.Label + "): see matching entries for its source"
	default:
		a.Verdict = "not allowed: no policy entry for this exact tuple; default deny applies"
	}
	return a, nil
}

func effective(src EffectiveSource, workload string, ip netip.Addr, port uint16, proto string) Effective {
	if src == nil {
		return Effective{Label: "UNAVAILABLE", Note: "no effective-set source configured"}
	}
	gen, entries, at, ok := src.EffectiveSet(workload)
	if !ok {
		return Effective{Label: "UNAVAILABLE", Note: "no receipt or verified view for this workload (not armed, or unreadable)"}
	}
	e := Effective{Available: true, Generation: gen, VerifiedAt: at, Entries: len(entries)}
	if at.IsZero() {
		e.Label = "ADVISORY"
		e.Note = "derived from the static receipt/policy, not read back from the kernel: it shows what was meant to be loaded, not what is enforced"
	} else {
		e.Label = "VERIFIED"
		e.Note = "read back and verified at " + at.UTC().Format(time.RFC3339)
	}
	for _, x := range entries {
		xip, err := netip.ParseAddr(x.IP)
		if err != nil {
			continue
		}
		if xip.Unmap() == ip && x.Port == port && x.Proto == proto {
			e.InSet = true
			if len(e.Matches) < 8 {
				x.Source = Clean(x.Source)
				e.Matches = append(e.Matches, x)
			}
		}
	}
	return e
}
