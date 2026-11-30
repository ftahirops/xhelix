package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase P3 (L4): the owner review of learned behaviour.
//
// EVIDENCE + OWNER DECISION ONLY. These handlers read the L1 dossier and the
// L3 tiers, append owner decisions to the hash-chained review decision log
// (<units>/review/log) and, at finalisation, store an immutable Ed25519
// signed review candidate (<units>/review/candidates). They change NO
// enforcement, NO policy file and NO allowlist; nothing applies a candidate
// (that is P4). The operator's private key never reaches the daemon: the CLI
// signs the prepared candidate hash and sends the signature, which the
// daemon verifies against /etc/xhelix/behavior/trusted-keys.d (read only).

const (
	reviewSubdir      = "review"
	behaviorTrustDir  = "/etc/xhelix/behavior/trusted-keys.d"
	reviewLocalRoot   = "local-root"
	reviewMaxIDsInReq = review.MaxBatchItems
)

// reviewService wires the review store to the unit-learning history.
type reviewService struct {
	store   *review.Store
	u       *unitLearning
	lookup  baseline.IncidentLookup
	acquire func(context.Context) (func(), error)
	trusted func() map[string]ed25519.PublicKey
	machine string
	now     func() time.Time
}

type reviewItemView struct {
	review.Item
	Status      review.Status    `json:"status"`
	StaleReason string           `json:"stale_reason,omitempty"`
	Preselected bool             `json:"preselected,omitempty"` // SAFE and undecided: pre-selected for confirmation, still listed
	Locked      bool             `json:"locked,omitempty"`      // CRITICAL: NEVER ALLOWED
	Decision    *review.Decision `json:"decision,omitempty"`
}

type reviewResponse struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`

	Unit      string            `json:"unit,omitempty"`
	SHA256    string            `json:"sha256,omitempty"`
	Rubric    string            `json:"rubric,omitempty"`
	Meta      *review.Meta      `json:"review,omitempty"`
	Created   bool              `json:"created,omitempty"`
	Active    bool              `json:"active"`
	Readiness *review.Readiness `json:"readiness,omitempty"`
	Items     []reviewItemView  `json:"items,omitempty"`
	Counts    map[string]int    `json:"counts_by_tier,omitempty"`
	Status    map[string]int    `json:"counts_by_status,omitempty"`
	Blockers  []review.Blocker  `json:"blockers"`
	Stale     int               `json:"stale,omitempty"`
	Dossier   string            `json:"dossier_hash,omitempty"`
	ItemLog   *review.LogHead   `json:"item_log,omitempty"`
	LogInfo   *review.Info      `json:"decision_log,omitempty"`
	OtherSHAs []string          `json:"other_profiles,omitempty"`
	Notes     []string          `json:"notes,omitempty"`

	Applied   []string             `json:"applied,omitempty"`
	Skipped   []review.Skip        `json:"skipped,omitempty"`
	Candidate *review.Candidate    `json:"candidate,omitempty"`
	OK        bool                 `json:"ok,omitempty"`
	History   []reviewHistoryEntry `json:"history,omitempty"`
	Verify    *reviewVerifyResult  `json:"verify,omitempty"`
}

type reviewHistoryEntry struct {
	SHA256       string         `json:"sha256"`
	Revision     int            `json:"revision"`
	Hash         string         `json:"hash"`
	PreviousHash string         `json:"previous_hash,omitempty"`
	Signer       string         `json:"signer"`
	PreparedAt   time.Time      `json:"prepared_at"`
	ReviewID     string         `json:"review_id"`
	Counts       map[string]int `json:"counts"`
}

type reviewVerifyResult struct {
	DecisionLog review.VerifyResult  `json:"decision_log"`
	Chains      []review.ChainReport `json:"candidate_chains"`
	OK          bool                 `json:"ok"`
}

// ownerSpecReq is the owner-added item request.
type ownerSpecReq struct {
	Kind       string `json:"kind"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Path       string `json:"path"`
	ExecSHA256 string `json:"exec_sha256"`
	Op         string `json:"op"`
	Class      string `json:"class"`
	Reason     string `json:"reason"`
}

type reviewReq struct {
	Unit          string        `json:"unit"`
	SHA           string        `json:"sha"`
	Operator      string        `json:"operator"`
	Op            string        `json:"op"`
	Scope         string        `json:"scope"`
	Items         []string      `json:"items"`
	Expect        []string      `json:"expect"` // bulk scopes: "<id>:<evidence hash prefix>" of the items the owner was shown
	Reason        string        `json:"reason"`
	AllowDeferred bool          `json:"allow_deferred"`
	Signer        string        `json:"signer"`
	Hash          string        `json:"hash"`
	Signature     string        `json:"signature"`
	Tier          string        `json:"tier"`
	Status        string        `json:"status"`
	ID            string        `json:"id"`
	Own           *ownerSpecReq `json:"own"`
}

// registerReviewAPI wires review.* on the root-only daemon socket. A store
// that cannot be opened (no machine id, decision log fails verification)
// leaves every method failing closed with the reason.
func registerReviewAPI(server *localapi.Server, u *unitLearning, lookup baseline.IncidentLookup, acquire func(context.Context) (func(), error), disabledReason string) {
	var svc *reviewService
	var openErr error
	if u != nil {
		machine := behaviorApprovalTarget()
		st, err := review.Open(filepath.Join(u.dir, reviewSubdir), machine, review.LogOptions{})
		if err != nil {
			openErr = err
		} else {
			svc = &reviewService{store: st, u: u, lookup: lookup, acquire: acquire, machine: machine, now: func() time.Time { return time.Now().UTC() },
				trusted: func() map[string]ed25519.PublicKey { return loadBRPTrustRoot(behaviorTrustDir) }}
		}
	}
	registerReviewHandlers(server, svc, u != nil, disabledReason, openErr)
}

func registerReviewHandlers(server *localapi.Server, svc *reviewService, unitLearningOn bool, disabledReason string, openErr error) {
	handle := func(method string, fn func(ctx context.Context, s *reviewService, req *reviewReq) (any, error)) {
		server.RegisterHandler("review."+method, func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !unitLearningOn {
				return reviewResponse{Enabled: false, Reason: disabledReason, Blockers: []review.Blocker{}}, nil
			}
			if svc == nil {
				return nil, fmt.Errorf("review unavailable (fail closed): %v", openErr)
			}
			var req reviewReq
			if len(raw) > 0 && string(raw) != "null" {
				if err := decodeBehaviorRequest(raw, &req); err != nil {
					return nil, err
				}
			}
			if len(req.Items) > reviewMaxIDsInReq {
				return nil, fmt.Errorf("at most %d items per call", reviewMaxIDsInReq)
			}
			if len(req.Expect) > review.MaxItemsPerReview {
				return nil, fmt.Errorf("at most %d expected items per call", review.MaxItemsPerReview)
			}
			release, err := svc.acquire(ctx)
			if err != nil {
				return nil, err
			}
			defer release()
			return fn(ctx, svc, &req)
		})
	}
	handle("start", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.start(ctx, req) })
	handle("show", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) {
		return s.show(ctx, req, false)
	})
	handle("items", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) {
		return s.show(ctx, req, true)
	})
	handle("decide", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.decide(ctx, req) })
	handle("add_own", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.addOwn(ctx, req) })
	handle("check", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.check(ctx, req) })
	handle("prepare", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.prepare(ctx, req) })
	handle("finalize", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.finalize(ctx, req) })
	handle("history", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.history(ctx, req) })
	handle("verify", func(ctx context.Context, s *reviewService, req *reviewReq) (any, error) { return s.verify(ctx, req) })
}

// operator validates the claimed operator key id: the root-only socket
// supplies identity "local-root"; any other id must be a trusted key id.
func (s *reviewService) operator(id string) (string, error) {
	if id == "" || id == reviewLocalRoot {
		return reviewLocalRoot, nil
	}
	if _, ok := s.trusted()[id]; !ok {
		return "", fmt.Errorf("operator %q is not a trusted key id in %s", review.CleanText(id, 64), behaviorTrustDir)
	}
	return id, nil
}

// snapshot builds the review snapshot of (unit, sha) from the CURRENT L1
// dossier + L3 tiers + the owner-added specs of the active review.
func (s *reviewService) snapshot(ctx context.Context, unit, sha string, specs []review.OwnerSpec) (review.Snapshot, *baseline.ProfileDossier, []string, error) {
	var snap review.Snapshot
	unit, err := normalizeUnitArg(unit, sha)
	if err != nil {
		return snap, nil, nil, err
	}
	t := unitTierState.Load()
	env := currentTierEnv()
	if t == nil || env == nil {
		return snap, nil, nil, fmt.Errorf("tier engine not running: items cannot be tiered")
	}
	if s.machine == "" {
		return snap, nil, nil, fmt.Errorf("machine identity unavailable")
	}
	now := s.now()
	d, err := baseline.BuildUnitDossier(baseline.DossierOptions{Dir: s.u.dir, Unit: unit, SHA256: sha, Days: clampDays(0, s.u.retention), Incidents: s.lookup, Tier: env, Now: now})
	if err != nil {
		return snap, nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return snap, nil, nil, err
	}
	var shas []string
	for _, p := range d.Profiles {
		shas = append(shas, p.Readiness.SHA256)
	}
	sort.Strings(shas)
	var p *baseline.ProfileDossier
	switch len(d.Profiles) {
	case 0:
		return snap, nil, nil, fmt.Errorf("no learned profile for %s in the lookback", unit)
	case 1:
		p = d.Profiles[0]
	default:
		return snap, nil, shas, fmt.Errorf("%s has %d learned binaries: pass --sha", unit, len(d.Profiles))
	}
	crit := map[string]string{}
	var stickyKeys []string
	if t.runner != nil && t.runner.Log != nil {
		for _, c := range t.runner.Log.CriticalItems() {
			if c.Unit == unit && c.SHA256 == p.Readiness.SHA256 {
				crit[c.Key] = c.IncidentID
				stickyKeys = append(stickyKeys, c.Key)
			}
		}
		sort.Strings(stickyKeys)
	}
	snap = review.Snapshot{Unit: unit, SHA256: p.Readiness.SHA256, Rubric: tier.RubricVersion, MachineID: s.machine, Now: now, Truncated: p.Truncated, HistoryErrors: d.HistoryErrors, StickyKeys: stickyKeys}
	snap.Readiness = readinessOf(p.Readiness)
	for _, ti := range p.Items {
		it := review.Item{Kind: ti.Kind, Key: ti.Key, Tier: ti.Tier, Rubric: ti.Rubric, Reasons: ti.Reasons, Evidence: ti.Evidence, FirstSeen: ti.FirstSeen, LastSeen: ti.LastSeen, IncidentID: crit[ti.Key]}
		it.Finish()
		snap.Items = append(snap.Items, it)
	}
	learned := append([]review.Item(nil), snap.Items...)
	for _, sp := range specs {
		_, _, ti := sp.TierItem()
		res, err := p.EvaluateOwnerItem(ti)
		if err != nil {
			return snap, nil, nil, err
		}
		// an owner item takes the highest tier of the learned items it aliases
		snap.Items = append(snap.Items, review.ApplyAlias(sp, sp.BuildItem(res), learned, snap.StickyKeys))
	}
	for i := range snap.Items {
		snap.Items[i].Badges = review.Badges(snap.Items[i], now)
	}
	sort.SliceStable(snap.Items, func(i, j int) bool {
		a, b := snap.Items[i], snap.Items[j]
		if a.Tier != b.Tier {
			return a.Tier > b.Tier
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Key < b.Key
	})
	snap.ItemLog = itemLogHead(t.dir)
	return snap, p, shas, nil
}

// readinessOf converts the L1 readiness. The typed "N CRITICAL learned
// item(s)" blocker L3 adds to readiness (baseline.CriticalBlocker with the
// count in ProfileReadiness.CriticalItems) is dropped here: CRITICAL items
// are their own, itemised blocker in the review rules. A blocker that merely
// contains that phrase is kept.
func readinessOf(r baseline.ProfileReadiness) review.Readiness {
	out := review.Readiness{LearningStarted: r.LearningStarted, LastSeen: r.LastSeen, DaysElapsed: r.DaysElapsed, ActiveDays: r.ActiveDays, ObservedDays: r.ObservedDays,
		CompleteWindows: r.CompleteWindows, IncompleteWindows: r.IncompleteWindows, ExcludedWindows: r.ExcludedWindows, OpenIncidents: r.OpenIncidents}
	for _, b := range r.Blockers {
		if r.CriticalItems > 0 && b == baseline.CriticalBlocker(r.CriticalItems) {
			continue
		}
		out.Blockers = append(out.Blockers, b)
	}
	out.Ready = len(out.Blockers) == 0
	return out.Clean()
}

func itemLogHead(tierDir string) review.LogHead {
	res, err := tier.Verify(filepath.Join(tierDir, tierItemLogSubdir))
	if err != nil {
		return review.LogHead{Err: err.Error()}
	}
	return review.LogHead{OK: res.OK, Err: res.Error, LastSeq: res.LastSeq, Hash: res.LastHash}
}

func (s *reviewService) snapFor(ctx context.Context, req *reviewReq) (review.Snapshot, *baseline.ProfileDossier, []string, error) {
	unit, err := normalizeUnitArg(req.Unit, req.SHA)
	if err != nil {
		return review.Snapshot{}, nil, nil, err
	}
	sha := req.SHA
	if sha == "" {
		// Resolve the single profile first so the owner specs (keyed by
		// unit+sha) can be loaded.
		snap, p, shas, err := s.snapshot(ctx, unit, "", nil)
		if err != nil {
			return snap, nil, shas, err
		}
		if len(s.store.OwnerSpecs(unit, snap.SHA256)) == 0 {
			return snap, p, shas, nil
		}
		sha = snap.SHA256
	}
	return s.snapshot(ctx, unit, sha, s.store.OwnerSpecs(unit, sha))
}

func (s *reviewService) view(snap review.Snapshot, shas []string) reviewResponse {
	rd := snap.Readiness
	resp := reviewResponse{Enabled: true, Unit: snap.Unit, SHA256: snap.SHA256, Rubric: snap.Rubric, Readiness: &rd, Blockers: []review.Blocker{}, Dossier: snap.Hash(), ItemLog: &snap.ItemLog,
		Counts: map[string]int{}, Status: map[string]int{}, OtherSHAs: shas}
	return resp
}

func (s *reviewService) fill(resp *reviewResponse, snap review.Snapshot, allowDeferred bool) {
	li := s.store.LogInfo()
	resp.LogInfo = &li
	meta, active := s.store.Active(snap.Unit, snap.SHA256)
	resp.Active = active
	var decisions map[string]review.Decision
	if active {
		m := meta
		resp.Meta = &m
		decisions = s.store.Decisions(snap.Unit, snap.SHA256)
		if st, err := s.store.Check(snap, allowDeferred); err == nil {
			resp.Blockers = st.Report.Blockers
			if resp.Blockers == nil {
				resp.Blockers = []review.Blocker{}
			}
			resp.Stale = st.Report.Stale
			resp.Notes = append(resp.Notes, st.Notes...)
		} else {
			resp.Notes = append(resp.Notes, "check failed: "+err.Error())
		}
	} else {
		resp.Notes = append(resp.Notes, "no active review: run `xhelixctl review start`")
	}
	for _, it := range snap.Items {
		var dp *review.Decision
		if d, ok := decisions[it.ID]; ok {
			dd := d
			dp = &dd
		}
		st, why := review.StatusOf(it, dp)
		resp.Counts[it.Tier.String()]++
		resp.Status[string(st)]++
		resp.Items = append(resp.Items, reviewItemView{Item: it, Status: st, StaleReason: why, Preselected: it.Tier == tier.Safe && st == review.StatusUndecided, Locked: it.Tier == tier.Critical, Decision: dp})
	}
}

func (s *reviewService) start(ctx context.Context, req *reviewReq) (any, error) {
	by, err := s.operator(req.Operator)
	if err != nil {
		return nil, err
	}
	snap, _, shas, err := s.snapFor(ctx, req)
	if err != nil {
		return nil, err
	}
	meta, created, err := s.store.Start(snap, by, s.now())
	if err != nil {
		return nil, err
	}
	resp := s.view(snap, shas)
	resp.Created = created
	_ = meta
	s.fill(&resp, snap, false)
	resp.Items = nil // start returns the header; `show` lists the items
	return resp, nil
}

func (s *reviewService) show(ctx context.Context, req *reviewReq, itemsOnly bool) (any, error) {
	snap, _, shas, err := s.snapFor(ctx, req)
	if err != nil {
		return nil, err
	}
	resp := s.view(snap, shas)
	s.fill(&resp, snap, req.AllowDeferred)
	var filter tier.Tier
	if req.Tier != "" {
		if filter, err = tier.ParseTier(req.Tier); err != nil {
			return nil, err
		}
	}
	if filter != tier.Untiered || req.Status != "" || req.ID != "" {
		kept := resp.Items[:0]
		for _, it := range resp.Items {
			if filter != tier.Untiered && it.Tier != filter {
				continue
			}
			if req.Status != "" && string(it.Status) != req.Status {
				continue
			}
			if req.ID != "" && !hasPrefix(it.ID, req.ID) {
				continue
			}
			kept = append(kept, it)
		}
		resp.Items = kept
	}
	if itemsOnly {
		resp.Blockers = []review.Blocker{}
	}
	return resp, nil
}

func hasPrefix(s, p string) bool { return len(p) <= len(s) && s[:len(p)] == p }

func (s *reviewService) decide(ctx context.Context, req *reviewReq) (any, error) {
	by, err := s.operator(req.Operator)
	if err != nil {
		return nil, err
	}
	snap, _, shas, err := s.snapFor(ctx, req)
	if err != nil {
		return nil, err
	}
	res, err := s.store.Decide(snap, review.DecideReq{Op: review.Action(req.Op), Scope: req.Scope, ItemIDs: req.Items, Expect: req.Expect, Reason: req.Reason, By: by}, s.now())
	if err != nil {
		return nil, err
	}
	resp := s.view(snap, shas)
	s.fill(&resp, snap, req.AllowDeferred)
	resp.Items = nil
	resp.Applied, resp.Skipped = res.Applied, res.Skipped
	return resp, nil
}

func (s *reviewService) addOwn(ctx context.Context, req *reviewReq) (any, error) {
	by, err := s.operator(req.Operator)
	if err != nil {
		return nil, err
	}
	o := req.Own
	if o == nil {
		return nil, fmt.Errorf("owner item missing")
	}
	if o.Port < 0 || o.Port > 65535 {
		return nil, fmt.Errorf("port out of range")
	}
	spec := review.OwnerSpec{Kind: o.Kind, Host: o.Host, Port: uint16(o.Port), Proto: o.Proto, Path: o.Path, SHA256: o.ExecSHA256, Op: o.Op, Class: o.Class, Reason: o.Reason}
	spec.AddedAt, spec.AddedBy = s.now(), by
	spec, err = spec.Normalize()
	if err != nil {
		return nil, err
	}
	// Tier with the CURRENT learned evidence context (no owner specs of the
	// request itself); the store re-checks CRITICAL and duplicates.
	snap, p, shas, err := s.snapFor(ctx, req)
	if err != nil {
		return nil, err
	}
	_, _, ti := spec.TierItem()
	res, err := p.EvaluateOwnerItem(ti)
	if err != nil {
		return nil, err
	}
	item := spec.BuildItem(res)
	item.Badges = review.Badges(item, s.now())
	added, err := s.store.AddOwn(snap, spec, item, by, s.now())
	if err != nil {
		return nil, err
	}
	resp := s.view(snap, shas)
	resp.Items = []reviewItemView{{Item: added, Status: review.StatusAccepted}}
	resp.Applied = []string{added.ID}
	return resp, nil
}

func (s *reviewService) check(ctx context.Context, req *reviewReq) (any, error) {
	snap, _, shas, err := s.snapFor(ctx, req)
	if err != nil {
		return nil, err
	}
	resp := s.view(snap, shas)
	s.fill(&resp, snap, req.AllowDeferred)
	resp.Items = nil
	resp.OK = resp.Active && len(resp.Blockers) == 0
	return resp, nil
}

func (s *reviewService) prepare(ctx context.Context, req *reviewReq) (any, error) {
	if _, err := s.operator(req.Signer); err != nil {
		return nil, err
	}
	if req.Signer == "" || req.Signer == reviewLocalRoot {
		return nil, fmt.Errorf("a trusted signer key id is required to finalise")
	}
	snap, _, shas, err := s.snapFor(ctx, req)
	if err != nil {
		return nil, err
	}
	resp := s.view(snap, shas)
	c, st, err := s.store.Prepare(snap, req.AllowDeferred, req.Signer, s.now())
	if err != nil {
		if be, ok := err.(*review.BlockedError); ok {
			resp.Blockers = be.Report.Blockers
			s.fill(&resp, snap, req.AllowDeferred)
			resp.Items = nil
			return resp, nil
		}
		return nil, err
	}
	_ = st
	resp.Candidate, resp.OK = &c, true
	return resp, nil
}

func (s *reviewService) finalize(ctx context.Context, req *reviewReq) (any, error) {
	if req.Signer == "" || req.Signer == reviewLocalRoot {
		return nil, fmt.Errorf("a trusted signer key id is required to finalise")
	}
	pub, ok := s.trusted()[req.Signer]
	if !ok {
		return nil, fmt.Errorf("signer %q is not a trusted key id in %s", review.CleanText(req.Signer, 64), behaviorTrustDir)
	}
	snap, _, shas, err := s.snapFor(ctx, req)
	if err != nil {
		return nil, err
	}
	c, err := s.store.Commit(snap, req.Hash, req.Signature, req.Signer, pub, req.AllowDeferred, s.now())
	if err != nil {
		return nil, err
	}
	resp := s.view(snap, shas)
	resp.Candidate, resp.OK = &c, true
	li := s.store.LogInfo()
	resp.LogInfo = &li
	return resp, nil
}

func (s *reviewService) history(ctx context.Context, req *reviewReq) (any, error) {
	unit, err := normalizeUnitArg(req.Unit, req.SHA)
	if err != nil {
		return nil, err
	}
	shas := []string{req.SHA}
	if req.SHA == "" {
		if shas, err = s.store.UnitShas(unit); err != nil {
			return nil, err
		}
	}
	resp := reviewResponse{Enabled: true, Unit: unit, Blockers: []review.Blocker{}}
	for _, sha := range shas {
		cs, err := s.store.Candidates(unit, sha)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			resp.History = append(resp.History, reviewHistoryEntry{SHA256: c.SHA256, Revision: c.Revision, Hash: c.Hash, PreviousHash: c.PreviousHash, Signer: c.Signer, PreparedAt: c.PreparedAt, ReviewID: c.ReviewID, Counts: c.Counts})
		}
		if meta, ok := s.store.Active(unit, sha); ok {
			m := meta
			resp.Meta = &m
			resp.Active = true
		}
	}
	li := s.store.LogInfo()
	resp.LogInfo = &li
	return resp, nil
}

func (s *reviewService) verify(ctx context.Context, req *reviewReq) (any, error) {
	unit, err := normalizeUnitArg(req.Unit, req.SHA)
	if err != nil {
		return nil, err
	}
	res, err := review.VerifyLog(s.store.LogDir())
	if err != nil {
		return nil, err
	}
	out := reviewVerifyResult{DecisionLog: res, OK: res.OK}
	trusted := s.trusted()
	shas := []string{req.SHA}
	if req.SHA == "" {
		if shas, err = s.store.UnitShas(unit); err != nil {
			return nil, err
		}
	}
	for _, sha := range shas {
		dir, err := s.store.CandidateDir(unit, sha)
		if err != nil {
			return nil, err
		}
		rep := review.VerifyChainWith(dir, func(signer string) ed25519.PublicKey { return trusted[signer] })
		out.Chains = append(out.Chains, rep)
		out.OK = out.OK && rep.OK
	}
	return reviewResponse{Enabled: true, Unit: unit, Blockers: []review.Blocker{}, Verify: &out, OK: out.OK}, nil
}
