package baseline

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase L3: tier every learned item of every (unit, exe sha256) profile.
//
// Tiering is EVIDENCE ONLY: it reads the unit-learning history and offline
// signal sources and never changes a policy, allowlist or enforcement. The
// only side effects (item log, learning incident, alert) live in the
// TierRunner (unit_tier_run.go).

// TierEnv supplies the non-L1 signals. Every hook is optional; a nil hook is
// "signal unavailable" (which can never produce SAFE). Hooks must be
// offline: tiering never triggers a new oracle or network query.
type TierEnv struct {
	// Reputation merges offline domainrep verdicts (feeds + cached oracle
	// results) for an IP and names. nil result = unavailable.
	Reputation func(ip string, names []string) *tier.Reputation
	// DestClass is destclass.Classify (class, source) for ip + host.
	DestClass func(ip net.IP, host string, port uint16) (string, string)
	// KnownGood reports a knowngood host match (confidence, category).
	KnownGood func(host string) (confidence, category string, ok bool)
	// HostClass is assetclass ClassifyHost.
	HostClass func(ip, sni string, port uint16) string
	// CDNProvider is cdndetect.LookupProviderString ("" = not CDN).
	CDNProvider func(ip string) string
	// Brand reports a high-severity brand lookalike for a name.
	Brand func(name string) (high bool, detail string)
	// IsMetadata reports a cloud metadata endpoint IP.
	IsMetadata func(ip string) bool
	// PackageOwned is the ownership oracle (tier.DpkgOwnership.Owned).
	PackageOwned func(path, sha string) (tier.Tri, string)
	// PrefetchOwnership resolves many paths at once (optional).
	PrefetchOwnership func(paths []string)
	// Sticky reports an item that was CRITICAL in the item log: it stays
	// CRITICAL (release only through a reviewed learning incident).
	Sticky func(unit, sha, key string) (seq uint64, ok bool)
}

// TieredItem is one tiered learned item (behavior.items, item log).
type TieredItem struct {
	Unit      string            `json:"unit"`
	SHA256    string            `json:"sha256"`
	Kind      tier.Kind         `json:"kind"`
	Key       string            `json:"key"`
	Tier      tier.Tier         `json:"tier"`
	Reasons   []tier.Reason     `json:"reasons"`
	Evidence  map[string]string `json:"evidence,omitempty"`
	FirstSeen time.Time         `json:"first_seen,omitempty"`
	LastSeen  time.Time         `json:"last_seen,omitempty"`
	Rubric    string            `json:"rubric"`
	// NeverAllowed is true for CRITICAL items (owner decision 2).
	NeverAllowed bool `json:"never_allowed,omitempty"`
}

// itemSources is the intersection of flag sources over the windows that
// contain an item. legacy = some window predates L3 flag extraction.
type itemSources struct {
	mask   UnitSignal
	set    bool
	legacy bool
}

func (s *itemSources) add(w *Window) {
	m := UnitSignalFromNames(w.SignalSources)
	if m&UnitSigRecorded == 0 {
		s.legacy = true
	}
	if !s.set {
		s.mask, s.set = m, true
		return
	}
	s.mask &= m
}

// dnsAttributed: the dns_attribution bit held for every (L3-recorded)
// window containing the item.
func (s itemSources) dnsAttributed() bool {
	return s.set && !s.legacy && s.mask&UnitSigRecorded != 0 && s.mask&UnitSigDNSAttribution != 0
}

func (s itemSources) signals(sig *tier.Signals) {
	sig.FlagsRecorded = s.set && !s.legacy && s.mask&UnitSigRecorded != 0
	sig.FlagSources = map[string]bool{}
	if !sig.FlagsRecorded {
		return
	}
	for _, n := range UnitSignalNames(s.mask) {
		sig.FlagSources[n] = true
	}
}

func mergeCounts(dst, src map[string]uint64) map[string]uint64 {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]uint64, len(src))
	}
	for k, v := range src {
		dst[k] += v
	}
	return dst
}

type destVerdict struct {
	class, source string
	knownGood     string
	kgCategory    string
}

func primaryHost(snis, names []string) string {
	if len(snis) > 0 {
		return snis[0]
	}
	if len(names) > 0 {
		return names[0]
	}
	return ""
}

func (p *ProfileDossier) classify(ip string, port uint16, snis, names []string) destVerdict {
	key := ip + "|" + strconv.Itoa(int(port)) + "|" + strings.Join(snis, ",") + "|" + strings.Join(names, ",")
	if v, ok := p.destClass[key]; ok {
		return v
	}
	var v destVerdict
	env := p.tierEnv
	if env != nil && env.DestClass != nil {
		v.class, v.source = env.DestClass(net.ParseIP(ip), primaryHost(snis, names), port)
		// destclass ranks SNI above CIDR without checking the IP serves it;
		// classify every host and keep the least trusted class.
		for _, h := range append(append([]string(nil), snis...), names...) {
			if c, src := env.DestClass(net.ParseIP(ip), h, port); classTrust(c) < classTrust(v.class) {
				v.class, v.source = c, src
			}
		}
	}
	if env != nil && env.KnownGood != nil {
		hosts := append(append([]string(nil), snis...), names...)
		all := len(hosts) > 0
		for _, h := range hosts {
			conf, cat, ok := env.KnownGood(h)
			if !ok {
				all = false
				break
			}
			if v.knownGood == "" || conf == "likely" {
				v.knownGood, v.kgCategory = conf, cat
			}
		}
		if !all {
			v.knownGood, v.kgCategory = "", ""
		}
	}
	if p.destClass == nil {
		p.destClass = map[string]destVerdict{}
	}
	if len(p.destClass) < dossierMaxDests*2 {
		p.destClass[key] = v
	}
	return v
}

// classTrust orders destclass classes for "least trusted wins".
func classTrust(c string) int {
	switch c {
	case "private", "os_update", "dev_registry":
		return 3
	case "cdn", "cloud_provider", "fleet_baseline":
		return 2
	case "unknown":
		return 1
	case "intel_bad", "":
		return 0
	}
	return 1
}

// comboWeakPrefix marks a combo whose destination is unknown-but-named with
// no observed weak-name / bare-IP / threat evidence (WARN, never CRITICAL).
const comboWeakPrefix = "weak|"

func comboSignals(c string) (strong, weak bool, detail string) {
	if strings.HasPrefix(c, comboWeakPrefix) {
		return false, true, strings.TrimPrefix(c, comboWeakPrefix)
	}
	return c != "", false, c
}

// setCombo records c unless a combo is already set; a strong combo replaces
// a weak one.
func setCombo(cur *string, c string, weak bool) {
	if weak {
		c = comboWeakPrefix + c
	}
	if *cur == "" || (strings.HasPrefix(*cur, comboWeakPrefix) && !weak) {
		*cur = c
	}
}

// windowDestEvidence reports, for a window's destination, whether it is
// observed bare-IP (no name/SNI, DNS attribution held for the window, public
// destination) or carries an observed weak-name / threat signal.
func (p *ProfileDossier) windowDestEvidence(w *Window, ip string, port uint16, snis, names []string) bool {
	m := UnitSignalFromNames(w.SignalSources)
	if len(snis) == 0 && len(names) == 0 {
		return m&UnitSigRecorded != 0 && m&UnitSigDNSAttribution != 0 && tier.IsPublicDestination(ip, port)
	}
	if p.tierEnv != nil && p.tierEnv.Reputation != nil {
		return tier.WeakName(p.tierEnv.Reputation(ip, append(append([]string(nil), names...), snis...)))
	}
	return false
}

// noteWindowCombos records the §6.2 same-window combo: a sensitive path /
// secret read and an unknown destination in the same (profile, hour).
func (p *ProfileDossier) noteWindowCombos(w *Window) {
	var reads []string
	for path, f := range w.SensitiveFiles {
		if f.Reads > 0 && tier.IsSensitiveFileClass(f.Class) {
			reads = append(reads, path)
		}
	}
	var secrets []string
	for k := range w.SecretAccess {
		secrets = append(secrets, k)
	}
	var classReads []string
	for k := range w.FileAccess {
		if op, class, ok := strings.Cut(k, ":"); ok && op == "read" && tier.IsSensitiveFileClass(class) {
			classReads = append(classReads, k)
		}
	}
	if len(reads)+len(secrets)+len(classReads) == 0 {
		return
	}
	sort.Strings(reads)
	sort.Strings(secrets)
	sort.Strings(classReads)
	// "Unknown" requires the known-good oracle to have run (missing data
	// never raises a tier). Strong destinations (observed bare IP / weak
	// name / threat) make the combo CRITICAL; the rest are WARN-only.
	var unknown, strong []string
	for key, s := range w.NetOut {
		v := p.classify(s.IP, s.Port, s.SNIs, s.Names)
		if v.class == "unknown" && v.knownGood == "" && p.tierEnv != nil && p.tierEnv.KnownGood != nil {
			unknown = append(unknown, key)
			if p.windowDestEvidence(w, s.IP, s.Port, s.SNIs, s.Names) {
				strong = append(strong, key)
			}
		}
	}
	if len(unknown) == 0 {
		return
	}
	sort.Strings(unknown)
	sort.Strings(strong)
	weak := len(strong) == 0
	if !weak {
		unknown = strong
	}
	hour := w.Hour.UTC().Format("2006-01-02T15")
	what := append(append(append([]string(nil), reads...), secrets...), classReads...)[0]
	for _, key := range unknown {
		if d := p.dests[key]; d != nil {
			setCombo(&d.combo, hour+": read "+what, weak)
		}
	}
	detail := hour + ": unknown dest " + unknown[0]
	for _, path := range reads {
		if f := p.sensitive[path]; f != nil {
			setCombo(&f.combo, detail, weak)
		}
	}
	for _, k := range secrets {
		if c := p.counts["secret_access"][k]; c != nil {
			setCombo(&c.combo, detail, weak)
		}
	}
	for _, k := range classReads {
		if c := p.counts["file_access"][k]; c != nil {
			setCombo(&c.combo, detail, weak)
		}
	}
}

func setReasons(t *tier.Tier, r *[]tier.Reason, res tier.Result) {
	*t, *r = res.Tier, res.Reasons
}

// tierItems evaluates every item of p (after finish and child linking).
func (p *ProfileDossier) tierItems(unit string) {
	env := p.tierEnv
	if env == nil {
		return
	}
	sha := p.Readiness.SHA256
	base := tier.Signals{}
	pmOwned := map[string]tier.Tri{} // per-path ownership verdict (package-manager carve-out)
	// Profile context: ownership over every verified exec path.
	if env.PackageOwned != nil && len(p.ExePaths) > 0 {
		if env.PrefetchOwnership != nil {
			env.PrefetchOwnership(p.ExePaths)
		}
		// Any No -> No; else any Unknown -> Unknown; else Yes.
		base.PackageOwned = tier.Yes
		var details []string
		for _, path := range p.ExePaths {
			t, d := env.PackageOwned(path, sha)
			details = append(details, d)
			pmOwned[path] = t
			switch {
			case t == tier.No:
				base.PackageOwned = tier.No
			case t == tier.Unknown && base.PackageOwned != tier.No:
				base.PackageOwned = tier.Unknown
			}
		}
		base.PackageOwnedDetail = strings.Join(details, "; ")
	} else if env.PackageOwned == nil {
		base.PackageOwnedDetail = "ownership oracle not configured"
	} else {
		base.PackageOwnedDetail = "no verified executable path"
	}
	for _, path := range p.ExePaths {
		base.WebServerOrigin = base.WebServerOrigin || tier.IsWebServerPath(path)
		base.TmpOrWebrootExec = base.TmpOrWebrootExec || tier.IsTmpOrWebrootPath(path)
		base.PackageManager = base.PackageManager || tier.IsPackageManager(path, pmOwned[path])
	}
	for _, x := range append(append([]*ExecSummary(nil), p.Execs...), p.ChildExecs...) {
		base.TmpOrWebrootExec = base.TmpOrWebrootExec || tier.IsTmpOrWebrootPath(x.Path)
	}
	p.baseSig, p.baseSet = base, true
	p.Items = nil
	p.Readiness.TierCounts = map[string]int{}
	add := func(kind tier.Kind, key string, it tier.Item, sig tier.Signals, first, last time.Time, ev map[string]string, siblings ...tier.Result) tier.Result {
		it.Kind, it.Key = kind, key
		res := tier.Evaluate(it, sig)
		// Evidence of an unknown-transport sibling record of the same
		// ip:port is never discarded: this item is at least as severe as
		// the sibling would have been tiered alone.
		for _, sb := range siblings {
			if sb.Tier > res.Tier {
				res.Tier = sb.Tier
				for _, r := range sb.Reasons {
					r.Signal = "unknown_transport_sibling:" + r.Signal
					res.Reasons = append(res.Reasons, r)
				}
			}
		}
		if env.Sticky != nil {
			if seq, ok := env.Sticky(unit, sha, key); ok && res.Tier != tier.Critical {
				res.Tier = tier.Critical
				res.Reasons = append(res.Reasons, tier.Reason{Signal: "sticky_critical", Value: "CRITICAL in item log at seq " + strconv.FormatUint(seq, 10) + "; released only by a reviewed learning incident", Effect: tier.EffectCritical})
			}
		}
		p.Readiness.TierCounts[res.Tier.String()]++
		p.Items = append(p.Items, &TieredItem{Unit: unit, SHA256: sha, Kind: kind, Key: key, Tier: res.Tier, Reasons: res.Reasons, Evidence: ev, FirstSeen: first, LastSeen: last, Rubric: res.Rubric, NeverAllowed: res.Tier == tier.Critical})
		return res
	}
	// A bare connect() syscall names no transport. When the same ip:port
	// also has a record whose transport an event did name, the unknown
	// record adds no reviewable item (it stays in the dossier, visible, and
	// is never promoted into either transport).
	known := map[string]bool{}
	for _, d := range p.Outbound {
		if d.Transport == TransportTCP || d.Transport == TransportUDP {
			known[d.IP+"|"+strconv.Itoa(int(d.Port))] = true
		}
	}
	// The skipped unknown record's evidence is tiered on its own and folded
	// into every known-transport item of that ip:port (add's siblings).
	destInput := func(d *DestSummary) (tier.Item, tier.Signals) {
		sig := base
		d.src.signals(&sig)
		v := p.classify(d.IP, d.Port, d.SNIs, d.Names)
		sig.DestClass, sig.DestClassSource = v.class, v.source
		sig.KnownGood, sig.KnownGoodCategory, sig.KnownGoodAvailable = v.knownGood, v.kgCategory, env.KnownGood != nil
		if env.Reputation != nil {
			sig.Reputation = env.Reputation(d.IP, append(append([]string(nil), d.Names...), d.SNIs...))
		}
		if env.HostClass != nil {
			sig.HostClass = env.HostClass(d.IP, primaryHost(d.SNIs, d.Names), d.Port)
		}
		if env.CDNProvider != nil {
			sig.CDNProvider = env.CDNProvider(d.IP)
		}
		if env.Brand != nil {
			sig.BrandAvailable = true
			for _, h := range append(append([]string(nil), d.SNIs...), d.Names...) {
				if hi, det := env.Brand(h); hi {
					sig.BrandHigh, sig.BrandDetail = true, h+": "+det
					break
				}
			}
		}
		if env.IsMetadata != nil {
			sig.IMDS = env.IsMetadata(d.IP)
		}
		sig.ComboSensitiveUnknownDest, sig.ComboSensitiveUnknownDestWeak, sig.ComboDetail = comboSignals(d.combo)
		return tier.Item{Kind: tier.KindEgress, IP: d.IP, Port: d.Port, Proto: d.Proto, Names: d.Names, SNIs: d.SNIs, Flags: d.Signals}, sig
	}
	for _, d := range p.Outbound {
		dk := d.IP + "|" + strconv.Itoa(int(d.Port))
		if d.Transport == TransportUnknown && known[dk] {
			continue
		}
		it, sig := destInput(d)
		var siblings []tier.Result
		if d.Transport == TransportTCP || d.Transport == TransportUDP {
			for _, u := range p.Outbound {
				if u.Transport == TransportUnknown && u.IP+"|"+strconv.Itoa(int(u.Port)) == dk {
					uit, usig := destInput(u)
					uit.Kind, uit.Key = tier.KindEgress, "egress:"+netOutKeyT(u.IP, u.Port, u.Transport)
					siblings = append(siblings, tier.Evaluate(uit, usig))
				}
			}
		}
		// Legacy records keep the legacy item key (egress:<ip>|<port>) so
		// earlier reviews of them still resolve; every transport-keyed record
		// gets egress:<ip>|<port>|<tcp|udp|unknown>.
		key := "egress:" + netOutKey(d.IP, d.Port)
		if d.Transport != TransportLegacy {
			key = "egress:" + netOutKeyT(d.IP, d.Port, d.Transport)
		}
		ev := map[string]string{"dest": d.IP + ":" + strconv.Itoa(int(d.Port)), "proto": d.Proto, "transport": d.Transport,"names": strings.Join(d.Names, ","), "snis": strings.Join(d.SNIs, ","), "name_match": d.NameMatch, "direct_to_ip": d.DirectToIP,
			"connects": u64(d.Connects + d.ConnectSyscalls), "bytes_out": u64(d.BytesOut), "bytes_in": u64(d.BytesIn), "windows": strconv.Itoa(d.Windows), "active_days": strconv.Itoa(d.ActiveDays), "signals": countsString(d.Signals)}
		res := add(tier.KindEgress, key, it, sig, d.FirstSeen, d.LastSeen, ev, siblings...)
		setReasons(&d.Tier, &d.TierReasons, res)
	}
	for _, in := range p.Inbound {
		key := "inbound:" + in.Proto + ":" + strconv.Itoa(int(in.LocalPort)) + "|" + in.PeerClass + "|" + in.Bucket
		res := add(tier.KindInbound, key, tier.Item{LocalPort: in.LocalPort, PeerClass: in.PeerClass, Proto: in.Proto}, base, in.FirstSeen, in.LastSeen,
			map[string]string{"accepts": u64(in.Accepts), "bytes_in": u64(in.BytesIn), "bytes_out": u64(in.BytesOut), "windows": strconv.Itoa(in.Windows)})
		setReasons(&in.Tier, &in.TierReasons, res)
	}
	for i := range p.ListenPorts {
		c := &p.ListenPorts[i]
		res := add(tier.KindInbound, "listen:"+c.Key, tier.Item{}, base, time.Time{}, time.Time{}, map[string]string{"binds": u64(c.Count), "windows": strconv.Itoa(c.Windows)})
		setReasons(&c.Tier, &c.TierReasons, res)
	}
	for _, x := range p.Execs {
		sig := base
		x.src.signals(&sig)
		res := add(tier.KindExec, "exec:"+x.SHA256+"|"+x.Path, tier.Item{Path: x.Path, SHA256: x.SHA256, Flags: x.Signals}, sig, time.Time{}, time.Time{},
			map[string]string{"count": u64(x.Count), "parents": strings.Join(x.ParentComms, ","), "shapes": strconv.Itoa(len(x.Shapes)), "signals": countsString(x.Signals)})
		setReasons(&x.Tier, &x.TierReasons, res)
	}
	for i := range p.SensitiveFiles {
		f := &p.SensitiveFiles[i]
		sig := base
		if src := p.sensitive[f.Path]; src != nil {
			f.combo = src.combo
		}
		sig.ComboSensitiveUnknownDest, sig.ComboSensitiveUnknownDestWeak, sig.ComboDetail = comboSignals(f.combo)
		res := add(tier.KindFile, "file:"+f.Path, tier.Item{Path: f.Path, Class: f.Class, Reads: f.Reads, Writes: f.Writes}, sig, time.Time{}, time.Time{},
			map[string]string{"class": f.Class, "reads": u64(f.Reads), "writes": u64(f.Writes), "windows": strconv.Itoa(f.Windows)})
		setReasons(&f.Tier, &f.TierReasons, res)
	}
	for i := range p.FileAccess {
		c := &p.FileAccess[i]
		op, class, _ := strings.Cut(c.Key, ":")
		it := tier.Item{Class: class}
		if op == "write" {
			it.Writes = c.Count
		} else {
			it.Reads = c.Count
		}
		sig := base
		if src := p.counts["file_access"][c.Key]; src != nil {
			sig.ComboSensitiveUnknownDest, sig.ComboSensitiveUnknownDestWeak, sig.ComboDetail = comboSignals(src.combo)
		}
		res := add(tier.KindFile, "file_class:"+c.Key, it, sig, time.Time{}, time.Time{}, map[string]string{"opens": u64(c.Count), "windows": strconv.Itoa(c.Windows)})
		setReasons(&c.Tier, &c.TierReasons, res)
	}
	for i := range p.SecretAccess {
		c := &p.SecretAccess[i]
		class, _, _ := strings.Cut(c.Key, "|")
		sig := base
		if src := p.counts["secret_access"][c.Key]; src != nil {
			sig.ComboSensitiveUnknownDest, sig.ComboSensitiveUnknownDestWeak, sig.ComboDetail = comboSignals(src.combo)
		}
		res := add(tier.KindSecret, "secret:"+c.Key, tier.Item{Class: class}, sig, time.Time{}, time.Time{}, map[string]string{"count": u64(c.Count), "windows": strconv.Itoa(c.Windows)})
		setReasons(&c.Tier, &c.TierReasons, res)
	}
	for i := range p.DBOps {
		c := &p.DBOps[i]
		res := add(tier.KindDB, "db:"+c.Key, tier.Item{}, base, time.Time{}, time.Time{}, map[string]string{"count": u64(c.Count), "windows": strconv.Itoa(c.Windows)})
		setReasons(&c.Tier, &c.TierReasons, res)
	}
	if n := p.Readiness.TierCounts[tier.Critical.String()]; n > 0 {
		p.Readiness.Blockers = append(p.Readiness.Blockers, CriticalBlocker(n))
		p.Readiness.CriticalItems = n
		p.Readiness.Ready = false
	}
}

// CriticalBlocker is the readiness blocker text for n CRITICAL learned items.
func CriticalBlocker(n int) string {
	return fmt.Sprintf("%d CRITICAL learned item(s): never allowed into policy; investigate as an incident", n)
}

func u64(n uint64) string { return strconv.FormatUint(n, 10) }

func countsString(m map[string]uint64) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+u64(m[k]))
	}
	return strings.Join(parts, ",")
}

// Tier run bounds.
const (
	// tierMaxProfilesPerPass bounds memory of one history walk; units
	// beyond it are deferred to another walk of the same run.
	tierMaxProfilesPerPass = 256
	tierMaxPasses          = 16
)

// TierUnitsOptions selects the history for a tier run.
type TierUnitsOptions struct {
	Dir  string
	Now  time.Time
	Days int
	Env  *TierEnv
}

// TierUnits tiers every profile of every unit in the lookback with one
// history walk per batch of at most tierMaxProfilesPerPass profiles, and
// hands each finished unit to visit (then releases it). Units that still do
// not fit after tierMaxPasses walks are reported in deferred.
func TierUnits(opt TierUnitsOptions, visit func(unit string, profiles []*ProfileDossier)) (errs []string, deferred []string, err error) {
	now := opt.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	days := lookbackDays(opt.Days)
	done := map[string]bool{}
	for pass := 0; pass < tierMaxPasses; pass++ {
		admitted := map[string]map[string]*ProfileDossier{}
		nprof := 0
		skipped := map[string]bool{}
		e, walkErr := WalkUnitHistory(opt.Dir, now, days, func(w *Window) {
			unit, sha := w.Subject.Application, w.Subject.Version
			if done[unit] || skipped[unit] {
				return
			}
			ps := admitted[unit]
			p := ps[sha]
			if p == nil {
				if ps == nil && nprof >= tierMaxProfilesPerPass {
					skipped[unit] = true
					return
				}
				if len(ps) >= dossierMaxProfiles {
					return // same cap as the dossier
				}
				if ps == nil {
					ps = map[string]*ProfileDossier{}
					admitted[unit] = ps
				}
				p = newProfileDossier(unit, sha)
				p.tierEnv = opt.Env
				ps[sha] = p
				nprof++
			}
			p.Readiness.add(w)
			p.addFeatures(w)
		})
		if walkErr != nil {
			return errs, nil, walkErr
		}
		errs = mergeErrs(errs, e)
		units := make([]string, 0, len(admitted))
		for u := range admitted {
			units = append(units, u)
		}
		sort.Strings(units)
		for _, u := range units {
			var list []*ProfileDossier
			for _, p := range admitted[u] {
				p.finish(nil)
				list = append(list, p)
			}
			linkChildExecs(list)
			sort.Slice(list, func(i, j int) bool { return list[i].Readiness.SHA256 < list[j].Readiness.SHA256 })
			for _, p := range list {
				p.tierItems(u)
			}
			visit(u, list)
			done[u] = true
		}
		if len(skipped) == 0 {
			return errs, nil, nil
		}
		if pass == tierMaxPasses-1 {
			for u := range skipped {
				deferred = append(deferred, u)
			}
			sort.Strings(deferred)
		}
	}
	return errs, deferred, nil
}

func linkChildExecs(profiles []*ProfileDossier) {
	for _, parent := range profiles {
		for _, p := range profiles {
			for _, x := range p.Execs {
				for _, ps := range x.ParentSHAs {
					if ps == parent.Readiness.SHA256 {
						parent.ChildExecs = append(parent.ChildExecs, x)
						break
					}
				}
			}
		}
	}
}
