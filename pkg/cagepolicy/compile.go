package cagepolicy

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

var classPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Compile turns a verified review candidate into policy version `version`
// chained to previousHash. It is a PURE, DETERMINISTIC function: no clock,
// no I/O, no map iteration order in the output; created_at is the
// candidate's prepared_at. The caller is responsible for having verified the
// candidate's signature and chain (Store does); Compile re-checks the
// candidate hash and re-runs the review content rules plus independent
// checks, and REFUSES (never repairs) a candidate that violates them:
//
//   - any CRITICAL or untiered item, in any list;
//   - any accepted item that carries a CRITICAL reason, whatever its tier;
//   - any accept the review rules forbid (WARN without a written reason,
//     bulk WARN, NEUTRAL under the SAFE confirmation, ...);
//   - an owner-added item that aliases a learned item with a higher tier or
//     one the owner rejected (an owner alias cannot launder a decision);
//   - more than MaxEntries items.
//
// Everything not explicitly accepted stays out of the allow lists.
func Compile(c review.Candidate, version int, previousHash string) (Policy, error) {
	if version < 1 {
		return Policy{}, fmt.Errorf("policy version %d", version)
	}
	if (version == 1) != (previousHash == "") {
		return Policy{}, fmt.Errorf("previous_hash must be empty exactly for version 1")
	}
	if err := c.VerifyHash(); err != nil {
		return Policy{}, fmt.Errorf("source candidate: %w", err)
	}
	if err := c.ValidateContent(); err != nil {
		return Policy{}, fmt.Errorf("source candidate violates the review rules: %w", err)
	}
	all := make([]review.CandItem, 0, len(c.Accepted)+len(c.OwnerAdded)+len(c.Rejected)+len(c.Deferred))
	for _, l := range [][]review.CandItem{c.Accepted, c.OwnerAdded, c.Rejected, c.Deferred} {
		all = append(all, l...)
	}
	if len(all) > MaxEntries {
		return Policy{}, fmt.Errorf("candidate has %d items, more than the policy limit %d", len(all), MaxEntries)
	}
	for _, it := range all {
		if it.Tier == tier.Critical || it.Tier == tier.Untiered {
			return Policy{}, fmt.Errorf("item %s is %s: CRITICAL is never allowed and nothing untiered is compiled", it.ID, it.Tier)
		}
	}
	for _, it := range append(append([]review.CandItem(nil), c.Accepted...), c.OwnerAdded...) {
		for _, r := range it.Reasons {
			if r.Effect == tier.EffectCritical {
				return Policy{}, fmt.Errorf("accepted item %s carries a CRITICAL reason (%s): refused", it.ID, review.CleanText(r.Signal, 64))
			}
		}
	}
	if err := checkTierAndKind(c); err != nil {
		return Policy{}, err
	}
	if err := checkOwnerAliases(c); err != nil {
		return Policy{}, err
	}

	p := Policy{
		Format: PolicyFormat, FormatVersion: FormatVersion, PolicyVersion: version,
		Unit: c.Unit, SHA256: c.SHA256, Rubric: c.Rubric,
		Source:   Source{CandidateHash: c.Hash, Revision: c.Revision, Signer: c.Signer, MachineID: c.MachineID, ReviewID: c.ReviewID, PreparedAt: c.PreparedAt.UTC()},
		Defaults: Defaults{Egress: "deny", Exec: "deny", Listen: "deny"},
		Egress:   []EgressAllow{}, EgressNamed: []NamedAllow{}, Exec: []ExecAllow{}, Listen: []ListenAllow{}, Files: []FileAllow{}, Records: []RecordAllow{},
		Unmapped: []Unmapped{}, NotAllowed: []Denied{}, DeferredNotAllowed: []Denied{},
		CandidateCounts: map[string]int{}, AllowedByTier: map[string]int{}, AllowedByKind: map[string]int{},
		CompilerVersion: CompilerVersion, CreatedAt: c.PreparedAt.UTC(), PreviousHash: previousHash,
	}
	for k, v := range c.Counts {
		p.CandidateCounts[k] = v
	}

	egress := map[string]*EgressAllow{}
	named := map[string]*NamedAllow{}
	execs := map[string]*ExecAllow{}
	listens := map[string]*ListenAllow{}
	files := map[string]*FileAllow{}
	records := map[string]*RecordAllow{}

	denied := denyIndex(c)
	for _, it := range append(append([]review.CandItem(nil), c.Accepted...), c.OwnerAdded...) {
		b := basisOf(it)
		class, why := mapItem(it, b, egress, named, execs, listens, files, records)
		if class == "" {
			p.Unmapped = append(p.Unmapped, Unmapped{ItemID: it.ID, Kind: it.Kind, Key: it.Key, Tier: it.Tier, Why: why})
			continue
		}
		// an allow entry must never normalise to a behaviour the owner
		// rejected or deferred: deny wins, and it wins by refusing the compile
		if d, ok := denied.conflict(behaviourOf(it.Key)); ok {
			return Policy{}, fmt.Errorf("allowed item %s (%s) normalises to the same behaviour as %s item %s (%s): deny wins, compile refused",
				it.ID, review.CleanText(it.Key, 80), d.marker, d.id, review.CleanText(d.key, 80))
		}
		if hasWaiverText(it.Reason) && class != classEgress && class != classNamed {
			return Policy{}, fmt.Errorf("item %s (%s): an exercise waiver applies only to an outbound egress entry", it.ID, review.CleanText(it.Key, 80))
		}
		if class == classNamed || class == classRecord {
			continue // allows nothing in the kernel: not counted as allowed
		}
		p.AllowedByTier[it.Tier.String()]++
		p.AllowedByKind[string(it.Kind)]++
	}
	for _, it := range c.Rejected {
		p.NotAllowed = append(p.NotAllowed, deniedOf(it, MarkerExplicitDeny))
	}
	for _, it := range c.Deferred {
		p.DeferredNotAllowed = append(p.DeferredNotAllowed, deniedOf(it, MarkerLearnBlock))
	}

	for _, k := range sortedKeys(egress) {
		e := egress[k]
		sortBasis(e.Basis)
		e.Names, e.SNIs = uniqSorted(e.Names), uniqSorted(e.SNIs)
		w, err := waiverOf(e.Basis)
		if err != nil {
			return Policy{}, err
		}
		e.Waiver = w
		p.Egress = append(p.Egress, *e)
	}
	for _, k := range sortedKeys(named) {
		sortBasis(named[k].Basis)
		w, err := waiverOf(named[k].Basis)
		if err != nil {
			return Policy{}, err
		}
		named[k].Waiver = w
		p.EgressNamed = append(p.EgressNamed, *named[k])
	}
	for _, k := range sortedKeys(execs) {
		sortBasis(execs[k].Basis)
		p.Exec = append(p.Exec, *execs[k])
	}
	for _, k := range sortedKeys(listens) {
		sortBasis(listens[k].Basis)
		p.Listen = append(p.Listen, *listens[k])
	}
	for _, k := range sortedKeys(files) {
		sortBasis(files[k].Basis)
		p.Files = append(p.Files, *files[k])
	}
	for _, k := range sortedKeys(records) {
		sortBasis(records[k].Basis)
		p.Records = append(p.Records, *records[k])
	}
	sort.Slice(p.Unmapped, func(i, j int) bool { return p.Unmapped[i].ItemID < p.Unmapped[j].ItemID })
	sort.Slice(p.NotAllowed, func(i, j int) bool { return p.NotAllowed[i].ItemID < p.NotAllowed[j].ItemID })
	sort.Slice(p.DeferredNotAllowed, func(i, j int) bool { return p.DeferredNotAllowed[i].ItemID < p.DeferredNotAllowed[j].ItemID })

	p.Hash = p.ComputeHash()
	if p.Hash == "" {
		return Policy{}, fmt.Errorf("policy cannot be encoded")
	}
	if _, err := p.Encode(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// checkOwnerAliases re-applies the P3 alias rule at compile time: an
// owner-added item must not allow behaviour the owner rejected, and must
// carry at least the tier of every learned item it aliases.
func checkOwnerAliases(c review.Candidate) error {
	for _, ow := range c.OwnerAdded {
		if ow.Owner == nil {
			return fmt.Errorf("owner-added item %s has no owner spec", ow.ID)
		}
		check := func(list []review.CandItem, rejected bool) error {
			for _, l := range list {
				if !review.OwnerAliasesItem(*ow.Owner, l) {
					continue
				}
				if rejected {
					return fmt.Errorf("owner-added item %s allows behaviour of item %s that the owner rejected: refused", ow.ID, l.ID)
				}
				if l.Tier > ow.Tier {
					return fmt.Errorf("owner-added item %s (%s) aliases learned item %s of higher tier %s: tier laundering refused", ow.ID, ow.Tier, l.ID, l.Tier)
				}
			}
			return nil
		}
		if err := check(c.Accepted, false); err != nil {
			return err
		}
		if err := check(c.Deferred, false); err != nil {
			return err
		}
		if err := check(c.Rejected, true); err != nil {
			return err
		}
	}
	return nil
}

func basisOf(it review.CandItem) Basis {
	return Basis{ItemID: it.ID, Key: it.Key, Tier: it.Tier, Mode: it.Mode, Reason: it.Reason, DecidedBy: it.DecidedBy,
		OwnerAdded: it.Owner != nil, EvidenceHash: it.EvidenceHash, TierReasons: append([]tier.Reason(nil), it.Reasons...)}
}

func deniedOf(it review.CandItem, marker string) Denied {
	return Denied{ItemID: it.ID, Kind: it.Kind, Key: it.Key, Tier: it.Tier, Marker: marker, Reason: it.Reason, DecidedBy: it.DecidedBy}
}

func sortBasis(b []Basis) { sort.Slice(b, func(i, j int) bool { return b[i].ItemID < b[j].ItemID }) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func splitList(v string) []string {
	var out []string
	for _, n := range strings.Split(strings.ToLower(v), ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, review.CleanText(n, 253))
		}
	}
	return out
}

func lastCut(s, sep string) (string, string) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i+len(sep):]
}

// splitEgressKey splits the part of an egress item key after "egress:" into
// ip, port and transport. A legacy key has two fields (transport "").
func splitEgressKey(rest string) (ip, port, transport string) {
	parts := strings.Split(rest, "|")
	switch len(parts) {
	case 2:
		return parts[0], parts[1], ""
	case 3:
		return parts[0], parts[1], parts[2]
	}
	return rest, "", ""
}

func okProto(p string) bool { return p == "tcp" || p == "udp" }

func okPort(s string) (uint16, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

// cleanAbs is a clean absolute path that names ONE file: no wildcards (the
// enforcer would read them as patterns) and never the filesystem root.
func cleanAbs(p string) bool {
	return p != "" && p != "/" && len(p) <= review.MaxFieldBytes && path.IsAbs(p) && path.Clean(p) == p && review.CleanText(p, 0) == p &&
		!strings.ContainsAny(p, "*?[")
}

// splitListen splits "listen:<proto>:<port>" and
// "inbound:<proto>:<port>|<PeerClass>|<Bucket>" into proto, port and peer
// class (the bucket is a learning artefact and is dropped).
func splitListen(key string) (proto, port, peer string, ok bool) {
	rest := key[strings.Index(key, ":")+1:]
	head, tail, _ := strings.Cut(rest, "|")
	peer, _, _ = strings.Cut(tail, "|")
	proto, port, ok = strings.Cut(head, ":")
	return proto, port, strings.ToLower(peer), ok
}

// minTierOf is the lowest tier an item with these reasons may carry.
func minTierOf(rs []tier.Reason) tier.Tier {
	m := tier.Safe
	for _, r := range rs {
		switch r.Effect {
		case tier.EffectCritical:
			m = tier.Critical
		case tier.EffectWarn:
			if m < tier.Warn {
				m = tier.Warn
			}
		case tier.EffectNeutral:
			if m < tier.Neutral {
				m = tier.Neutral
			}
		}
	}
	return m
}

// expectedKind is the kind an item key form must carry ("" = unknown form).
func expectedKind(key string) tier.Kind {
	switch {
	case strings.HasPrefix(key, "egress:"):
		return tier.KindEgress
	case strings.HasPrefix(key, "exec:"):
		return tier.KindExec
	case strings.HasPrefix(key, "listen:"), strings.HasPrefix(key, "inbound:"):
		return tier.KindInbound
	case strings.HasPrefix(key, "file:"), strings.HasPrefix(key, "file_class:"):
		return tier.KindFile
	case strings.HasPrefix(key, "db:"):
		return tier.KindDB
	case strings.HasPrefix(key, "secret:"):
		return tier.KindSecret
	}
	return ""
}

// checkTierAndKind re-checks, for every ACCEPTED item, that its tier covers
// the strongest effect among its reasons and that its kind is the kind its
// key form claims. The compiler dispatches on the key alone, so a lying
// kind or a too-low tier would otherwise compile to an allow entry.
func checkTierAndKind(c review.Candidate) error {
	for _, it := range append(append([]review.CandItem(nil), c.Accepted...), c.OwnerAdded...) {
		if m := minTierOf(it.Reasons); it.Tier < m {
			return fmt.Errorf("accepted item %s is tier %s but carries a %s-effect reason: the tier must cover its reasons, refused", it.ID, it.Tier, m)
		}
		if k := expectedKind(it.Key); k != "" && it.Kind != k {
			return fmt.Errorf("accepted item %s has kind %s but a %s key form: refused", it.ID, it.Kind, k)
		}
	}
	return nil
}

// behaviour is the normalised identity of an item key: two keys with the
// same behaviour describe the same thing however they are spelled.
type behaviour struct {
	class string
	id    string
	peer  string // inbound only; "" = any peer
	// transport is the egress transport named by the key ("tcp", "udp",
	// "unknown") or "" for a legacy transport-less key. It is deliberately
	// NOT part of id: the exported BehaviourOf (used by the shadow gate to
	// look up denied items by ip:port) keeps the protocol-less id, so a
	// rejected item can only ever over-deny there, never under-deny.
	transport string
}

func behaviourOf(key string) behaviour {
	switch {
	case strings.HasPrefix(key, "egress:name:"):
		host, ps := lastCut(strings.TrimPrefix(key, "egress:name:"), "|")
		return behaviour{class: "egress", id: "name:" + strings.ToLower(host) + "|" + normPort(ps)}
	case strings.HasPrefix(key, "egress:"):
		ips, ps, tr := splitEgressKey(strings.TrimPrefix(key, "egress:"))
		if ip, err := netip.ParseAddr(ips); err == nil {
			return behaviour{class: "egress", id: ip.WithZone("").Unmap().String() + "|" + normPort(ps), transport: tr}
		}
	case strings.HasPrefix(key, "exec:"):
		sha, p := lastCutFirst(strings.TrimPrefix(key, "exec:"), "|")
		return behaviour{class: "exec", id: strings.ToLower(sha) + "|" + path.Clean(p)}
	case strings.HasPrefix(key, "listen:"), strings.HasPrefix(key, "inbound:"):
		pr, ps, peer, ok := splitListen(key)
		if ok {
			return behaviour{class: "listen", id: strings.ToLower(pr) + ":" + normPort(ps), peer: peer}
		}
	case strings.HasPrefix(key, "file:"):
		return behaviour{class: "file", id: path.Clean(strings.TrimPrefix(key, "file:"))}
	case strings.HasPrefix(key, "file_class:"):
		return behaviour{class: "fileclass", id: strings.ToLower(strings.TrimPrefix(key, "file_class:"))}
	}
	return behaviour{class: "raw", id: strings.ToLower(key)}
}

// normPort canonicalises a decimal port spelling ("0443", "+443" -> "443");
// anything unparsable is kept as is (it then only equals itself).
func normPort(s string) string {
	if n, err := strconv.Atoi(s); err == nil {
		return strconv.Itoa(n)
	}
	return s
}

// BehaviourTransport is the transport an egress item key names ("tcp",
// "udp", "unknown"), or "" for a legacy key and for every non-egress key.
// BehaviourOf's id stays protocol-less; this is the separate accessor.
func BehaviourTransport(key string) string { return behaviourOf(key).transport }

// DenialCoversTransport reports whether a denial whose key names denied
// covers an allow/observation over proto ("tcp", "udp" or "" = not known).
// Only a concrete denial against a different concrete proto is not covered;
// legacy ("") and "unknown" denials cover every transport.
func DenialCoversTransport(denied, proto string) bool {
	return !(concreteTransport(denied) && concreteTransport(proto) && denied != proto)
}

// concreteTransport reports a key transport that names exactly tcp or udp.
func concreteTransport(t string) bool { return t == "tcp" || t == "udp" }

type deniedRef struct{ id, key, marker, peer, transport string }

// denyIndex indexes rejected and deferred items by normalised behaviour.
type denyIdx map[string][]deniedRef

func denyIndex(c review.Candidate) denyIdx {
	idx := denyIdx{}
	add := func(l []review.CandItem, marker string) {
		for _, it := range l {
			b := behaviourOf(it.Key)
			k := b.class + "\x00" + b.id
			idx[k] = append(idx[k], deniedRef{id: it.ID, key: it.Key, marker: marker, peer: b.peer, transport: b.transport})
		}
	}
	add(c.Rejected, MarkerExplicitDeny)
	add(c.Deferred, MarkerLearnBlock)
	return idx
}

// conflict reports a denied item that the allowed behaviour overlaps. For
// inbound items the peer class scopes the overlap: an allow without a peer
// class covers every peer, so any denied sibling conflicts; otherwise the
// classes must match (or the denial must be peer-less).
func (d denyIdx) conflict(a behaviour) (deniedRef, bool) {
	for _, r := range d[a.class+"\x00"+a.id] {
		if a.class == "egress" && concreteTransport(a.transport) && concreteTransport(r.transport) && a.transport != r.transport {
			// An egress key carries its transport: a denial of concrete UDP
			// never blocks the TCP tuple. A transport-less (legacy) or
			// "unknown" key on either side covers every transport of its
			// ip:port (a bare connect() names no transport, so rejecting it
			// must not leave a tcp/udp allow open).
			continue
		}
		if a.class != "listen" || a.peer == "" || r.peer == "" || a.peer == r.peer {
			return r, true
		}
	}
	return deniedRef{}, false
}

// Entry classes returned by mapItem ("" = the item is not mapped).
const (
	classEgress = "egress"
	classNamed  = "named"
	classExec   = "exec"
	classListen = "listen"
	classFile   = "file"
	classRecord = "record"
)

// mapItem adds one accepted item to the entry maps. It returns the entry
// class, or "" with a reason when the item cannot be an exact enforceable
// entry.
func mapItem(it review.CandItem, b Basis, egress map[string]*EgressAllow, named map[string]*NamedAllow, execs map[string]*ExecAllow,
	listens map[string]*ListenAllow, files map[string]*FileAllow, records map[string]*RecordAllow) (string, string) {
	proto := it.Evidence["proto"]
	if it.Owner != nil && it.Owner.Proto != "" {
		proto = it.Owner.Proto
	}
	switch {
	case strings.HasPrefix(it.Key, "egress:name:"):
		host, ps := lastCut(strings.TrimPrefix(it.Key, "egress:name:"), "|")
		port, ok := okPort(ps)
		if !ok || !okProto(proto) || host == "" || review.CleanText(host, 0) != host {
			return "", "owner egress name without a valid port or protocol"
		}
		k := host + "|" + ps + "|" + proto
		n := named[k]
		if n == nil {
			n = &NamedAllow{Name: host, Port: port, Proto: proto}
			named[k] = n
		}
		n.Basis = append(n.Basis, b)
		return classNamed, ""
	case strings.HasPrefix(it.Key, "egress:"):
		ips, ps, keyTransport := splitEgressKey(strings.TrimPrefix(it.Key, "egress:"))
		ip, err := netip.ParseAddr(ips)
		port, okp := okPort(ps)
		if err != nil || ip.Zone() != "" || !okp {
			return "", "egress item without a valid IP or port"
		}
		canon := "egress:" + ip.String() + "|" + strconv.Itoa(int(port))
		if keyTransport != "" {
			canon += "|" + keyTransport
		}
		if ip.Is4In6() || it.Key != canon {
			return "", "egress key is not in canonical form (egress:<canonical ip>|<port>[|tcp|udp], no mapped-IPv4, signs or leading zeros): not allowed"
		}
		switch keyTransport {
		case "tcp", "udp":
			// The key names the transport the learner observed: it is
			// authoritative and cannot be overridden by evidence.
			if proto != "" && proto != keyTransport {
				return "", "egress item key names " + keyTransport + " but its evidence says " + proto + ": refused"
			}
			proto = keyTransport
		case "unknown":
			return "", "egress record has no known transport (a bare connect() was seen, no TCP/UDP evidence): recollect before it can be allowed"
		}
		if ip.IsUnspecified() || ip.IsMulticast() {
			return "", "egress destination is unspecified or multicast"
		}
		if !okProto(proto) {
			return "", "egress item without a tcp/udp protocol: cannot be an exact kernel tuple"
		}
		k := ip.String() + "|" + ps + "|" + proto
		e := egress[k]
		if e == nil {
			e = &EgressAllow{IP: ip.String(), Port: port, Proto: proto}
			egress[k] = e
		}
		e.Names = append(e.Names, splitList(it.Evidence["names"])...)
		e.SNIs = append(e.SNIs, splitList(it.Evidence["snis"])...)
		e.Basis = append(e.Basis, b)
		return classEgress, ""
	case strings.HasPrefix(it.Key, "exec:"):
		sha, p := lastCutFirst(strings.TrimPrefix(it.Key, "exec:"), "|")
		if !review.ValidSHA256(sha) || !cleanAbs(p) {
			return "", "exec item without a clean absolute path and sha256"
		}
		k := sha + "|" + p
		x := execs[k]
		if x == nil {
			x = &ExecAllow{Path: p, SHA256: sha}
			execs[k] = x
		}
		x.Basis = append(x.Basis, b)
		return classExec, ""
	case strings.HasPrefix(it.Key, "listen:") || strings.HasPrefix(it.Key, "inbound:"):
		pr, ps, peer, okb := splitListen(it.Key)
		port, ok := okPort(ps)
		if !okb || !ok || !okProto(pr) || strconv.Itoa(int(port)) != ps {
			return "", "listen item without a canonical protocol and port"
		}
		if peer != "" && !classPattern.MatchString(peer) {
			return "", "inbound item with an invalid peer class"
		}
		k := pr + "|" + ps + "|" + peer
		l := listens[k]
		if l == nil {
			l = &ListenAllow{Proto: pr, Port: port, PeerClass: peer}
			listens[k] = l
		}
		l.Basis = append(l.Basis, b)
		return classListen, ""
	case strings.HasPrefix(it.Key, "file_class:"):
		op, class, _ := strings.Cut(strings.TrimPrefix(it.Key, "file_class:"), ":")
		if (op != "read" && op != "write") || !classPattern.MatchString(class) {
			return "", "file class item without a valid operation and class"
		}
		k := "class|" + class + "|" + op
		f := files[k]
		if f == nil {
			f = &FileAllow{Class: class, Op: op}
			files[k] = f
		}
		f.Basis = append(f.Basis, b)
		return classFile, ""
	case strings.HasPrefix(it.Key, "file:"):
		p := strings.TrimPrefix(it.Key, "file:")
		if !cleanAbs(p) {
			return "", "file item without a clean absolute path"
		}
		var ops []string
		if n, _ := strconv.ParseUint(it.Evidence["reads"], 10, 64); n > 0 {
			ops = append(ops, "read")
		}
		if n, _ := strconv.ParseUint(it.Evidence["writes"], 10, 64); n > 0 {
			ops = append(ops, "write")
		}
		if len(ops) == 0 {
			return "", "file item with no recorded read or write operation"
		}
		// a path entry carries the path ONLY: the evidence class is context,
		// and an entry with both a path and a class would be ambiguous
		for _, op := range ops {
			k := "path|" + p + "|" + op
			f := files[k]
			if f == nil {
				f = &FileAllow{Path: p, Op: op}
				files[k] = f
			}
			f.Basis = append(f.Basis, b)
		}
		return classFile, ""
	case strings.HasPrefix(it.Key, "db:") || strings.HasPrefix(it.Key, "secret:"):
		k := it.Key
		r := records[k]
		if r == nil {
			r = &RecordAllow{Kind: it.Kind, Key: it.Key}
			records[k] = r
		}
		r.Basis = append(r.Basis, b)
		return classRecord, ""
	default:
		return "", "unknown item key form"
	}
}

// lastCutFirst splits "<sha>|<path>" at the FIRST separator (a path may
// itself contain '|').
func lastCutFirst(s, sep string) (string, string) {
	a, b, _ := strings.Cut(s, sep)
	return a, b
}
