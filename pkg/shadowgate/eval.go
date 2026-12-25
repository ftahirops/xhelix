// Package shadowgate is Phase P5 of the learn -> review -> policy line: the
// userspace shadow soak that gates activation of a compiled cage policy.
//
// OWNER DECISION (binding): the daemon evaluates every live event of a unit
// against the COMPILED policy version IN USERSPACE and records what the
// policy WOULD have blocked. There is NO kernel change and NO enforcement
// here: nothing in this package blocks, drops, delays or mutates an event,
// a policy, a cgroup or a BPF map. Shadow evaluation is OBSERVATION; the
// result is a signed (attested) gate report that cagepolicy's activation
// flow consumes. Prevention only starts when P6 enforces an active policy.
//
// Cost on the event path: one RWMutex read lock, a few map lookups on
// comparable struct keys and 5-8 atomic adds per EVALUATED event of an
// ATTRIBUTED unit that has an active shadow; zero allocations for an
// allowed event (TestObserveAllowedZeroAllocs). Events of units without a
// shadow cost one atomic pointer load. A would-block takes a per-window
// mutex and allocates its canonical key string; the number of distinct rows
// is bounded per window, so would-block spam costs counters, not memory.
package shadowgate

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Kind is the class of an evaluated event.
type Kind string

const (
	KindEgress    Kind = "egress"     // outbound connect
	KindExec      Kind = "exec"       // process image start
	KindListen    Kind = "listen"     // bind / accept on a local port
	KindFileWrite Kind = "file_write" // file opened for write, by class
)

// Kinds is the stable order of the evaluated kinds.
var Kinds = []Kind{KindEgress, KindExec, KindListen, KindFileWrite}

const (
	protoTCP = 6
	protoUDP = 17
)

// Observation is one event reduced to what the policy can judge.
type Observation struct {
	Kind Kind
	// egress
	Addr  netip.Addr
	Port  uint16
	Proto uint8 // 6 tcp, 17 udp, 0 unknown (syscall-level connect record)
	// exec
	SHA, Path string
	// listen (Accept: the local port of an accepted flow; PeerIP only for
	// classifying owner denials on the block path)
	Accept bool
	PeerIP string
	// file write
	Class, FilePath string
}

// Result is the verdict of one evaluation.
type Result uint8

const (
	// Allowed: an exact allow entry matched.
	Allowed Result = iota + 1
	// AllowedAmbiguousProto: a connect whose protocol the record does not
	// carry matched an allow entry of tcp or udp. Counted and reported,
	// never hidden.
	AllowedAmbiguousProto
	// ExpectedBlock: not allowed, and the behaviour is an item the owner
	// explicitly REJECTED (explicit_deny).
	ExpectedBlock
	// WouldBlock: not allowed and not explained by a rejected item
	// (default deny; also owner-DEFERRED items, which are not rejected).
	WouldBlock
	// Unattributed: the event cannot be judged (missing or ambiguous
	// fields). Never counted as allowed or blocked.
	Unattributed
)

// Verdict is the result plus, for blocks, the canonical item key.
type Verdict struct {
	Result Result
	Key    string // same key forms as the review items / cagepolicy.Compile
	Proto  string // "tcp" | "udp" | "" (display)
	Marker string // explicit_deny | learn_block | ""
	// Entry is 1 + the index (Evaluator.EgressEntries) of the exact egress
	// tuple an Allowed (known-protocol) egress verdict matched; 0 otherwise.
	Entry int
}

// EgressEntry is one exact outbound tuple of the policy: a REQUIRED coverage
// dependency of the gate (F1).
type EgressEntry struct {
	Addr  netip.Addr
	Port  uint16
	Proto uint8
}

// Key is the canonical "<ip>|<port>|<tcp|udp>" form used in windows and
// reports.
func (e EgressEntry) Key() string {
	return e.Addr.String() + "|" + strconv.Itoa(int(e.Port)) + "|" + protoName(e.Proto)
}

type egressKey struct {
	addr  netip.Addr
	port  uint16
	proto uint8
}
type execKey struct{ sha, path string }
type listenKey struct {
	proto uint8
	port  uint16
}

type denyRef struct {
	marker    string
	peer      string
	transport string // egress key transport; "" legacy
}

// Evaluator is the immutable lookup structure built once from one policy
// version. Eval is safe for concurrent use.
type Evaluator struct {
	egress  map[egressKey]int // value: index into entries
	entries []EgressEntry
	exec    map[execKey]struct{}
	listen  map[listenKey]struct{}
	fileC   map[string]struct{} // write-capable classes
	fileP   map[string]struct{} // write-capable exact paths
	deny    map[string][]denyRef

	// CannotShadow lists accepted entries the shadow cannot judge.
	CannotShadow []string
	// Critical is the number of CRITICAL basis items found anywhere in the
	// policy (a compiled policy has none; any is a hard gate failure).
	Critical int
}

func denyKey(class, id string) string { return class + "\x00" + id }

// NewEvaluator builds the evaluator from a policy. The policy hash must
// verify (a tampered policy is never shadowed) and every egress tuple is
// re-validated through Policy.EgressEndpoints. Allow entries that normalise
// to a denied behaviour are DROPPED (deny wins, the same rule the compiler
// enforces by refusing).
func NewEvaluator(p cagepolicy.Policy) (*Evaluator, error) {
	if _, err := p.EgressEndpoints(); err != nil { // verifies the hash too
		return nil, err
	}
	e := &Evaluator{
		egress: map[egressKey]int{}, exec: map[execKey]struct{}{}, listen: map[listenKey]struct{}{},
		fileC: map[string]struct{}{}, fileP: map[string]struct{}{}, deny: map[string][]denyRef{},
	}
	for _, d := range p.NotAllowed {
		e.addDeny(d.Key, cagepolicy.MarkerExplicitDeny)
	}
	for _, d := range p.DeferredNotAllowed {
		e.addDeny(d.Key, cagepolicy.MarkerLearnBlock)
	}
	denied := func(key, proto string) bool {
		c, id, peer := cagepolicy.BehaviourOf(key)
		for _, r := range e.deny[denyKey(c, id)] {
			if c == "egress" && !cagepolicy.DenialCoversTransport(r.transport, proto) {
				continue
			}
			if c != "listen" || peer == "" || r.peer == "" || peer == r.peer {
				return true
			}
		}
		return false
	}
	for _, a := range p.Egress {
		ip, err := netip.ParseAddr(a.IP)
		if err != nil {
			return nil, err
		}
		if denied("egress:" + a.IP + "|" + strconv.Itoa(int(a.Port)), a.Proto) {
			continue
		}
		var pr uint8
		switch a.Proto {
		case "tcp":
			pr = protoTCP
		case "udp":
			pr = protoUDP
		default:
			continue
		}
		k := egressKey{ip.WithZone("").Unmap(), a.Port, pr}
		if _, dup := e.egress[k]; !dup {
			e.egress[k] = len(e.entries)
			e.entries = append(e.entries, EgressEntry{Addr: k.addr, Port: k.port, Proto: pr})
		}
	}
	for _, a := range p.Exec {
		if !denied("exec:" + a.SHA256 + "|" + a.Path, "") {
			e.exec[execKey{a.SHA256, a.Path}] = struct{}{}
		}
	}
	enforceable, _ := p.ListenEndpoints()
	for _, a := range enforceable {
		if denied("listen:" + a.Proto + ":" + strconv.Itoa(int(a.Port)), "") {
			continue
		}
		switch a.Proto {
		case "tcp":
			e.listen[listenKey{protoTCP, a.Port}] = struct{}{}
		case "udp":
			e.listen[listenKey{protoUDP, a.Port}] = struct{}{}
		}
	}
	for _, f := range p.Files {
		if f.Op != "write" && f.Op != "any" {
			continue
		}
		if f.Class != "" {
			if !denied("file_class:write:" + f.Class, "") {
				e.fileC[f.Class] = struct{}{}
			}
		} else if f.Path != "" && !denied("file:"+f.Path, "") {
			e.fileP[f.Path] = struct{}{}
		}
	}

	// Entries the shadow (and today's enforcer) cannot judge: they FAIL the
	// gate, because "zero would-blocks" would otherwise be vacuous for them.
	for _, n := range p.EgressNamed {
		e.CannotShadow = append(e.CannotShadow, "named egress (domain, no kernel tuple): "+clean(n.Name)+":"+strconv.Itoa(int(n.Port))+"/"+clean(n.Proto))
	}
	for _, r := range p.Records {
		e.CannotShadow = append(e.CannotShadow, "record-only item (no enforcement hook): "+clean(r.Key))
	}
	for _, l := range p.Listen {
		if l.PeerClass != "" {
			e.CannotShadow = append(e.CannotShadow, "peer-scoped listen (peer class "+clean(l.PeerClass)+"): "+clean(l.Proto)+":"+strconv.Itoa(int(l.Port)))
		}
	}
	for _, d := range p.Unmapped {
		_ = d // accepted-but-unmapped stays default-deny and is judged normally
	}
	e.Critical = countCritical(p)
	return e, nil
}

func clean(s string) string {
	if len(s) > 120 {
		s = s[:120]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func countCritical(p cagepolicy.Policy) int {
	n := 0
	count := func(b []cagepolicy.Basis) {
		for _, x := range b {
			if x.Tier == tier.Critical {
				n++
			}
		}
	}
	for _, a := range p.Egress {
		count(a.Basis)
	}
	for _, a := range p.EgressNamed {
		count(a.Basis)
	}
	for _, a := range p.Exec {
		count(a.Basis)
	}
	for _, a := range p.Listen {
		count(a.Basis)
	}
	for _, a := range p.Files {
		count(a.Basis)
	}
	for _, a := range p.Records {
		count(a.Basis)
	}
	for _, d := range p.NotAllowed {
		if d.Tier == tier.Critical {
			n++
		}
	}
	for _, d := range p.DeferredNotAllowed {
		if d.Tier == tier.Critical {
			n++
		}
	}
	for _, d := range p.Unmapped {
		if d.Tier == tier.Critical {
			n++
		}
	}
	return n
}

func (e *Evaluator) addDeny(key, marker string) {
	c, id, peer := cagepolicy.BehaviourOf(key)
	k := denyKey(c, id)
	e.deny[k] = append(e.deny[k], denyRef{marker: marker, peer: peer, transport: cagepolicy.BehaviourTransport(key)})
}

// EgressEntries returns the policy's exact outbound tuples (the required
// coverage dependencies), in policy order. The slice must not be modified.
func (e *Evaluator) EgressEntries() []EgressEntry { return e.entries }

// Eval judges one observation. It performs no allocation for an allowed
// event.
func (e *Evaluator) Eval(o Observation) Verdict {
	switch o.Kind {
	case KindEgress:
		if !o.Addr.IsValid() || o.Port == 0 {
			return Verdict{Result: Unattributed}
		}
		a := o.Addr.WithZone("").Unmap()
		if o.Proto != 0 {
			if idx, ok := e.egress[egressKey{a, o.Port, o.Proto}]; ok {
				return Verdict{Result: Allowed, Entry: idx + 1}
			}
		} else {
			_, t := e.egress[egressKey{a, o.Port, protoTCP}]
			_, u := e.egress[egressKey{a, o.Port, protoUDP}]
			if t || u {
				return Verdict{Result: AllowedAmbiguousProto}
			}
		}
		key := "egress:" + a.String() + "|" + strconv.Itoa(int(o.Port))
		return e.block(KindEgress, key, protoName(o.Proto), "")
	case KindExec:
		if o.SHA == "" || o.Path == "" {
			return Verdict{Result: Unattributed}
		}
		if _, ok := e.exec[execKey{o.SHA, o.Path}]; ok {
			return Verdict{Result: Allowed}
		}
		return e.block(KindExec, "exec:"+o.SHA+"|"+o.Path, "", "")
	case KindListen:
		if o.Port == 0 || o.Proto == 0 {
			return Verdict{Result: Unattributed}
		}
		if _, ok := e.listen[listenKey{o.Proto, o.Port}]; ok {
			return Verdict{Result: Allowed}
		}
		peer := ""
		if o.Accept && o.PeerIP != "" {
			peer, _ = baseline.PeerBucket(net.ParseIP(o.PeerIP))
		}
		return e.block(KindListen, "listen:"+protoName(o.Proto)+":"+strconv.Itoa(int(o.Port)), protoName(o.Proto), peer)
	case KindFileWrite:
		if o.FilePath == "" {
			return Verdict{Result: Unattributed}
		}
		if o.Class != "" && o.Class != "unclassified" {
			if _, ok := e.fileC[o.Class]; ok {
				return Verdict{Result: Allowed}
			}
		}
		if _, ok := e.fileP[o.FilePath]; ok {
			return Verdict{Result: Allowed}
		}
		if o.Class != "" && o.Class != "unclassified" {
			return e.block(KindFileWrite, "file_class:write:"+o.Class, "", "")
		}
		return e.block(KindFileWrite, "file:"+o.FilePath, "", "")
	}
	return Verdict{Result: Unattributed}
}

func protoName(p uint8) string {
	switch p {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	}
	return ""
}

// block classifies a not-allowed behaviour: an owner-REJECTED item explains
// it (expected); an owner-DEFERRED item or anything unlisted does not.
func (e *Evaluator) block(kind Kind, key, proto, peer string) Verdict {
	c, id, _ := cagepolicy.BehaviourOf(key)
	deferred := false
	for _, r := range e.deny[denyKey(c, id)] {
		if c == "egress" && !cagepolicy.DenialCoversTransport(r.transport, proto) {
			continue // a concrete tcp/udp rejection explains only that transport
		}
		if c == "listen" && r.peer != "" && r.peer != peer {
			continue // a peer-scoped rejection explains only that peer class
		}
		if r.marker == cagepolicy.MarkerExplicitDeny {
			return Verdict{Result: ExpectedBlock, Key: key, Proto: proto, Marker: r.marker}
		}
		deferred = true
	}
	if deferred {
		return Verdict{Result: WouldBlock, Key: key, Proto: proto, Marker: cagepolicy.MarkerLearnBlock}
	}
	return Verdict{Result: WouldBlock, Key: key, Proto: proto}
}
