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
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagedns"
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
	// Datagram marks an egress observation derived from a UDP byte record:
	// many datagrams of one flow are one decision per window (instance.observe).
	Datagram bool
	// At is the event time. Named (hostname) entries are judged against the
	// addresses their name resolved to AT THIS TIME; the zero time means "no
	// time known" and a named entry then matches nothing (fail closed).
	At time.Time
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
	// Name is set for a named (hostname) entry; Addr is then invalid: the
	// entry has no fixed tuple, its addresses come from the NameAddrSource.
	Name string
}

// Key is the canonical "<ip>|<port>|<tcp|udp>" form used in windows and
// reports ("name:<host>|<port>|<proto>" for a named entry).
func (e EgressEntry) Key() string {
	if e.Name != "" {
		return cagepolicy.CoverageKeyName(e.Name, e.Port) + "|" + protoName(e.Proto)
	}
	return e.Addr.String() + "|" + strconv.Itoa(int(e.Port)) + "|" + protoName(e.Proto)
}

type egressKey struct {
	addr  netip.Addr
	port  uint16
	proto uint8
}
type listenPeerKey struct {
	proto uint8
	port  uint16
	class string
}
type execKey struct{ sha, path string }
type listenKey struct {
	proto uint8
	port  uint16
}

// NameAddrSource tells the evaluator which addresses a policy hostname
// resolved to at a given time, as validated by pkg/cagedns (the same filter
// the enforcer applies). It must return nothing for a name it has no
// unexpired answer for. It is consulted only for names the SIGNED policy
// lists; it can never add a name.
type NameAddrSource interface {
	ResolvedAddrs(host string, port uint16, proto string, at time.Time) []netip.Addr
}

type namedEntry struct {
	host  string
	port  uint16
	proto uint8
	idx   int // index into entries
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

	// named hostname entries (judged only when src != nil); static is the set
	// of IPs the signed static entries list (the only way a name may reach
	// restricted address space, as in pkg/cagedns).
	named  []namedEntry
	src    NameAddrSource
	static map[netip.Addr]struct{}
	// listenPeer holds peer-scoped listen entries: (proto, port, peer class).
	listenPeer map[listenPeerKey]struct{}
	// listenPorts holds every port with ANY listen entry (peer-less or scoped).
	listenPorts map[listenKey]struct{}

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
func NewEvaluator(p cagepolicy.Policy) (*Evaluator, error) { return NewEvaluatorWith(p, nil) }

// NewEvaluatorWith is NewEvaluator with a source of resolved addresses for
// the policy's named (hostname) egress entries. With a nil source the named
// entries are listed in CannotShadow (the gate holds). With a source they are
// judged against the addresses their name resolved to at event time.
//
// Peer-scoped listen entries are always judged (against the peer class of
// the accepted connection's peer address).
func NewEvaluatorWith(p cagepolicy.Policy, src NameAddrSource) (*Evaluator, error) {
	if _, err := p.EgressEndpoints(); err != nil { // verifies the hash too
		return nil, err
	}
	e := &Evaluator{
		egress: map[egressKey]int{}, exec: map[execKey]struct{}{}, listen: map[listenKey]struct{}{},
		fileC: map[string]struct{}{}, fileP: map[string]struct{}{}, deny: map[string][]denyRef{},
		src: src, static: map[netip.Addr]struct{}{}, listenPeer: map[listenPeerKey]struct{}{}, listenPorts: map[listenKey]struct{}{},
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
		e.static[k.addr] = struct{}{}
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

	// Peer-scoped listeners: judged against the peer class of the accepted
	// connection (the same classifier the learner used).
	for _, l := range p.Listen {
		if l.PeerClass == "" || (l.Proto != "tcp" && l.Proto != "udp") || l.Port == 0 {
			continue
		}
		pr := uint8(protoTCP)
		if l.Proto == "udp" {
			pr = protoUDP
		}
		if denied("listen:"+l.Proto+":"+strconv.Itoa(int(l.Port))+"|"+l.PeerClass, "") {
			continue
		}
		e.listenPeer[listenPeerKey{pr, l.Port, l.PeerClass}] = struct{}{}
		e.listenPorts[listenKey{pr, l.Port}] = struct{}{}
	}
	for _, a := range enforceable {
		switch a.Proto {
		case "tcp":
			e.listenPorts[listenKey{protoTCP, a.Port}] = struct{}{}
		case "udp":
			e.listenPorts[listenKey{protoUDP, a.Port}] = struct{}{}
		}
	}

	// Named (hostname) entries. They are required coverage entries whether or
	// not a source is wired (so every Evaluator of one policy enumerates the
	// same entries); they are JUDGED only with a source. A name list that
	// pkg/cagedns would refuse as a whole is never judged.
	if len(p.EgressNamed) > 0 {
		_, nerr := cagedns.NamesFromPolicy(p)
		for _, n := range p.EgressNamed {
			if denied("egress:name:"+n.Name+"|"+strconv.Itoa(int(n.Port)), n.Proto) {
				continue
			}
			var pr uint8
			switch n.Proto {
			case "tcp":
				pr = protoTCP
			case "udp":
				pr = protoUDP
			default:
				e.CannotShadow = append(e.CannotShadow, "named egress with unknown protocol: "+clean(n.Name)+":"+strconv.Itoa(int(n.Port))+"/"+clean(n.Proto))
				continue
			}
			e.entries = append(e.entries, EgressEntry{Name: n.Name, Port: n.Port, Proto: pr})
			switch {
			case nerr != nil:
				e.CannotShadow = append(e.CannotShadow, "named egress (the policy's name list is invalid and is never resolved): "+clean(n.Name)+":"+strconv.Itoa(int(n.Port))+"/"+clean(n.Proto))
			case src == nil:
				e.CannotShadow = append(e.CannotShadow, "named egress (no resolved-address source wired to the shadow): "+clean(n.Name)+":"+strconv.Itoa(int(n.Port))+"/"+clean(n.Proto))
			default:
				e.named = append(e.named, namedEntry{host: n.Name, port: n.Port, proto: pr, idx: len(e.entries) - 1})
			}
		}
	}
	for _, r := range p.Records {
		e.CannotShadow = append(e.CannotShadow, "record-only item (no enforcement hook): "+clean(r.Key))
	}
	for _, l := range p.Listen {
		if l.PeerClass != "" && ((l.Proto != "tcp" && l.Proto != "udp") || l.Port == 0) {
			e.CannotShadow = append(e.CannotShadow, "peer-scoped listen with unusable proto or port: "+clean(l.Proto)+":"+strconv.Itoa(int(l.Port)))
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
		if len(e.named) > 0 {
			if v, ok := e.evalNamed(a, o); ok {
				return v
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
		if len(e.listenPeer) > 0 {
			if !o.Accept {
				// A bind has no peer. If the port is listed for some peer
				// class the bind itself is the permitted act; the peer is
				// judged at accept.
				if _, ok := e.listenPorts[listenKey{o.Proto, o.Port}]; ok {
					return Verdict{Result: Allowed}
				}
			} else if _, scoped := e.listenPorts[listenKey{o.Proto, o.Port}]; scoped {
				if peer == "" || peer == "unknown" {
					// peer class unknown: cannot be judged, never a pass
					return Verdict{Result: Unattributed}
				}
				if _, ok := e.listenPeer[listenPeerKey{o.Proto, o.Port, peer}]; ok {
					return Verdict{Result: Allowed}
				}
			}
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

// restrictedAddr reports addresses a name may not reach unless the signed
// static entries list that exact address (a cheap mirror of the cagedns
// filter, applied again here so a source can never widen the policy).
func restrictedAddr(a netip.Addr) bool {
	return !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsPrivate() || a == netip.MustParseAddr("169.254.169.254")
}

// evalNamed judges a connect no static tuple matched against the named
// entries: Allowed when the destination is one of the addresses the entry's
// name resolved to at the event time. It returns ok=false when nothing
// matched (the caller then blocks as for any unlisted destination).
func (e *Evaluator) evalNamed(a netip.Addr, o Observation) (Verdict, bool) {
	if o.At.IsZero() || e.src == nil {
		return Verdict{}, false
	}
	if restrictedAddr(a) {
		if _, ok := e.static[a]; !ok {
			return Verdict{}, false
		}
	}
	ambiguous := false
	for _, n := range e.named {
		if n.port != o.Port || (o.Proto != 0 && n.proto != o.Proto) {
			continue
		}
		for _, r := range e.src.ResolvedAddrs(n.host, n.port, protoName(n.proto), o.At) {
			if r.WithZone("").Unmap() != a {
				continue
			}
			if o.Proto == 0 {
				ambiguous = true
				continue
			}
			return Verdict{Result: Allowed, Entry: n.idx + 1}, true
		}
	}
	if ambiguous {
		return Verdict{Result: AllowedAmbiguousProto}, true
	}
	return Verdict{}, false
}
