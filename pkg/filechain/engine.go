// Package filechain is the userspace half of the P2b-G file chain
// (download -> write -> exec): it mirrors the kernel's written-inode map with
// a bounded table of WRITER SNAPSHOTS (taken at write time, so they survive the
// writer's exit and are exact for pool workers that change request between
// writes), resolves kernel hit events against it, and keeps a bounded
// per-process-generation taint record that exec/fork/connect events are
// stamped from.
//
// Safety rules (a wrong attribution is worse than none):
//   - the kernel's recorded writer identity (pid, start time, pid namespace) is
//     the only source of "who wrote it"; the snapshot is used only when it
//     names the SAME generation and is not older than the kernel's last write
//     (otherwise the hit is reported generation_only and nothing is merged);
//   - a benign writer (package manager, compiler, ...) is recognised ONLY by a
//     canonical, root-owned image path (canonical.go), never by name/comm/env;
//     it produces tags but is never merged into the executor's causal set;
//   - the writer's causal set is merged only into a process that has NO root of
//     its own and only on an exec/mmap-exec hit (see the pipeline); a read
//     never rewrites attribution unless merge_on_read is set;
//   - a chmod-only entry (writer never observed) is tags only;
//   - no file content and no path is ever stored in the writer table; a path
//     appears only on a hit event, taken from the open that hit.
package filechain

import (
	"container/list"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Key identifies an inode: the kernel's s_dev encoding plus i_ino.
type Key struct {
	Dev uint32
	Ino uint64
}

// GenKey names a process generation (never a bare pid).
type GenKey struct {
	BootID string
	PID    uint32
	Start  uint64
}

// Origin is the first dropper of a chain.
type Origin struct {
	PID       uint32
	Start     uint64
	Exe       string
	RootID    uint64
	ChainID   string
	RequestID string
	// Origin writer context, kept so the chain still reports it past the hop
	// bound (the immediate writer snapshot is a copier with no request context).
	NetActive   bool
	NetPeer     string
	Benign      bool
	BenignClass string
	Claimed     bool
}

// Writer is a snapshot of the writing process taken when the kernel reported
// the write.
type Writer struct {
	GenKey
	PIDNS     uint64
	CGroupID  uint64
	Exe, Comm string
	RootID    uint64
	Set       []uint64 // causal set (lineage ids) at write time
	ChainID   string
	RequestID string
	Ctx       map[string]string // request/ingress context tags (allowlisted by the caller)
	NetActive bool
	NetPeer   string
	// Benign: the writer is a package manager / compiler / build tool (by exe or
	// ancestry). BenignClass names why.
	Benign      bool
	BenignClass string
	// BenignClaimed: the name/comm/env looked benign but the canonical-path
	// check failed (treated as NOT benign, visible as
	// dropped_benign_claimed_unverified).
	BenignClaimed bool
	// TaintHop is the writer's own taint hop when it was itself tainted at write
	// time (0 = untainted); Origin names the first dropper then.
	TaintHop int
	Origin   *Origin
}

// Chmod is the process that added an exec bit.
type Chmod struct {
	GenKey
	PIDNS     uint64
	Exe, Comm string
	// The chmod-er's own context at chmod time (a tainted chmod-er is how a
	// chmod-only chain still reaches its origin).
	RootID    uint64
	RequestID string
	NetActive bool
	TaintHop  int
	Origin    *Origin
}

// Entry is the userspace snapshot of one kernel written-inode entry.
type Entry struct {
	Key
	Gen         uint32
	Writer      *Writer // nil when only a chmod was observed
	Chmod       *Chmod
	LastEventNS uint64 // boot ns carried by the last file_write event for this inode
	Flags       uint32
	Class       int
	Observed    time.Time
	prot        bool // lives in the protected list (exec-bit / chmod+x entries)
	elem        *list.Element
}

// Taint is the per-generation record stamped onto the generation's events.
type Taint struct {
	Hop        int
	Writer     *Writer // immediate writer; nil for chmod_only / generation_only
	WriterGen  GenKey  // kernel-reported writer generation (always set)
	Chmod      *Chmod
	ChmodGen   GenKey
	Origin     Origin
	Resolution string // full | generation_only | chmod_only
	Op         string
	Path       string
	AgeSeconds int64
	Flags      uint32
	Inodes     map[Key]struct{}
	Inherited  bool
	Benign     bool
	// SelfExec: the executing/reading generation IS the writer (write -> chmod
	// -> execve in one process). Tagged, rules fire, nothing is merged.
	SelfExec bool
	// Capped: the hop count passed max_hops. The immediate writer and the
	// origin are still reported; only merging/propagation depth is bounded.
	Capped bool
	// Overflow: more distinct inodes than the bounded set holds.
	Overflow bool
	// Merged is set once the writer's causal set was merged into the process.
	Merged bool
	First  time.Time
}

// Resolution values.
const (
	ResFull           = "full"
	ResGenerationOnly = "generation_only"
	ResChmodOnly      = "chmod_only"
)

// Config tunes the engine.
type Config struct {
	MaxAge   time.Duration
	MaxHops  int
	TableCap int
	TaintCap int
	// BenignWriterExes / BenignAncestors / ReaderExes are CANONICAL path globs
	// (a bare name expands over SystemBinDirs). Benign status needs a canonical
	// path AND a root-owned, non-group/world-writable chain (see canonical.go).
	BenignWriterExes []string
	BenignAncestors  []string
	ReaderExes       []string // interpreters/copiers whose READS taint
	// MergeOnRead lets a plain read (interpreter/copier) merge the writer's set
	// into a ROOTLESS reader (default false: reads are tags only).
	MergeOnRead bool
	// HostPIDNS is the daemon's PID namespace inode; a writer in another
	// namespace cannot be path-verified from the host (0 = do not check).
	HostPIDNS uint64
	// Stat / EvalSymlinks / TrustOracle: injectable for tests; nil = the
	// platform defaults (lstat / filepath.EvalSymlinks / no extra oracle).
	Stat         func(path string) (FileStat, bool)
	EvalSymlinks func(path string) (string, error)
	TrustOracle  func(path string) bool
}

// Defaults.
const (
	DefaultMaxAge   = 24 * time.Hour
	DefaultMaxHops  = 4
	DefaultTableCap = 65536
	DefaultTaintCap = 16384
	// SnapshotSlackNS: a hit whose kernel last_write is newer than the snapshot's
	// last event by more than this has an out-of-date snapshot (the kernel
	// re-emits at most every 250 ms for the same writer/inode pair).
	SnapshotSlackNS = uint64(400 * time.Millisecond)
)

// DefaultBenignWriterExes: writers whose output is expected to be executed
// shortly after (compilers, linkers, package/build tools). Bare names expand
// over SystemBinDirs; entries with "/" are canonical path globs. Interpreter
// based tools (pip, npm, ansible: a script run by python/node) cannot be
// recognised by image path and therefore are NOT here: their output keeps full
// treatment (weak_signal), documented as a false-positive source.
var DefaultBenignWriterExes = []string{
	"dpkg", "dpkg-deb", "apt", "apt-get", "aptitude", "rpm", "yum", "dnf", "zypper", "pacman", "apk", "snap",
	"cargo", "rustc", "go", "gcc", "g++", "cc", "c++", "clang", "clang++", "as", "ld", "ld.bfd", "ld.gold", "ld.lld", "ar", "ranlib", "strip",
	"make", "gmake", "cmake", "ninja", "ccache", "ldconfig", "update-initramfs", "depmod", "dkms", "mandb",
	"/usr/lib/apt/methods/*", "/usr/lib/apt/apt-helper", "/usr/lib/dpkg/*",
	"/usr/lib/gcc/*/*/cc1", "/usr/lib/gcc/*/*/cc1plus", "/usr/lib/gcc/*/*/collect2", "/usr/lib/gcc/*/*/lto1", "/usr/lib/gcc/*/*/lto-wrapper",
	"/usr/libexec/gcc/*/*/*", "/usr/lib/gcc-cross/*/*/*", "/usr/bin/x86_64-linux-gnu-*", "/usr/bin/aarch64-linux-gnu-*",
	"/usr/lib/llvm-*/bin/*", "/usr/lib/snapd/snapd",
	// Go toolchain (release tarball and distro layouts): the compile/link tools
	// write the temporary test/build binaries.
	"/usr/local/go/bin/go", "/usr/local/go/pkg/tool/*/*", "/usr/lib/go-*/bin/go", "/usr/lib/go-*/pkg/tool/*/*",
	"/usr/lib/packagekit/packagekitd", "/usr/libexec/packagekitd",
}

// DefaultBenignAncestors: a process whose PROVEN creator chain contains one of
// these (by canonical, root-owned image) is a benign writer (a postinstall
// script, a build step).
var DefaultBenignAncestors = []string{
	"dpkg", "apt", "apt-get", "aptitude", "rpm", "yum", "dnf", "zypper", "make", "gmake", "cmake", "ninja", "go", "cargo",
	"/usr/lib/apt/methods/*", "/usr/local/go/bin/go", "/usr/lib/go-*/bin/go", "/usr/lib/packagekit/packagekitd", "/usr/libexec/packagekitd",
}

// DefaultReaderExes: interpreters (a read is "running the script") and copiers
// (a read is a hop of the chain). `cat` is deliberately absent (`cat x | sh`
// cannot be followed); `mv` keeps the inode so needs no entry.
var DefaultReaderExes = []string{
	"sh", "bash", "dash", "ash", "zsh", "ksh", "busybox", "python", "python2", "python3", "perl", "php", "php-cgi", "php-fpm", "ruby", "node", "nodejs",
	"java", "bun", "deno", "dotnet", "lua", "luajit", "tclsh", "awk", "gawk", "mawk", "pwsh",
	"cp", "install", "rsync", "tar", "dd", "tee", "unzip", "gzip", "gunzip", "base64", "xxd", "openssl", "scp",
	"/usr/bin/python3.*", "/usr/bin/python2.*", "/usr/local/bin/python3.*", "/usr/bin/php[0-9]*", "/usr/sbin/php-fpm[0-9]*", "/usr/bin/perl5*",
	"/usr/bin/ruby[0-9]*", "/usr/bin/node[0-9]*", "/usr/lib/jvm/*/bin/java", "/usr/share/dotnet/dotnet", "/usr/lib/dotnet/dotnet",
	"/lib*/ld-linux*.so*", "/lib/*/ld-linux*.so*", "/usr/lib*/ld-linux*.so*", "/usr/lib/*/ld-linux*.so*", "/usr/lib/ld-*.so*",
}

// Counters are the cheap atomics behind filechain.stats.
type Counters struct {
	WritesObserved          atomic.Uint64
	ChmodsObserved          atomic.Uint64
	WritesNoIdentity        atomic.Uint64
	WriteTableEvictions     atomic.Uint64
	Hits                    atomic.Uint64
	HitsExec                atomic.Uint64
	HitsRead                atomic.Uint64
	HitsMmap                atomic.Uint64
	WriterUnresolved        atomic.Uint64
	StaleSnapshot           atomic.Uint64
	ChmodOnlyHits           atomic.Uint64
	AgeExpired              atomic.Uint64
	SelfRead                atomic.Uint64
	ReadsIgnored            atomic.Uint64
	ReadsUnclassified       atomic.Uint64
	HopLimit                atomic.Uint64
	TaintsCreated           atomic.Uint64
	TaintsInherited         atomic.Uint64
	TaintMerged             atomic.Uint64
	MergeEmpty              atomic.Uint64
	BenignSuppressed        atomic.Uint64
	TaintTableEvictions     atomic.Uint64
	DuplicateHits           atomic.Uint64
	HitNoIdentity           atomic.Uint64
	AncestorExemptionDenied atomic.Uint64
	ExecsTotal              atomic.Uint64
	ExecsOfWritten          atomic.Uint64
	ExecsOfWrittenTaint     atomic.Uint64
	ExecsUntainted          atomic.Uint64 // exec_of_written_but_untainted (the guard)
	ExecsInherited          atomic.Uint64
	ScriptExecHits          atomic.Uint64
	// Merge policy (a merge never rewrites an existing attribution).
	MergeSkippedHasRoot atomic.Uint64
	MergeSkippedWorker  atomic.Uint64
	MergeSkippedRead    atomic.Uint64
	MergeSkippedSelf    atomic.Uint64
	MergeSkippedCapped  atomic.Uint64
	SelfExec            atomic.Uint64
	TaintSetOverflow    atomic.Uint64
	TaintUpgraded       atomic.Uint64
	BenignVerified      atomic.Uint64
	BenignClaimed       atomic.Uint64 // looked benign, failed the canonical-path check
	WriteFlood          atomic.Uint64
}

// Engine holds the writer table and the per-generation taint table.
type Engine struct {
	cfg Config
	Ctr Counters

	ntaints  atomic.Int64 // len(taints), readable without the lock (per-event fast path)
	mu       sync.Mutex
	entries  map[Key]*Entry
	lru      *list.List // front = newest (plain entries)
	plru     *list.List // protected entries (exec-bit / chmod+x): class churn cannot evict them
	taints   map[GenKey]*Taint
	taintFIF *list.List
	taintEl  map[GenKey]*list.Element
	classW   map[int]uint64
	hist     [8]uint64 // propagation depth histogram (index = hop, capped)

	netGens     map[GenKey]string // generations that made an outbound connect -> first peer
	netFIFO     *list.List
	benignGlobs []string
	benignNames map[string]bool
	ancGlobs    []string
	ancNames    map[string]bool
	readerGlobs []string
	trust       trustCache
	now         func() time.Time
}

// New builds an engine; zero config fields take the defaults.
func New(cfg Config) *Engine {
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = DefaultMaxAge
	}
	if cfg.MaxHops <= 0 {
		cfg.MaxHops = DefaultMaxHops
	}
	if cfg.TableCap <= 0 {
		cfg.TableCap = DefaultTableCap
	}
	if cfg.TaintCap <= 0 {
		cfg.TaintCap = DefaultTaintCap
	}
	if cfg.BenignWriterExes == nil {
		cfg.BenignWriterExes = DefaultBenignWriterExes
	}
	if cfg.BenignAncestors == nil {
		cfg.BenignAncestors = DefaultBenignAncestors
	}
	if cfg.ReaderExes == nil {
		cfg.ReaderExes = DefaultReaderExes
	}
	if cfg.Stat == nil {
		cfg.Stat = defaultStat
	}
	if cfg.EvalSymlinks == nil {
		cfg.EvalSymlinks = defaultEvalSymlinks
	}
	e := &Engine{cfg: cfg, entries: map[Key]*Entry{}, lru: list.New(), plru: list.New(), taints: map[GenKey]*Taint{},
		taintFIF: list.New(), taintEl: map[GenKey]*list.Element{}, netGens: map[GenKey]string{}, netFIFO: list.New(), classW: map[int]uint64{}, now: time.Now}
	e.benignGlobs = ExpandCanonical(cfg.BenignWriterExes)
	e.benignNames = namesOf(e.benignGlobs)
	e.ancGlobs = ExpandCanonical(cfg.BenignAncestors)
	e.ancNames = namesOf(e.ancGlobs)
	e.readerGlobs = ExpandCanonical(cfg.ReaderExes)
	return e
}

// ReaderGlobs are the canonical reader image globs (the kernel prefilter
// resolves them to inodes).
func (e *Engine) ReaderGlobs() []string { return append([]string(nil), e.readerGlobs...) }

// SetClock overrides the wall clock (tests).
func (e *Engine) SetClock(f func() time.Time) { e.now = f }

// Config returns the effective configuration.
func (e *Engine) Config() Config { return e.cfg }

// MaxAgeNS is the age bound in boot nanoseconds.
func (e *Engine) MaxAgeNS() uint64 { return uint64(e.cfg.MaxAge.Nanoseconds()) }

// ReaderQualifies reports whether a plain read by exe (a full path from the
// kernel exec record) counts as running or copying the file: the image must be
// a canonical interpreter/copier path with a root-owned chain. A spoofed reader
// name only ever ADDS taint, but the rule is kept symmetric with the writer
// side.
func (e *Engine) ReaderQualifies(exe string, pidns uint64) bool {
	if exe == "" || !path.IsAbs(exe) || path.Clean(exe) != exe || !matchAny(e.readerGlobs, exe) {
		return false
	}
	if e.cfg.HostPIDNS != 0 && pidns != e.cfg.HostPIDNS {
		return false
	}
	return e.trustedPath(exe)
}

// WriteObs is one file_write event, already resolved by the pipeline.
type WriteObs struct {
	Key
	Gen         uint32
	Flags       uint32
	Class       int
	LastEventNS uint64
	Writer      *Writer // nil for chmod
	Chmod       *Chmod  // set for chmod
}

// Flag bits that put an entry in the protected list (mirror the kernel's
// XH_FC_F_EXEC_AT_WRITE / XH_FC_F_CHMOD_X).
const protFlags = 0x08 | 0x02

// RecordWrite stores/refreshes the snapshot of one kernel entry. Entries with an
// exec bit (exec_at_write, chmod_x) live in a separate bounded list so a flood
// of ordinary class-directory writes cannot evict them from userspace either.
func (e *Engine) RecordWrite(o WriteObs) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.entries[o.Key]
	if o.Writer != nil {
		e.Ctr.WritesObserved.Add(1)
		e.classW[o.Class]++
		if cur == nil || cur.Gen != o.Gen {
			cur = e.insertLocked(o.Key, o.Flags&protFlags != 0)
			cur.Chmod = nil
		}
		cur.Gen = o.Gen
		cur.Writer = o.Writer
		cur.Flags = o.Flags
		cur.Class = o.Class
		cur.LastEventNS = o.LastEventNS
		cur.Observed = e.now()
		e.promoteLocked(cur)
		e.touchLocked(cur)
		return
	}
	// chmod
	e.Ctr.ChmodsObserved.Add(1)
	if cur == nil || cur.Gen != o.Gen {
		cur = e.insertLocked(o.Key, true)
		cur.Gen = o.Gen
		cur.Writer = nil
		cur.Class = o.Class
		cur.LastEventNS = o.LastEventNS
	}
	cur.Chmod = o.Chmod
	cur.Flags |= o.Flags
	cur.Observed = e.now()
	e.promoteLocked(cur)
	e.touchLocked(cur)
}

func (e *Engine) touchLocked(c *Entry) {
	if c.prot {
		e.plru.MoveToFront(c.elem)
	} else {
		e.lru.MoveToFront(c.elem)
	}
}

// promoteLocked moves an entry that gained an exec bit into the protected list.
func (e *Engine) promoteLocked(c *Entry) {
	if c.prot || c.Flags&protFlags == 0 {
		return
	}
	e.lru.Remove(c.elem)
	c.prot = true
	c.elem = e.plru.PushFront(c)
}

// protCap bounds the protected list (a quarter of the table, at least 1024).
func (e *Engine) protCap() int {
	c := e.cfg.TableCap / 4
	if c < 1024 {
		c = 1024
	}
	return c
}

func (e *Engine) insertLocked(k Key, prot bool) *Entry {
	if old := e.entries[k]; old != nil {
		if old.prot {
			e.plru.Remove(old.elem)
		} else {
			e.lru.Remove(old.elem)
		}
		delete(e.entries, k)
	}
	l, limit := e.lru, e.cfg.TableCap
	if prot {
		l, limit = e.plru, e.protCap()
	}
	for l.Len() >= limit {
		back := l.Back()
		if back == nil {
			break
		}
		old := back.Value.(*Entry)
		l.Remove(back)
		delete(e.entries, old.Key)
		e.Ctr.WriteTableEvictions.Add(1)
	}
	n := &Entry{Key: k, prot: prot}
	n.elem = l.PushFront(n)
	e.entries[k] = n
	return n
}

// HitObs is one kernel hit event (reader/executor identity is in Reader).
type HitObs struct {
	Key
	Gen        uint32
	Op         string // exec_open | read_open | mmap_exec
	Reader     GenKey
	ReaderExe  string // resolved exe of the reader generation ("" = unknown)
	ReaderNS   uint64 // reader's PID namespace inode (0 = unknown)
	Path       string
	Flags      uint32
	FirstNS    uint64
	LastNS     uint64
	NowNS      uint64
	WriterGen  GenKey
	ChmodGen   GenKey
	ChmodPIDNS uint64
}

// Result describes what a hit resolved to.
type Result struct {
	Taint   *Taint
	Created bool
	// Upgraded: an existing direct taint was replaced by a worse (more
	// suspicious) one for a second inode.
	Upgraded bool
	Reason   string // why no taint was created ("" when created or duplicate)
}

// MaxHopStored bounds the stored hop count (the chain keeps counting so the
// depth stays visible, but a corrupt writer table cannot overflow it).
const MaxHopStored = 64

// MaxTaintInodes bounds the per-generation inode set that backs the guard.
const MaxTaintInodes = 64

// worse reports whether a is strictly more suspicious than b: non-benign over
// benign, then network-active writer, then the lower hop (closer to the
// origin).
func worse(a, b *Taint) bool {
	ab, bb := a.Benign, b.Benign
	if ab != bb {
		return !ab
	}
	an, bn := a.Writer != nil && a.Writer.NetActive, b.Writer != nil && b.Writer.NetActive
	if an != bn {
		return an
	}
	return a.Hop < b.Hop
}

// ObserveHit resolves one hit. It creates/extends the reader generation's
// Taint and returns it; Taint == nil means nothing was recorded (see Reason).
func (e *Engine) ObserveHit(h HitObs) Result {
	e.Ctr.Hits.Add(1)
	isRead := h.Op != "exec_open" && h.Op != "mmap_exec"
	switch h.Op {
	case "exec_open":
		e.Ctr.HitsExec.Add(1)
	case "mmap_exec":
		e.Ctr.HitsMmap.Add(1)
	default:
		e.Ctr.HitsRead.Add(1)
	}
	if h.Reader.PID == 0 || h.Reader.Start == 0 {
		e.Ctr.HitNoIdentity.Add(1)
		return Result{Reason: "reader_identity"}
	}
	selfGen := h.WriterGen.PID != 0 && h.WriterGen == (GenKey{BootID: h.Reader.BootID, PID: h.Reader.PID, Start: h.Reader.Start})
	if selfGen && isRead {
		// A process reading back what it wrote is not a chain hop. An EXEC of
		// its own output (write -> chmod -> execve in one process keeps the pid
		// and start time) IS the dropper pattern and is kept below.
		e.Ctr.SelfRead.Add(1)
		return Result{Reason: "self"}
	}
	if h.NowNS != 0 && h.LastNS != 0 && h.NowNS > h.LastNS && h.NowNS-h.LastNS > e.MaxAgeNS() {
		e.Ctr.AgeExpired.Add(1)
		return Result{Reason: "age"}
	}
	if isRead {
		if h.ReaderExe == "" {
			e.Ctr.ReadsUnclassified.Add(1)
			return Result{Reason: "reader_unclassified"}
		}
		if !e.ReaderQualifies(h.ReaderExe, h.ReaderNS) {
			e.Ctr.ReadsIgnored.Add(1)
			return Result{Reason: "reader_not_interpreter"}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.taints[h.Reader]
	if old != nil {
		if _, dup := old.Inodes[h.Key]; dup {
			e.Ctr.DuplicateHits.Add(1)
			return Result{Taint: old, Reason: "duplicate"}
		}
	}
	ent := e.entries[h.Key]
	t := &Taint{WriterGen: h.WriterGen, ChmodGen: h.ChmodGen, Op: h.Op, Path: sanitizePath(h.Path), Flags: h.Flags,
		Inodes: map[Key]struct{}{h.Key: {}}, First: e.now(), Resolution: ResGenerationOnly, SelfExec: selfGen}
	if selfGen {
		e.Ctr.SelfExec.Add(1)
	}
	if h.NowNS > h.LastNS && h.LastNS != 0 {
		t.AgeSeconds = int64((h.NowNS - h.LastNS) / uint64(time.Second))
	}
	valid := ent != nil && ent.Gen == h.Gen
	if valid && ent.Writer != nil {
		w := ent.Writer
		sameGen := w.PID == h.WriterGen.PID && w.Start == h.WriterGen.Start
		fresh := h.LastNS <= ent.LastEventNS+SnapshotSlackNS
		switch {
		case !sameGen:
			e.Ctr.WriterUnresolved.Add(1)
		case !fresh:
			e.Ctr.StaleSnapshot.Add(1)
		default:
			t.Resolution = ResFull
			t.Writer = w
		}
	} else if valid && ent.Writer == nil && h.WriterGen.PID == 0 {
		// chmod-only: the kernel never saw a write-open for this inode.
		t.Resolution = ResChmodOnly
		e.Ctr.ChmodOnlyHits.Add(1)
	} else {
		e.Ctr.WriterUnresolved.Add(1)
	}
	if valid && ent.Chmod != nil && ent.Chmod.PID == h.ChmodGen.PID && ent.Chmod.Start == h.ChmodGen.Start {
		t.Chmod = ent.Chmod
	}
	t.Hop = 1
	if t.Writer != nil {
		t.Hop = t.Writer.TaintHop + 1
		t.Benign = t.Writer.Benign
		if t.Writer.Origin != nil {
			t.Origin = *t.Writer.Origin
		} else {
			t.Origin = Origin{PID: t.Writer.PID, Start: t.Writer.Start, Exe: t.Writer.Exe, RootID: t.Writer.RootID,
				ChainID: t.Writer.ChainID, RequestID: t.Writer.RequestID, NetActive: t.Writer.NetActive, NetPeer: t.Writer.NetPeer,
				Benign: t.Writer.Benign, BenignClass: t.Writer.BenignClass, Claimed: t.Writer.BenignClaimed}
		}
		// A copy/move of a VERIFIED benign origin's output (make install -> cp)
		// stays benign; an unverified origin never does.
		if t.Origin.Benign {
			t.Benign = true
		}
	}
	if t.Hop > MaxHopStored {
		t.Hop = MaxHopStored
	}
	if t.Hop > e.cfg.MaxHops {
		// Past the propagation bound the chain is still fully REPORTED (the
		// immediate writer, the origin and every dropped_* tag stay) so a
		// 6-hop copy chain from a web request still names that request; only
		// merging is bounded.
		e.Ctr.HopLimit.Add(1)
		t.Capped = true
	}
	if old != nil && !old.Inherited {
		// A second distinct file. The guard must see every inode; the stamped
		// chain is the WORST one (non-benign, network-active, lowest hop) so a
		// first benign-writer file cannot hide a later malicious one.
		if len(old.Inodes) >= MaxTaintInodes {
			old.Overflow = true
			e.Ctr.TaintSetOverflow.Add(1)
		} else {
			old.Inodes[h.Key] = struct{}{}
		}
		if worse(t, old) {
			t.Inodes = old.Inodes
			t.Overflow = old.Overflow
			e.replaceTaintLocked(h.Reader, t)
			e.Ctr.TaintUpgraded.Add(1)
			e.countBenignLocked(t)
			return Result{Taint: t, Created: true, Upgraded: true}
		}
		e.Ctr.DuplicateHits.Add(1)
		return Result{Taint: old, Reason: "second_inode"}
	}
	// No record yet, or only one INHERITED from the parent: a direct hit is
	// more specific (e.g. a dropper's child execing the dropper's own stage 2:
	// hop 2 with the immediate writer) and replaces it.
	if old != nil {
		e.dropTaintLocked(h.Reader)
	}
	e.putTaintLocked(h.Reader, t)
	e.Ctr.TaintsCreated.Add(1)
	hi := t.Hop
	if hi >= len(e.hist) {
		hi = len(e.hist) - 1
	}
	e.hist[hi]++
	e.countBenignLocked(t)
	return Result{Taint: t, Created: true}
}

func (e *Engine) countBenignLocked(t *Taint) {
	if t.Benign {
		e.Ctr.BenignSuppressed.Add(1)
	}
	if t.Writer != nil {
		if t.Writer.Benign {
			e.Ctr.BenignVerified.Add(1)
		} else if t.Writer.BenignClaimed {
			e.Ctr.BenignClaimed.Add(1)
		}
	}
}

func (e *Engine) dropTaintLocked(k GenKey) {
	if el, ok := e.taintEl[k]; ok {
		e.taintFIF.Remove(el)
		delete(e.taintEl, k)
	}
	delete(e.taints, k)
	e.ntaints.Store(int64(len(e.taints)))
}

func (e *Engine) replaceTaintLocked(k GenKey, t *Taint) {
	e.dropTaintLocked(k)
	e.putTaintLocked(k, t)
}

func sanitizePath(p string) string {
	const max = 200
	var b strings.Builder
	for _, r := range p {
		if b.Len() >= max {
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (e *Engine) putTaintLocked(k GenKey, t *Taint) {
	for len(e.taints) >= e.cfg.TaintCap {
		front := e.taintFIF.Front()
		if front == nil {
			break
		}
		old := front.Value.(GenKey)
		e.taintFIF.Remove(front)
		delete(e.taintEl, old)
		delete(e.taints, old)
		e.ntaints.Store(int64(len(e.taints)))
		e.Ctr.TaintTableEvictions.Add(1)
	}
	e.taints[k] = t
	e.taintEl[k] = e.taintFIF.PushBack(k)
	e.ntaints.Store(int64(len(e.taints)))
}

// TaintOf returns the generation's taint record (a shared pointer: callers must
// treat it as read-only except through the engine).
func (e *Engine) TaintOf(g GenKey) *Taint {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.taints[g]
}

// HasTaints is a lock-free-ish fast path for the per-event stamp.
func (e *Engine) HasTaints() bool { return e.ntaints.Load() > 0 }

// Inherit gives child the parent's taint (descendants of a dropped process
// carry the same dropped_* context). Returns the child's record.
func (e *Engine) Inherit(child, parent GenKey) *Taint {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t := e.taints[child]; t != nil {
		return t
	}
	pt := e.taints[parent]
	if pt == nil {
		return nil
	}
	c := *pt
	c.Inherited = true
	c.Merged = false
	c.SelfExec = false
	c.Overflow = false
	c.Inodes = map[Key]struct{}{}
	e.putTaintLocked(child, &c)
	e.Ctr.TaintsInherited.Add(1)
	return &c
}

// MarkMerged flags that the taint's causal set was merged into the process.
func (e *Engine) MarkMerged(g GenKey) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t := e.taints[g]; t != nil {
		t.Merged = true
	}
}

// Forget drops a generation's taint (process exit).
func (e *Engine) Forget(g GenKey) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if el, ok := e.taintEl[g]; ok {
		e.taintFIF.Remove(el)
		delete(e.taintEl, g)
	}
	delete(e.taints, g)
	e.ntaints.Store(int64(len(e.taints)))
}

// Covers reports whether the generation's taint recorded this inode.
func (e *Engine) Covers(g GenKey, k Key) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.taints[g]
	if t == nil {
		return false
	}
	_, ok := t.Inodes[k]
	// An overflowed set cannot say "no": counted as taint_set_overflow.
	return ok || t.Overflow
}

// Stats is the engine part of filechain.stats.
type Stats struct {
	WriteTableEntries int               `json:"write_table_entries"`
	WriteTableCap     int               `json:"write_table_cap"`
	TaintTableEntries int               `json:"taint_table_entries"`
	TaintTableCap     int               `json:"taint_table_cap"`
	WritesByClass     map[int]uint64    `json:"writes_observed_by_class"`
	HitsByHop         map[string]uint64 `json:"hits_by_hop"`
	Counters          map[string]uint64 `json:"counters"`
}

// Stats snapshots the engine.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := Stats{WriteTableEntries: len(e.entries), WriteTableCap: e.cfg.TableCap + e.protCap(), TaintTableEntries: len(e.taints),
		TaintTableCap: e.cfg.TaintCap, WritesByClass: map[int]uint64{}, HitsByHop: map[string]uint64{}, Counters: map[string]uint64{}}
	for k, v := range e.classW {
		s.WritesByClass[k] = v
	}
	for i, v := range e.hist {
		if v != 0 {
			label := string(rune('0' + i))
			if i == len(e.hist)-1 {
				label += "+"
			}
			s.HitsByHop[label] = v
		}
	}
	c := &e.Ctr
	for name, v := range map[string]uint64{
		"writes_observed": c.WritesObserved.Load(), "chmods_observed": c.ChmodsObserved.Load(),
		"hits": c.Hits.Load(), "hits_exec_open": c.HitsExec.Load(), "hits_read_open": c.HitsRead.Load(), "hits_mmap_exec": c.HitsMmap.Load(),
		"writer_unresolved": c.WriterUnresolved.Load(), "stale_snapshot": c.StaleSnapshot.Load(), "chmod_only_hits": c.ChmodOnlyHits.Load(),
		"age_expired": c.AgeExpired.Load(), "self_read_ignored": c.SelfRead.Load(), "reads_ignored_non_interpreter": c.ReadsIgnored.Load(),
		"reads_unclassified": c.ReadsUnclassified.Load(), "hop_limit": c.HopLimit.Load(),
		"taints_created": c.TaintsCreated.Load(), "taints_inherited": c.TaintsInherited.Load(), "taint_merged": c.TaintMerged.Load(),
		"merge_empty": c.MergeEmpty.Load(), "benign_writer_suppressed": c.BenignSuppressed.Load(),
		"written_map_evictions_userspace": c.WriteTableEvictions.Load(), "taint_table_evictions": c.TaintTableEvictions.Load(),
		"duplicate_hits": c.DuplicateHits.Load(), "hit_without_identity": c.HitNoIdentity.Load(), "benign_ancestor_exemption_denied": c.AncestorExemptionDenied.Load(), "writes_without_identity": c.WritesNoIdentity.Load(),
		"execs_total": c.ExecsTotal.Load(), "execs_of_written_files": c.ExecsOfWritten.Load(), "execs_of_written_files_tainted": c.ExecsOfWrittenTaint.Load(),
		"exec_of_written_but_untainted": c.ExecsUntainted.Load(), "execs_inherited_taint": c.ExecsInherited.Load(), "script_exec_hits": c.ScriptExecHits.Load(),
		"merge_skipped_has_root": c.MergeSkippedHasRoot.Load(), "merge_skipped_worker": c.MergeSkippedWorker.Load(),
		"merge_skipped_read": c.MergeSkippedRead.Load(), "merge_skipped_self": c.MergeSkippedSelf.Load(), "merge_skipped_hop_capped": c.MergeSkippedCapped.Load(),
		"self_exec_hits": c.SelfExec.Load(), "taint_set_overflow": c.TaintSetOverflow.Load(), "taint_upgraded_worse_inode": c.TaintUpgraded.Load(),
		"benign_writer_verified": c.BenignVerified.Load(), "benign_claimed_unverified": c.BenignClaimed.Load(), "write_flood_events": c.WriteFlood.Load(),
	} {
		s.Counters[name] = v
	}
	return s
}

// SortedKeys is a helper for stable output.
func SortedKeys(m map[string]uint64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

const netGenCap = 8192

// NoteConnect records that a process generation made an outbound connect (the
// "writer was network-active" evidence). The peer kept is the first one.
func (e *Engine) NoteConnect(g GenKey, peer string) {
	if g.PID == 0 || g.Start == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.netGens[g]; ok {
		return
	}
	if len(e.netGens) >= netGenCap {
		if f := e.netFIFO.Front(); f != nil {
			delete(e.netGens, f.Value.(GenKey))
			e.netFIFO.Remove(f)
		}
	}
	e.netGens[g] = peer
	e.netFIFO.PushBack(g)
}

// NetOf reports whether g made an outbound connect and its first peer.
func (e *Engine) NetOf(g GenKey) (bool, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.netGens[g]
	return ok, p
}
