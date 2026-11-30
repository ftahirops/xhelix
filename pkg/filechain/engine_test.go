package filechain

import (
	"strings"
	"testing"
	"time"
)

// fakeFS: everything under the system dirs is root-owned 0755; /tmp, /home and
// /opt/rw are attacker-writable. Used so tests never depend on the host fs.
func fakeStat(p string) (FileStat, bool) {
	switch {
	case p == "/" || p == "/usr" || p == "/bin" || p == "/lib" || p == "/lib64" || p == "/opt" || p == "/etc":
		return FileStat{UID: 0, Mode: modeDir | 0o755}, true
	case strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/lib") || strings.HasPrefix(p, "/opt/trusted"):
		if strings.HasPrefix(p, "/usr/bin/evilsym") {
			return FileStat{UID: 0, Mode: modeSymlink | 0o777}, true
		}
		return FileStat{UID: 0, Mode: 0o100755}, true
	case strings.HasPrefix(p, "/opt/rw"):
		return FileStat{UID: 0, Mode: modeDir | 0o777}, true
	case strings.HasPrefix(p, "/opt/user"):
		return FileStat{UID: 1000, Mode: 0o100755}, true
	case p == "/tmp" || p == "/var" || p == "/var/tmp":
		return FileStat{UID: 0, Mode: modeDir | 0o1777}, true
	}
	return FileStat{UID: 1000, Mode: 0o100755}, true
}

func newT(cfg Config) *Engine {
	if cfg.Stat == nil {
		cfg.Stat = fakeStat
	}
	if cfg.EvalSymlinks == nil {
		cfg.EvalSymlinks = func(p string) (string, error) { return "/usr/bin/real-target", nil }
	}
	return New(cfg)
}

func gen(pid uint32, start uint64) GenKey { return GenKey{BootID: "b", PID: pid, Start: start} }

func writerSnap(pid uint32, start uint64, exe string) *Writer {
	return &Writer{GenKey: gen(pid, start), Exe: exe, Comm: "w", RootID: 900 + uint64(pid), Set: []uint64{900 + uint64(pid)},
		RequestID: "req-" + exe, ChainID: "ch", NetActive: true}
}

func record(e *Engine, k Key, w *Writer, last uint64) {
	e.RecordWrite(WriteObs{Key: k, Gen: 7, Writer: w, LastEventNS: last, Class: 1})
}

func hit(k Key, reader GenKey, w GenKey, last, now uint64, op string) HitObs {
	return HitObs{Key: k, Gen: 7, Op: op, Reader: reader, Path: "/tmp/x", FirstNS: last, LastNS: last, NowNS: now, WriterGen: w}
}

func TestFullResolutionNamesWriter(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 26, Ino: 5}
	record(e, k, writerSnap(10, 1000, "/usr/bin/curl"), 5_000)
	res := e.ObserveHit(hit(k, gen(20, 2000), gen(10, 1000), 5_000, 5_000+uint64(3*time.Second), "exec_open"))
	if res.Taint == nil || !res.Created || res.Taint.Resolution != ResFull || res.Taint.Writer.Exe != "/usr/bin/curl" || res.Taint.Hop != 1 {
		t.Fatalf("result: %+v", res)
	}
	if res.Taint.AgeSeconds != 3 {
		t.Fatalf("age: %d", res.Taint.AgeSeconds)
	}
	if got := e.TaintOf(gen(20, 2000)); got != res.Taint {
		t.Fatal("taint not stored under the reader generation")
	}
	if e.TaintOf(gen(20, 2001)) != nil {
		t.Fatal("a different start time (PID reuse) must not see the taint")
	}
}

func TestAgeExpiryAndSelfRead(t *testing.T) {
	e := newT(Config{MaxAge: time.Hour})
	k := Key{Dev: 1, Ino: 1}
	record(e, k, writerSnap(10, 1000, "/x"), 1_000)
	old := hit(k, gen(20, 2000), gen(10, 1000), 1_000, 1_000+uint64(2*time.Hour), "exec_open")
	if r := e.ObserveHit(old); r.Taint != nil || r.Reason != "age" || e.Ctr.AgeExpired.Load() != 1 {
		t.Fatalf("expired hit: %+v", r)
	}
	// the writer reading its own file back is not a hit
	self := hit(k, gen(10, 1000), gen(10, 1000), 1_000, 2_000, "read_open")
	if r := e.ObserveHit(self); r.Taint != nil || e.Ctr.SelfRead.Load() != 1 {
		t.Fatalf("self read: %+v", r)
	}
	// same PID, different start = a different process: not "self"
	reuse := hit(k, gen(10, 5555), gen(10, 1000), 1_000, 2_000, "exec_open")
	if r := e.ObserveHit(reuse); r.Taint == nil || r.Taint.Resolution != ResFull {
		t.Fatalf("pid-reuse reader must still be tainted by the recorded writer: %+v", r)
	}
}

func TestWriterGenerationMismatchIsNeverMerged(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 2}
	record(e, k, writerSnap(10, 1000, "/innocent"), 5_000)
	// the kernel says the LAST writer was pid 10 with a different start time
	// (the snapshot belongs to an earlier process that reused the pid).
	r := e.ObserveHit(hit(k, gen(20, 2000), gen(10, 9999), 5_000, 6_000, "exec_open"))
	if r.Taint == nil || r.Taint.Resolution != ResGenerationOnly || r.Taint.Writer != nil {
		t.Fatalf("mismatched generation must not resolve: %+v", r.Taint)
	}
	if e.Ctr.WriterUnresolved.Load() != 1 {
		t.Fatal("writer_unresolved not counted")
	}
	if r.Taint.WriterGen.Start != 9999 {
		t.Fatal("the kernel-reported writer generation must still be reported")
	}
}

func TestStaleSnapshotIsGenerationOnly(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 3}
	record(e, k, writerSnap(10, 1000, "/w"), 1_000)
	// the same writer rewrote the file 10 s later but that event was lost: the
	// snapshot (e.g. an earlier request of a pool worker) must not be trusted.
	late := uint64(10 * time.Second)
	r := e.ObserveHit(hit(k, gen(20, 2000), gen(10, 1000), 1_000+late, 2_000+late, "exec_open"))
	if r.Taint == nil || r.Taint.Resolution != ResGenerationOnly || e.Ctr.StaleSnapshot.Load() != 1 {
		t.Fatalf("stale: %+v ctr=%d", r.Taint, e.Ctr.StaleSnapshot.Load())
	}
	// within the re-emit slack it is fine
	k2 := Key{Dev: 1, Ino: 4}
	record(e, k2, writerSnap(10, 1000, "/w"), 1_000)
	r = e.ObserveHit(hit(k2, gen(21, 2100), gen(10, 1000), 1_000+uint64(200*time.Millisecond), 9_000, "exec_open"))
	if r.Taint == nil || r.Taint.Resolution != ResFull {
		t.Fatalf("slack: %+v", r.Taint)
	}
}

func TestMissingSnapshotCounted(t *testing.T) {
	e := newT(Config{})
	r := e.ObserveHit(hit(Key{Dev: 1, Ino: 99}, gen(20, 2000), gen(10, 1000), 1, 2, "exec_open"))
	if r.Taint == nil || r.Taint.Resolution != ResGenerationOnly || r.Taint.WriterGen.PID != 10 || e.Ctr.WriterUnresolved.Load() != 1 {
		t.Fatalf("no snapshot: %+v", r)
	}
}

func TestChmodOnlyEntryNamesChmoderNotWriter(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 6}
	e.RecordWrite(WriteObs{Key: k, Gen: 7, Flags: 0x02 | 0x04, Class: 255, LastEventNS: 100,
		Chmod: &Chmod{GenKey: gen(30, 3000), Exe: "/bin/chmod"}})
	h := hit(k, gen(20, 2000), GenKey{}, 100, 200, "exec_open")
	h.ChmodGen = gen(30, 3000)
	r := e.ObserveHit(h)
	if r.Taint == nil || r.Taint.Resolution != ResChmodOnly || r.Taint.Writer != nil || r.Taint.Chmod == nil || r.Taint.Chmod.PID != 30 {
		t.Fatalf("chmod-only: %+v", r.Taint)
	}
	if e.Ctr.ChmodOnlyHits.Load() != 1 || e.Ctr.WriterUnresolved.Load() != 0 {
		t.Fatalf("counters: chmod_only=%d unresolved=%d", e.Ctr.ChmodOnlyHits.Load(), e.Ctr.WriterUnresolved.Load())
	}
}

func TestChmodUpgradeKeepsWriterAndChmoder(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 7}
	record(e, k, writerSnap(10, 1000, "/usr/bin/wget"), 100)
	e.RecordWrite(WriteObs{Key: k, Gen: 7, Flags: 0x02, LastEventNS: 100, Chmod: &Chmod{GenKey: gen(30, 3000), Exe: "/bin/chmod"}})
	h := hit(k, gen(20, 2000), gen(10, 1000), 100, 200, "exec_open")
	h.ChmodGen = gen(30, 3000)
	r := e.ObserveHit(h)
	if r.Taint.Writer == nil || r.Taint.Writer.PID != 10 || r.Taint.Chmod == nil || r.Taint.Chmod.PID != 30 {
		t.Fatalf("both must be kept: %+v", r.Taint)
	}
	// a stale chmod-er (different generation than the kernel names) is not attached
	h2 := hit(k, gen(22, 2200), gen(10, 1000), 100, 200, "exec_open")
	h2.ChmodGen = gen(31, 3100)
	if r := e.ObserveHit(h2); r.Taint.Chmod != nil {
		t.Fatalf("mismatched chmod generation attached: %+v", r.Taint.Chmod)
	}
}

func TestInodeReuseNewGenerationDropsOldWriter(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 8}
	record(e, k, writerSnap(10, 1000, "/old"), 100)
	// the inode number was reused by a new file (different i_generation)
	e.RecordWrite(WriteObs{Key: k, Gen: 8, Writer: writerSnap(11, 1100, "/new"), LastEventNS: 500})
	h := hit(k, gen(20, 2000), gen(11, 1100), 500, 600, "exec_open")
	h.Gen = 8
	r := e.ObserveHit(h)
	if r.Taint.Resolution != ResFull || r.Taint.Writer.Exe != "/new" {
		t.Fatalf("new generation: %+v", r.Taint)
	}
	// a hit still carrying the OLD generation does not match the new snapshot
	old := hit(k, gen(21, 2100), gen(10, 1000), 100, 200, "exec_open")
	if r := e.ObserveHit(old); r.Taint.Resolution != ResGenerationOnly {
		t.Fatalf("old generation resolved against new snapshot: %+v", r.Taint)
	}
}

func TestReaderQualification(t *testing.T) {
	e := newT(Config{})
	for exe, want := range map[string]bool{"/usr/bin/python3.11": true, "/usr/bin/php8.2": true, "/usr/bin/java": true, "/usr/bin/ruby3.1": true, "/bin/busybox": true, "/usr/bin/cp": true, "/bin/bash": true, "/usr/bin/cat": false,
		"/usr/bin/perl5.38.2": true, "/usr/bin/vim": false, "/usr/bin/clamscan": false, "/usr/bin/restic": false, "/usr/bin/pythonista": false, "": false,
		"/tmp/sh": false, "/tmp/python3": false, "/opt/rw/python3": false, "bash": false, "/usr/bin/../../tmp/sh": false} {
		if got := e.ReaderQualifies(exe, 0); got != want {
			t.Errorf("ReaderQualifies(%q)=%v want %v", exe, got, want)
		}
	}
	k := Key{Dev: 1, Ino: 9}
	record(e, k, writerSnap(10, 1000, "/w"), 100)
	h := hit(k, gen(20, 2000), gen(10, 1000), 100, 200, "read_open")
	if r := e.ObserveHit(h); r.Taint != nil || r.Reason != "reader_unclassified" {
		t.Fatalf("unknown reader exe: %+v", r)
	}
	h.ReaderExe = "/usr/bin/clamscan"
	if r := e.ObserveHit(h); r.Taint != nil || r.Reason != "reader_not_interpreter" || e.Ctr.ReadsIgnored.Load() != 1 {
		t.Fatalf("scanner read: %+v", r)
	}
	h.ReaderExe = "/usr/bin/python3"
	if r := e.ObserveHit(h); r.Taint == nil {
		t.Fatalf("interpreter read must taint: %+v", r)
	}
	// exec and mmap-exec always qualify regardless of reader exe
	h2 := hit(k, gen(23, 2300), gen(10, 1000), 100, 200, "mmap_exec")
	if r := e.ObserveHit(h2); r.Taint == nil {
		t.Fatal("mmap_exec must qualify")
	}
}

func TestBenignWriterNeedsCanonicalRootOwnedPath(t *testing.T) {
	e := newT(Config{})
	for exe, want := range map[string]bool{"/usr/bin/gcc": true, "/usr/lib/gcc/x86_64-linux-gnu/13/cc1": true, "/usr/bin/dpkg": true,
		"/usr/local/go/bin/go": true, "/usr/bin/ld": true} {
		if v := e.BenignExe(exe, 0); v.Benign != want || v.Claimed {
			t.Errorf("BenignExe(%q)=%+v want benign=%v", exe, v, want)
		}
	}
	// names that LOOK benign but are not canonical/root-owned: NOT benign, claimed
	for _, exe := range []string{"/tmp/gcc", "/tmp/make", "/home/u/ld", "/var/tmp/apt", "/dev/shm/dpkg", "/opt/rw/gcc", "/opt/user/make",
		"/usr/bin/../../tmp/gcc", "gcc", "./make", "/usr/bin//gcc"} {
		v := e.BenignExe(exe, 0)
		if v.Benign || !v.Claimed {
			t.Errorf("spoofed %q: %+v (want not benign, claimed)", exe, v)
		}
	}
	if v := e.BenignExe("/tmp/evil", 0); v.Benign || v.Claimed {
		t.Errorf("an unrelated name is neither: %+v", v)
	}
	if v := e.BenignExe("/usr/bin/curl", 0); v.Benign || v.Claimed {
		t.Errorf("curl: %+v", v)
	}
	// comm never grants anything; it can only be flagged
	if !e.ClaimsBenignName("make") || e.ClaimsBenignName("curl") {
		t.Error("ClaimsBenignName")
	}
	// the ancestor rule is the same: /tmp/make is not a benign ancestor
	if v := e.BenignAncestor("/tmp/make", 0); v.Benign || !v.Claimed {
		t.Errorf("ancestor /tmp/make: %+v", v)
	}
	if v := e.BenignAncestor("/usr/bin/dpkg", 0); !v.Benign || v.Class != "under_dpkg" {
		t.Errorf("ancestor dpkg: %+v", v)
	}
	// a symlink under /usr is only trusted when its resolved target is too
	if v := e.BenignExe("/usr/bin/evilsym", 0); v.Benign {
		t.Errorf("a name outside the allowlist must not match: %+v", v)
	}
	e3 := newT(Config{BenignWriterExes: []string{"/usr/bin/evilsym"}, EvalSymlinks: func(string) (string, error) { return "/tmp/payload", nil }})
	if v := e3.BenignExe("/usr/bin/evilsym", 0); v.Benign || !v.Claimed {
		t.Errorf("symlink resolving into /tmp: %+v", v)
	}
	e4 := newT(Config{BenignWriterExes: []string{"/usr/bin/evilsym"}, EvalSymlinks: func(string) (string, error) { return "/usr/bin/real", nil }})
	if v := e4.BenignExe("/usr/bin/evilsym", 0); !v.Benign {
		t.Errorf("root symlink to a root-owned target: %+v", v)
	}
	// an explicit list replaces the defaults; the fixture dir is root-owned
	e2 := newT(Config{BenignWriterExes: []string{"/opt/trusted/*"}, BenignAncestors: []string{}})
	if v := e2.BenignExe("/usr/bin/gcc", 0); v.Benign {
		t.Fatal("defaults must be replaced by an explicit list")
	}
	if v := e2.BenignExe("/opt/trusted/tool", 0); !v.Benign || v.Class != "tool" {
		t.Fatalf("configured canonical glob: %+v", v)
	}
	// a writer in another PID namespace cannot be path-verified from the host
	e5 := newT(Config{HostPIDNS: 4026531836})
	if v := e5.BenignExe("/usr/bin/gcc", 4026532999); v.Benign || !v.Claimed {
		t.Fatalf("container-namespace writer: %+v", v)
	}
	if v := e5.BenignExe("/usr/bin/gcc", 4026531836); !v.Benign {
		t.Fatalf("host-namespace writer: %+v", v)
	}
	// extra oracle (dpkg ownership + hash in production) is an AND
	e6 := newT(Config{TrustOracle: func(string) bool { return false }})
	if v := e6.BenignExe("/usr/bin/gcc", 0); v.Benign || !v.Claimed {
		t.Fatalf("oracle veto: %+v", v)
	}
}

// Real filesystem, no fakes: /tmp is world-writable (and sticky), so a
// canonical-looking name there can never pass; and a root-owned system path
// resolves when the host has it.
func TestBenignWriterRealFilesystem(t *testing.T) {
	dir := t.TempDir()
	e := New(Config{BenignWriterExes: []string{dir + "/*"}})
	if v := e.BenignExe(dir+"/gcc", 0); v.Benign {
		t.Fatalf("a binary in a temp dir must never be benign: %+v", v)
	}
	// even a /tmp path matching the configured glob is refused outright
	e2 := New(Config{BenignWriterExes: []string{"/tmp/*"}})
	if v := e2.BenignExe("/tmp/gcc", 0); v.Benign {
		t.Fatalf("/tmp is an untrusted location: %+v", v)
	}
}

func TestPropagationDepthAndHopLimit(t *testing.T) {
	e := newT(Config{MaxHops: 3})
	prev := gen(10, 1000)
	w := writerSnap(10, 1000, "/dropper")
	var last *Taint
	for hop := 1; hop <= 5; hop++ {
		k := Key{Dev: 1, Ino: uint64(100 + hop)}
		record(e, k, w, 100)
		reader := gen(uint32(20+hop), uint64(2000+hop))
		r := e.ObserveHit(hit(k, reader, prev, 100, 200, "exec_open"))
		if r.Taint == nil {
			t.Fatalf("hop %d: no taint (%s)", hop, r.Reason)
		}
		last = r.Taint
		if hop <= 3 && (r.Taint.Hop != hop || r.Taint.Resolution != ResFull) {
			t.Fatalf("hop %d: %+v", hop, r.Taint)
		}
		// the reader then writes the next file carrying its taint
		nw := writerSnap(uint32(20+hop), uint64(2000+hop), "/stage")
		nw.TaintHop = r.Taint.Hop
		o := r.Taint.Origin
		nw.Origin = &o
		w, prev = nw, reader
	}
	if last.Hop != 5 || !last.Capped || last.Writer == nil || last.Resolution != ResFull {
		t.Fatalf("past the bound the chain is still fully reported, only merging is capped: %+v", last)
	}
	if e.Ctr.HopLimit.Load() == 0 {
		t.Fatal("hop_limit not counted")
	}
	st := e.Stats()
	if st.HitsByHop["1"] != 1 || st.HitsByHop["2"] != 1 || st.HitsByHop["3"] != 1 || st.HitsByHop["4"] != 1 || st.HitsByHop["5"] != 1 {
		t.Fatalf("depth histogram: %v", st.HitsByHop)
	}
	// every taint in the chain names the FIRST dropper as its origin
	if last.Origin.Exe != "/dropper" || last.Origin.PID != 10 {
		t.Fatalf("origin: %+v", last.Origin)
	}
}

func TestInheritDescendantsAndForget(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 50}
	record(e, k, writerSnap(10, 1000, "/w"), 100)
	e.ObserveHit(hit(k, gen(20, 2000), gen(10, 1000), 100, 200, "exec_open"))
	c := e.Inherit(gen(21, 2100), gen(20, 2000))
	if c == nil || !c.Inherited || c.Hop != 1 || c.Writer == nil || c.Writer.PID != 10 || c.Merged {
		t.Fatalf("child: %+v", c)
	}
	if e.Inherit(gen(22, 2200), gen(99, 9)) != nil {
		t.Fatal("untainted parent must not taint a child")
	}
	if e.Covers(gen(21, 2100), k) {
		t.Fatal("an inherited record has not itself hit the inode")
	}
	e.Forget(gen(20, 2000))
	if e.TaintOf(gen(20, 2000)) != nil || e.TaintOf(gen(21, 2100)) == nil {
		t.Fatal("exit forgets only that generation")
	}
	// a direct hit by an inherited child replaces the inherited record
	k2 := Key{Dev: 1, Ino: 51}
	w2 := writerSnap(21, 2100, "/stage2")
	w2.TaintHop = c.Hop
	o := c.Origin
	w2.Origin = &o
	e.RecordWrite(WriteObs{Key: k2, Gen: 7, Writer: w2, LastEventNS: 300})
	r := e.ObserveHit(hit(k2, gen(22, 2200), gen(21, 2100), 300, 400, "exec_open"))
	if r.Taint == nil || r.Taint.Hop != 2 || r.Taint.Writer.PID != 21 || r.Taint.Origin.PID != 10 {
		t.Fatalf("hop 2 from the inherited child: %+v", r.Taint)
	}
	// the inherited child itself execs stage 2: the direct (hop 2) record wins
	e.Inherit(gen(23, 2300), gen(21, 2100))
	r = e.ObserveHit(hit(k2, gen(23, 2300), gen(21, 2100), 300, 400, "exec_open"))
	if r.Taint == nil || !r.Created || r.Taint.Inherited || r.Taint.Hop != 2 || !e.Covers(gen(23, 2300), k2) {
		t.Fatalf("direct hit must replace the inherited record: %+v", r)
	}
}

func TestTablesAreBounded(t *testing.T) {
	e := newT(Config{TableCap: 8, TaintCap: 4})
	for i := 0; i < 50; i++ {
		record(e, Key{Dev: 1, Ino: uint64(i)}, writerSnap(10, 1000, "/w"), 100)
	}
	st := e.Stats()
	if st.WriteTableEntries != 8 || e.Ctr.WriteTableEvictions.Load() != 42 {
		t.Fatalf("write table: entries=%d evictions=%d", st.WriteTableEntries, e.Ctr.WriteTableEvictions.Load())
	}
	// the newest survive
	if r := e.ObserveHit(hit(Key{Dev: 1, Ino: 49}, gen(20, 2000), gen(10, 1000), 100, 200, "exec_open")); r.Taint.Resolution != ResFull {
		t.Fatal("newest entry evicted")
	}
	if r := e.ObserveHit(hit(Key{Dev: 1, Ino: 0}, gen(21, 2100), gen(10, 1000), 100, 200, "exec_open")); r.Taint.Resolution != ResGenerationOnly {
		t.Fatal("oldest entry must have been evicted (generation_only)")
	}
	for i := 0; i < 20; i++ {
		e.ObserveHit(hit(Key{Dev: 1, Ino: uint64(40 + i%8)}, gen(uint32(100+i), uint64(5000+i)), gen(10, 1000), 100, 200, "exec_open"))
	}
	if e.Stats().TaintTableEntries > 4 || e.Ctr.TaintTableEvictions.Load() == 0 {
		t.Fatalf("taint table: %+v evictions=%d", e.Stats().TaintTableEntries, e.Ctr.TaintTableEvictions.Load())
	}
}

func TestPathSanitised(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 60}
	h := hit(k, gen(20, 2000), gen(10, 1000), 1, 2, "exec_open")
	h.Path = "/tmp/a\nb\x00c" + string(make([]byte, 400))
	r := e.ObserveHit(h)
	if len(r.Taint.Path) > 200 || containsCtl(r.Taint.Path) {
		t.Fatalf("path not sanitised/bounded: %q", r.Taint.Path)
	}
}

func containsCtl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func TestNetEvidenceBounded(t *testing.T) {
	e := newT(Config{})
	g := gen(10, 1000)
	if ok, _ := e.NetOf(g); ok {
		t.Fatal("unknown generation must not be network-active")
	}
	e.NoteConnect(g, "1.2.3.4:80")
	e.NoteConnect(g, "5.6.7.8:80")
	if ok, peer := e.NetOf(g); !ok || peer != "1.2.3.4:80" {
		t.Fatalf("first peer must be kept: %v %q", ok, peer)
	}
	if ok, _ := e.NetOf(gen(10, 1001)); ok {
		t.Fatal("net evidence is per generation, not per pid")
	}
	for i := 0; i < netGenCap+10; i++ {
		e.NoteConnect(gen(uint32(i+1000), uint64(i+1)), "x")
	}
	if len(e.netGens) > netGenCap {
		t.Fatalf("net table unbounded: %d", len(e.netGens))
	}
}

func TestWriterRecordSurvivesWriterExit(t *testing.T) {
	// The engine has no process table: forgetting the WRITER generation's own
	// taint (its exit) never touches the snapshots it wrote.
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 70}
	record(e, k, writerSnap(10, 1000, "/w"), 100)
	e.Forget(gen(10, 1000))
	r := e.ObserveHit(hit(k, gen(20, 2000), gen(10, 1000), 100, 200, "exec_open"))
	if r.Taint.Resolution != ResFull || r.Taint.Writer.Exe != "/w" {
		t.Fatalf("snapshot lost on writer exit: %+v", r.Taint)
	}
}

func TestSecondInodeKeepsFirstChainButCoversBoth(t *testing.T) {
	e := newT(Config{})
	k1, k2 := Key{Dev: 1, Ino: 80}, Key{Dev: 1, Ino: 81}
	record(e, k1, writerSnap(10, 1000, "/a"), 100)
	record(e, k2, writerSnap(11, 1100, "/b"), 100)
	rd := gen(20, 2000)
	e.ObserveHit(hit(k1, rd, gen(10, 1000), 100, 200, "exec_open"))
	r := e.ObserveHit(hit(k2, rd, gen(11, 1100), 100, 200, "mmap_exec"))
	if r.Reason != "second_inode" || r.Taint.Writer.Exe != "/a" || !e.Covers(rd, k1) || !e.Covers(rd, k2) {
		t.Fatalf("second inode: %+v", r)
	}
	// a repeat of the same inode is a duplicate, not a new taint
	if r := e.ObserveHit(hit(k1, rd, gen(10, 1000), 100, 200, "mmap_exec")); r.Reason != "duplicate" {
		t.Fatalf("dup: %+v", r)
	}
}

// write -> chmod -> execve in ONE process keeps pid and start time: the exec of
// its own output is the dropper pattern and must produce a taint (the old
// self-skip dropped it for every op).
func TestSelfExecIsTaintedSelfReadIsNot(t *testing.T) {
	e := newT(Config{})
	k := Key{Dev: 1, Ino: 700}
	record(e, k, writerSnap(10, 1000, "/tmp/loader"), 100)
	self := gen(10, 1000)
	r := e.ObserveHit(hit(k, self, self, 100, 200, "exec_open"))
	if r.Taint == nil || !r.Created || !r.Taint.SelfExec || r.Taint.Writer == nil || r.Taint.Resolution != ResFull || e.Ctr.SelfExec.Load() != 1 {
		t.Fatalf("self exec must be kept and flagged: %+v", r)
	}
	k2 := Key{Dev: 1, Ino: 701}
	record(e, k2, writerSnap(10, 1000, "/tmp/loader"), 100)
	if r := e.ObserveHit(hit(k2, gen(10, 1000), gen(10, 1000), 100, 200, "mmap_exec")); r.Taint == nil && r.Reason != "second_inode" {
		t.Fatalf("self mmap_exec must be kept: %+v", r)
	}
	// a self READ is still ignored
	k3 := Key{Dev: 1, Ino: 702}
	record(e, k3, writerSnap(11, 1100, "/tmp/loader"), 100)
	if r := e.ObserveHit(hit(k3, gen(11, 1100), gen(11, 1100), 100, 200, "read_open")); r.Taint != nil || r.Reason != "self" {
		t.Fatalf("self read: %+v", r)
	}
	// descendants of the self-exec'd process are not "self"
	c := e.Inherit(gen(12, 1200), self)
	if c == nil || c.SelfExec {
		t.Fatalf("inherited record must not carry self_exec: %+v", c)
	}
}

// A generation primed by a benign-writer file must not hide a later malicious one.
func TestWorseTaintUpgradesPrimedGeneration(t *testing.T) {
	e := newT(Config{})
	kb, km := Key{Dev: 1, Ino: 710}, Key{Dev: 1, Ino: 711}
	bw := writerSnap(10, 1000, "/usr/bin/gcc")
	bw.Benign, bw.BenignClass = true, "gcc"
	bw.NetActive = false
	record(e, kb, bw, 100)
	mw := writerSnap(11, 1100, "/tmp/evil")
	record(e, km, mw, 100)
	rd := gen(20, 2000)
	r1 := e.ObserveHit(hit(kb, rd, gen(10, 1000), 100, 200, "exec_open"))
	if r1.Taint == nil || !r1.Taint.Benign {
		t.Fatalf("first: %+v", r1)
	}
	r2 := e.ObserveHit(hit(km, rd, gen(11, 1100), 100, 200, "exec_open"))
	if !r2.Upgraded || !r2.Created || r2.Taint.Benign || r2.Taint.Writer.PID != 11 {
		t.Fatalf("the malicious second file must replace the benign stamp: %+v", r2)
	}
	if got := e.TaintOf(rd); got != r2.Taint || !e.Covers(rd, kb) || !e.Covers(rd, km) {
		t.Fatalf("stored taint / coverage: %+v", got)
	}
	// and the reverse order keeps the worse one
	e2 := newT(Config{})
	record(e2, kb, bw, 100)
	record(e2, km, mw, 100)
	e2.ObserveHit(hit(km, rd, gen(11, 1100), 100, 200, "exec_open"))
	r := e2.ObserveHit(hit(kb, rd, gen(10, 1000), 100, 200, "exec_open"))
	if r.Upgraded || r.Reason != "second_inode" || r.Taint.Writer.PID != 11 {
		t.Fatalf("a benign second file must not replace a malicious one: %+v", r)
	}
	// a claimed-unverified writer is not benign and so ranks as malicious
	e3 := newT(Config{})
	sp := writerSnap(12, 1200, "/tmp/gcc")
	sp.BenignClaimed = true
	sp.NetActive = false
	record(e3, kb, bw, 100)
	record(e3, km, sp, 100)
	e3.ObserveHit(hit(kb, rd, gen(10, 1000), 100, 200, "exec_open"))
	if r := e3.ObserveHit(hit(km, rd, gen(12, 1200), 100, 200, "exec_open")); !r.Upgraded || r.Taint.Writer.BenignClaimed != true || r.Taint.Benign {
		t.Fatalf("claimed-unverified must outrank benign: %+v", r)
	}
	if e3.Ctr.BenignClaimed.Load() != 1 {
		t.Fatalf("benign_claimed_unverified counter: %d", e3.Ctr.BenignClaimed.Load())
	}
}

func TestTaintInodeSetBoundedAndOverflowCounted(t *testing.T) {
	e := newT(Config{})
	rd := gen(30, 3000)
	for i := 0; i < MaxTaintInodes+5; i++ {
		k := Key{Dev: 2, Ino: uint64(1000 + i)}
		record(e, k, writerSnap(10, 1000, "/tmp/w"), 100)
		e.ObserveHit(hit(k, rd, gen(10, 1000), 100, 200, "exec_open"))
	}
	if e.Ctr.TaintSetOverflow.Load() != 5 {
		t.Fatalf("overflow count: %d", e.Ctr.TaintSetOverflow.Load())
	}
	if !e.Covers(rd, Key{Dev: 2, Ino: 99999}) {
		t.Fatal("an overflowed set cannot assert absence")
	}
}

// The origin context (request, network evidence) survives past max_hops.
func TestOriginContextSurvivesHopCap(t *testing.T) {
	e := newT(Config{MaxHops: 2})
	prev := gen(10, 1000)
	w := writerSnap(10, 1000, "/usr/sbin/php-fpm")
	w.RequestID, w.NetPeer = "req-web", "203.0.113.7:443"
	var last *Taint
	for hop := 1; hop <= 6; hop++ {
		k := Key{Dev: 1, Ino: uint64(900 + hop)}
		record(e, k, w, 100)
		rd := gen(uint32(40+hop), uint64(4000+hop))
		r := e.ObserveHit(hit(k, rd, prev, 100, 200, "exec_open"))
		if r.Taint == nil {
			t.Fatalf("hop %d: %s", hop, r.Reason)
		}
		last = r.Taint
		nw := writerSnap(rd.PID, rd.Start, "/bin/cp")
		nw.RequestID, nw.NetActive, nw.NetPeer = "", false, ""
		nw.TaintHop = r.Taint.Hop
		o := r.Taint.Origin
		nw.Origin = &o
		w, prev = nw, rd
	}
	if last.Hop != 6 || !last.Capped || last.Origin.RequestID != "req-web" || !last.Origin.NetActive || last.Origin.NetPeer == "" {
		t.Fatalf("origin lost at the cap: %+v origin=%+v", last, last.Origin)
	}
}

// A flood of ordinary writes must not evict the snapshot of an exec-bit /
// chmod+x file (the userspace twin of the kernel protected map).
func TestProtectedSnapshotsSurvivePlainFlood(t *testing.T) {
	e := newT(Config{TableCap: 16})
	kp, kc := Key{Dev: 3, Ino: 1}, Key{Dev: 3, Ino: 2}
	w := writerSnap(10, 1000, "/tmp/dropper")
	e.RecordWrite(WriteObs{Key: kp, Gen: 7, Writer: w, LastEventNS: 100, Flags: 0x08})
	e.RecordWrite(WriteObs{Key: kc, Gen: 7, Writer: w, LastEventNS: 100})
	e.RecordWrite(WriteObs{Key: kc, Gen: 7, Chmod: &Chmod{GenKey: gen(10, 1000)}, Flags: 0x02}) // chmod promotes
	for i := 0; i < 500; i++ {
		record(e, Key{Dev: 9, Ino: uint64(i)}, writerSnap(11, 1100, "/tmp/flood"), 100)
	}
	for _, k := range []Key{kp, kc} {
		r := e.ObserveHit(hit(k, gen(uint32(20+k.Ino), 2000), gen(10, 1000), 100, 200, "exec_open"))
		if r.Taint == nil || r.Taint.Resolution != ResFull || r.Taint.Writer.PID != 10 {
			t.Fatalf("protected snapshot %v lost to a plain flood: %+v", k, r)
		}
	}
	if e.Ctr.WriteTableEvictions.Load() < 480 {
		t.Fatalf("plain entries are still bounded: %d", e.Ctr.WriteTableEvictions.Load())
	}
}

func TestBenignAncestorBounded(t *testing.T) {
	e := newT(Config{})
	sec := uint64(time.Second)
	base := AncestorCtx{Exe: "/usr/bin/make", SameCgroup: true, AncestorStartNS: 100 * sec, WriteNS: 110 * sec, WriterExe: "/usr/bin/curl"}
	if v := e.BenignAncestorBounded(base); !v.Benign || v.Class != "under_make" {
		t.Fatalf("a legitimate make -> curl keeps the exemption: %+v", v)
	}
	deny := map[string]func(c AncestorCtx) AncestorCtx{
		"other_cgroup":      func(c AncestorCtx) AncestorCtx { c.SameCgroup = false; return c },
		"outside_window":    func(c AncestorCtx) AncestorCtx { c.WriteNS = c.AncestorStartNS + 400*sec; return c },
		"writer_in_request": func(c AncestorCtx) AncestorCtx { c.WriterInRequest = true; return c }, // webshell: make -f evil
		"writer_in_tmp":     func(c AncestorCtx) AncestorCtx { c.WriterExe = "/tmp/dropper"; return c },
		"writer_not_root":   func(c AncestorCtx) AncestorCtx { c.WriterExe = "/opt/user/bin/x"; return c },
	}
	for name, f := range deny {
		v := e.BenignAncestorBounded(f(base))
		if v.Benign || !v.Claimed {
			t.Errorf("%s: exemption must be denied (claimed, not benign): %+v", name, v)
		}
	}
	if n := e.Ctr.AncestorExemptionDenied.Load(); n != uint64(len(deny)) {
		t.Errorf("denied counter = %d, want %d", n, len(deny))
	}
	// a long-lived package daemon is exempt from the window only
	pk := base
	pk.Exe, pk.WriteNS = "/usr/libexec/packagekitd", pk.AncestorStartNS+9999*sec
	if v := e.BenignAncestorBounded(pk); !v.Benign {
		t.Errorf("packagekitd is long-lived: %+v", v)
	}
}
