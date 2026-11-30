//go:build linux

package ebpf

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/sensors"
)

// P2b-G file-chain loader side: arms xh_fc_cfg, keeps the droppable-class
// directory set (xh_fc_class_dirs) fresh and reads the kernel counters.

const (
	fcMapCapacity   = 65536
	fcProtCapacity  = 16384
	fcMaxClasses    = 16
	fcMaxClassDirs  = 1024
	fcMaxReaderExes = 512
	fcDefaultMaxAge = 24 * time.Hour
	fcDefaultRefr   = 30 * time.Second
)

// fcStatNames index xh_fc_stats (enum xh_fc_stat in all.bpf.c).
var fcStatNames = []string{
	"writes_seen", "map_inserts", "map_inplace_updates", "class_miss", "map_errors",
	"hits_emitted", "hit_dedup_suppressed", "age_expired", "stale_generation",
	"chmod_seen", "chmod_upgraded_entry", "chmod_only_inserted", "write_events_emitted",
	"write_events_ratelimited", "spawn_written_hits", "rewritten_inodes",
	"write_event_reserve_failed", "hit_event_reserve_failed", "exec_bit_outside_class",
	"mmap_exec_hits",
	"protected_inserts", "protected_full", "protected_writer_budget_refused", "plain_new_entries", "plain_moved_to_protected",
	"inserts_dropped_writer_flood", "write_flood_events", "read_hits_prefiltered", "execs_of_exec_bit_files_not_in_map",
}

type fcKey struct {
	Ino uint64
	Dev uint32
	_   uint32
}

type fcState struct {
	mu        sync.Mutex
	classes   []sensors.FileChainClass
	cur       map[fcKey]uint32
	refreshes uint64
	mapErrs   uint64
	hooks     map[string]string
	armed     bool
	maxAge    time.Duration
	curReader map[fcKey]struct{}
	readerOn  bool
	mounts    int
}

func (f *fcState) setHook(name, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hooks == nil {
		f.hooks = map[string]string{}
	}
	f.hooks[name] = state
}

// fcResolve expands the class patterns to directory identities.
func fcResolve(patterns []string) (map[fcKey]uint32, []sensors.FileChainClass) {
	out := map[fcKey]uint32{}
	var classes []sensors.FileChainClass
	for i, pat := range patterns {
		if i >= fcMaxClasses {
			break
		}
		c := sensors.FileChainClass{Index: i, Pattern: pat}
		matches, err := filepath.Glob(pat)
		if err != nil {
			classes = append(classes, c)
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			var st syscall.Stat_t
			if err := syscall.Stat(m, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				continue
			}
			if len(out) >= fcMaxClassDirs {
				break
			}
			dev := uint64(st.Dev)
			k := fcKey{Ino: uint64(st.Ino), Dev: kernelDev(unix.Major(dev), unix.Minor(dev))}
			if _, dup := out[k]; dup {
				continue
			}
			out[k] = uint32(i)
			c.Dirs = append(c.Dirs, m)
		}
		classes = append(classes, c)
	}
	return out, classes
}

// fcMount is one /proc/self/mountinfo row (mount point and fs type only).
type fcMount struct {
	Point string
	FS    string
}

// fcSkipFS are filesystems whose files are never droppers.
var fcSkipFS = map[string]bool{"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devpts": true, "debugfs": true, "tracefs": true,
	"bpf": true, "securityfs": true, "mqueue": true, "hugetlbfs": true, "configfs": true, "fusectl": true, "pstore": true, "autofs": true,
	"binfmt_misc": true, "nsfs": true, "selinuxfs": true, "efivarfs": true}

func fcUnescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			d1, d2, d3 := s[i+1], s[i+2], s[i+3]
			if d1 >= '0' && d1 <= '3' && d2 >= '0' && d2 <= '7' && d3 >= '0' && d3 <= '7' {
				b.WriteByte((d1-'0')<<6 | (d2-'0')<<3 | (d3 - '0'))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// fcParseMountinfo parses mountinfo text (one mount per line).
func fcParseMountinfo(r io.Reader) []fcMount {
	var out []fcMount
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		sep := -1
		for i, x := range f {
			if x == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || sep+1 >= len(f) {
			continue
		}
		out = append(out, fcMount{Point: fcUnescapeMount(f[4]), FS: f[sep+1]})
	}
	return out
}

func fcReadMounts() []fcMount {
	fh, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	defer fh.Close()
	return fcParseMountinfo(fh)
}

// fcStatKey stats a directory with a timeout (a stale network mount must not
// stall the refresh loop) and returns its kernel (dev, ino) key.
func fcStatKey(p string) (fcKey, bool) {
	type res struct {
		k  fcKey
		ok bool
	}
	ch := make(chan res, 1)
	go func() {
		var st syscall.Stat_t
		if err := syscall.Stat(p, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			ch <- res{}
			return
		}
		dev := uint64(st.Dev)
		ch <- res{fcKey{Ino: uint64(st.Ino), Dev: kernelDev(unix.Major(dev), unix.Minor(dev))}, true}
	}()
	select {
	case r := <-ch:
		return r.k, r.ok
	case <-time.After(2 * time.Second):
		return fcKey{}, false
	}
}

// fcAddMounts arms the ROOT directory of every mount that lies under an armed
// class directory, with that class's index: the kernel's parent walk stops at a
// mount root, so without this a file on a separate mount (bind mount, tmpfs, NFS
// under /srv, an /opt/app volume) would be a class miss. Returns how many were
// added. The mount point is stat()ed (follows into the mounted fs, so the key is
// the mounted filesystem's root inode).
func fcAddMounts(out map[fcKey]uint32, classes []sensors.FileChainClass, mounts []fcMount, stat func(string) (fcKey, bool)) int {
	type cd struct {
		path string
		cls  uint32
	}
	var dirs []cd
	for _, c := range classes {
		for _, d := range c.Dirs {
			dirs = append(dirs, cd{path: filepath.Clean(d), cls: uint32(c.Index)})
		}
	}
	added := 0
	for _, m := range mounts {
		if fcSkipFS[m.FS] || len(out) >= fcMaxClassDirs {
			continue
		}
		mp := filepath.Clean(m.Point)
		for _, d := range dirs {
			if mp == d.path || !strings.HasPrefix(mp, d.path+"/") {
				continue
			}
			k, ok := stat(mp)
			if !ok {
				break
			}
			if _, dup := out[k]; !dup {
				out[k] = d.cls
				dirs = append(dirs, cd{path: mp, cls: d.cls})
				added++
			}
			break
		}
	}
	return added
}

func (b *linuxBackend) fcSync(f *fcState, m *ebpf.Map) {
	want, classes := fcResolve(b.cfg.FileChain.ClassDirs)
	nm := fcAddMounts(want, classes, fcReadMounts(), fcStatKey)
	f.mu.Lock()
	f.mounts = nm
	defer f.mu.Unlock()
	f.classes = classes
	f.refreshes++
	for k, cls := range want {
		if old, ok := f.cur[k]; ok && old == cls {
			continue
		}
		if err := m.Update(k, cls, ebpf.UpdateAny); err != nil {
			f.mapErrs++
			continue
		}
		f.cur[k] = cls
	}
	for k := range f.cur {
		if _, ok := want[k]; ok {
			continue
		}
		if err := m.Delete(k); err != nil {
			f.mapErrs++
		}
		delete(f.cur, k)
	}
}

// fcHookStates describes the file-chain hook set: armed only when the OPEN hook
// attached (without it nothing is ever recorded); degraded when any of the three
// is missing, naming the blind spot each one leaves.
func fcHookStates(hooks map[string]string) (armed, degraded bool, reason string) {
	type hk struct{ sec, blind string }
	var parts []string
	for _, h := range []hk{
		{"fentry/security_file_open", "no write tracking and no exec/read hits (the tracker records nothing)"},
		{"fentry/security_mmap_file", "mmap-exec hits blind (a dropped library/loader mapped executable is not seen)"},
		{"fentry/security_path_chmod", "chmod-only blind spot (a chmod +x of a file never observed as written is not recorded)"},
	} {
		st := hooks[h.sec]
		if st == "attached" {
			continue
		}
		if st == "" {
			st = "not attached"
		}
		parts = append(parts, h.sec+" "+st+": "+h.blind)
	}
	armed = hooks["fentry/security_file_open"] == "attached"
	return armed, len(parts) > 0, strings.Join(parts, "; ")
}

// armFileChain writes xh_fc_cfg and the class directory set and starts the
// refresh loop. Called with b.mu held, after the collection loaded.
func (b *linuxBackend) armFileChain(ctx context.Context, coll *ebpf.Collection) {
	cfgMap := coll.Maps["xh_fc_cfg"]
	if cfgMap == nil || !b.cfg.FileChain.Enabled {
		return
	}
	f := &fcState{cur: map[fcKey]uint32{}, hooks: b.fc.hooks, curReader: map[fcKey]struct{}{}}
	b.fc = f
	age := b.cfg.FileChain.MaxAge
	if age <= 0 {
		age = fcDefaultMaxAge
	}
	f.maxAge = age
	armed, degraded, reason := fcHookStates(f.hooks)
	if degraded {
		b.status.Reason = appendHealthReason(b.status.Reason, "file chain degraded: "+reason)
	}
	if !armed {
		// Never claim armed: no open hook means no entry is ever written, and
		// leaving enabled=0 keeps every program that did attach a no-op.
		return
	}
	if dirs := coll.Maps["xh_fc_class_dirs"]; dirs != nil {
		b.fcSync(f, dirs)
	}
	readerFilter := uint32(0)
	if rm := coll.Maps["xh_fc_reader_exes"]; rm != nil && len(b.cfg.FileChain.ReaderExeGlobs) > 0 {
		b.fcSyncReaders(f, rm)
		if len(f.curReader) > 0 {
			readerFilter = 1
			f.readerOn = true
		}
	}
	v := struct {
		Enabled      uint32
		ReaderFilter uint32
		MaxAge       uint64
	}{Enabled: 1, ReaderFilter: readerFilter, MaxAge: uint64(age.Nanoseconds())}
	if err := cfgMap.Update(uint32(0), v, ebpf.UpdateAny); err != nil {
		b.status.Reason = appendHealthReason(b.status.Reason, "file chain could not be armed: "+err.Error())
		return
	}
	f.armed = true
	refresh := b.cfg.FileChain.Refresh
	if refresh <= 0 {
		refresh = fcDefaultRefr
	}
	dirs := coll.Maps["xh_fc_class_dirs"]
	prot := coll.Maps["xh_fc_protected"]
	rm := coll.Maps["xh_fc_reader_exes"]
	b.readers.Add(1)
	go func() {
		defer b.readers.Done()
		t := time.NewTicker(refresh)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				b.mu.Lock()
				live := b.coll != nil
				b.mu.Unlock()
				if !live {
					continue
				}
				if dirs != nil {
					b.fcSync(f, dirs)
				}
				if rm != nil && len(b.cfg.FileChain.ReaderExeGlobs) > 0 {
					b.fcSyncReaders(f, rm)
				}
				if prot != nil {
					fcExpireProtected(prot, age)
				}
			}
		}
	}()
}

// fcExpireProtected deletes protected entries older than maxAge (the kernel
// already ignores them; this frees the slot). last_write_ns is at offset 8 of
// struct xh_fc_val.
func fcExpireProtected(m *ebpf.Map, maxAge time.Duration) int {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0
	}
	now := uint64(ts.Nano())
	var k fcKey
	var v [72]byte
	var stale []fcKey
	it := m.Iterate()
	for it.Next(&k, &v) {
		if last := binary.LittleEndian.Uint64(v[8:16]); now > last && now-last > uint64(maxAge.Nanoseconds()) {
			stale = append(stale, k)
		}
	}
	n := 0
	for _, kk := range stale {
		if m.Delete(kk) == nil {
			n++
		}
	}
	return n
}

// fcResolveReaders expands the canonical reader globs to (dev, ino) of each
// executable (symlinks followed: the kernel compares the exe file's inode).
func fcResolveReaders(globs []string) map[fcKey]struct{} {
	out := map[fcKey]struct{}{}
	for _, g := range globs {
		matches, err := filepath.Glob(g)
		if err != nil {
			continue
		}
		for _, m := range matches {
			var st syscall.Stat_t
			if err := syscall.Stat(m, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
				continue
			}
			if len(out) >= fcMaxReaderExes {
				return out
			}
			dev := uint64(st.Dev)
			out[fcKey{Ino: uint64(st.Ino), Dev: kernelDev(unix.Major(dev), unix.Minor(dev))}] = struct{}{}
		}
	}
	return out
}

func (b *linuxBackend) fcSyncReaders(f *fcState, m *ebpf.Map) {
	want := fcResolveReaders(b.cfg.FileChain.ReaderExeGlobs)
	f.mu.Lock()
	defer f.mu.Unlock()
	one := uint8(1)
	for k := range want {
		if _, ok := f.curReader[k]; ok {
			continue
		}
		if err := m.Update(k, one, ebpf.UpdateAny); err != nil {
			f.mapErrs++
			continue
		}
		f.curReader[k] = struct{}{}
	}
	for k := range f.curReader {
		if _, ok := want[k]; ok {
			continue
		}
		_ = m.Delete(k)
		delete(f.curReader, k)
	}
}

// attachTracing attaches a fentry program. Used for the file-chain hooks.
func attachTracing(prog *ebpf.Program) (link.Link, error) {
	return link.AttachTracing(link.TracingOptions{Program: prog})
}

// isFCSection reports whether sec is a file-chain fentry hook.
func isFCSection(sec string) bool {
	switch sec {
	case "fentry/security_file_open", "fentry/security_mmap_file", "fentry/security_path_chmod":
		return true
	}
	return false
}

// stripFCPrograms removes the fentry programs from spec so the rest of the
// object still loads on a kernel without BTF/trampoline support.
func stripFCPrograms(spec *ebpf.CollectionSpec) []string {
	var removed []string
	for name, p := range spec.Programs {
		if isFCSection(p.SectionName) {
			removed = append(removed, p.SectionName)
			delete(spec.Programs, name)
		}
	}
	sort.Strings(removed)
	return removed
}

func btfAvailable() bool {
	_, err := os.Stat("/sys/kernel/btf/vmlinux")
	return err == nil
}

// readFileChainHealth reads the kernel counters. nil when the object has no
// file-chain maps. Caller holds b.mu.
func (b *linuxBackend) readFileChainHealth() *sensors.FileChainHealth {
	if b.coll == nil {
		return nil
	}
	stats := b.coll.Maps["xh_fc_stats"]
	if stats == nil {
		return nil
	}
	h := &sensors.FileChainHealth{MapCapacity: fcMapCapacity, Counters: map[string]uint64{}, Hooks: map[string]string{}}
	for i, name := range fcStatNames {
		var v []uint64
		if err := stats.Lookup(uint32(i), &v); err == nil {
			h.Counters[name] = sumPerCPU(v)
		}
	}
	if cw := b.coll.Maps["xh_fc_class_writes"]; cw != nil {
		h.ClassWrites = make([]uint64, fcMaxClasses)
		for i := 0; i < fcMaxClasses; i++ {
			var v []uint64
			if err := cw.Lookup(uint32(i), &v); err == nil {
				h.ClassWrites[i] = sumPerCPU(v)
			}
		}
	}
	if ins, ok := h.Counters["map_inserts"]; ok && h.ClassWrites != nil {
		var inClass uint64
		for _, w := range h.ClassWrites {
			inClass += w
		}
		if ins > inClass {
			h.ClassOther = ins - inClass
		}
	}
	if m := b.coll.Maps["xh_written_inodes"]; m != nil {
		var k fcKey
		var v [72]byte
		it := m.Iterate()
		n := 0
		for n < fcMapCapacity && it.Next(&k, &v) {
			n++
		}
		h.MapEntries = n
	}
	h.ProtectedCapacity = fcProtCapacity
	if m := b.coll.Maps["xh_fc_protected"]; m != nil {
		var k fcKey
		var v [72]byte
		it := m.Iterate()
		n := 0
		for n < fcProtCapacity && it.Next(&k, &v) {
			n++
		}
		h.ProtectedEntries = n
	}
	// Kernel LRU evictions are not countable from a program: new keys inserted
	// into the plain LRU, minus the ones promoted out (deleted) and the ones
	// still live, is the number removed by LRU eviction (entries are otherwise
	// only overwritten in place). A lower-bound-free ESTIMATE: map iteration
	// can race with inserts.
	if ins, ok := h.Counters["plain_new_entries"]; ok {
		gone := h.Counters["plain_moved_to_protected"] + uint64(h.MapEntries)
		if ins > gone {
			h.PlainEvictionsEstimate = ins - gone
		}
	}
	f := b.fc
	if f == nil {
		return h
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	h.Armed = f.armed
	_, h.Degraded, h.DegradedReason = fcHookStates(f.hooks)
	h.ReaderFilter = f.readerOn
	h.ReaderExeInodes = len(f.curReader)
	h.MountClassDirs = f.mounts
	h.MaxAgeSeconds = uint64(f.maxAge / time.Second)
	h.Classes = append([]sensors.FileChainClass(nil), f.classes...)
	h.ClassDirs = len(f.cur)
	h.Refreshes = f.refreshes
	h.MapErrors = f.mapErrs
	for k, v := range f.hooks {
		h.Hooks[k] = v
	}
	return h
}
