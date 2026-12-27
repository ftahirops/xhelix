//go:build linux

package dpiscoped

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/xhelix/xhelix/pkg/connstate"
)

// errScopeNotReady: the eBPF sensor has not (yet) created xh_scope or put it in
// workloads mode. The loader waits; it never captures without the scope.
var errScopeNotReady = errors.New("dpiscoped: eBPF scope maps not ready")

// acctVal mirrors struct dpis_acct.
type acctVal struct {
	Seen, Emitted, Lost, RateLimited, ReadFail, WinSec uint64
	WinN, _                                            uint32
}

func (a acctVal) add(o acctVal) acctVal {
	a.Seen += o.Seen
	a.Emitted += o.Emitted
	a.Lost += o.Lost
	a.RateLimited += o.RateLimited
	a.ReadFail += o.ReadFail
	return a
}

type impl struct {
	running atomic.Bool
	lastErr atomic.Pointer[error]

	mu      sync.Mutex
	coll    *ebpf.Collection
	scope   *ebpf.Map
	proc    *processor
	retired map[string]acctVal // final kernel counters of slices that left scope
	names   map[uint64]string  // slice id -> workload name, as last resolved

	ringRead   atomic.Uint64
	badRecords atomic.Uint64
}

func newImpl() impl { return impl{} }

func (i *impl) fail(err error) {
	i.running.Store(false)
	i.lastErr.Store(&err)
}

func (i *impl) health() error {
	if i.running.Load() {
		return nil
	}
	if e := i.lastErr.Load(); e != nil {
		return *e
	}
	return errors.New("dpiscoped: not running")
}

// findMap returns the single live kernel map with this name and shape.
// More than one is an error: the program must never be wired to a map of
// unknown provenance.
func findMap(name string, typ ebpf.MapType, keySize, valSize uint32) (*ebpf.Map, error) {
	var found *ebpf.Map
	var id ebpf.MapID
	for {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			if found != nil {
				found.Close()
			}
			return nil, fmt.Errorf("dpiscoped: enumerate maps: %w", err)
		}
		id = next
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			continue // went away
		}
		info, err := m.Info()
		if err != nil || info.Name != name || m.Type() != typ || m.KeySize() != keySize || m.ValueSize() != valSize {
			m.Close()
			continue
		}
		if found != nil {
			m.Close()
			found.Close()
			return nil, fmt.Errorf("dpiscoped: more than one live %q map; refusing to guess", name)
		}
		found = m
	}
	if found == nil {
		return nil, fmt.Errorf("%w: no %q map", errScopeNotReady, name)
	}
	return found, nil
}

type loaded struct {
	coll *ebpf.Collection
	lnk  link.Link
	rd   *ringbuf.Reader
	mode *ebpf.Map
	scp  *ebpf.Map
}

func (l *loaded) close() {
	if l.rd != nil {
		l.rd.Close()
	}
	if l.lnk != nil {
		l.lnk.Close()
	}
	if l.coll != nil {
		l.coll.Close()
	}
	if l.mode != nil {
		l.mode.Close()
	}
	if l.scp != nil {
		l.scp.Close()
	}
}

func tryLoad(cfg Config) (*loaded, error) {
	spec, err := ebpf.LoadCollectionSpec(cfg.ObjectPath)
	if err != nil {
		return nil, fmt.Errorf("dpiscoped: read BPF object %s: %w", cfg.ObjectPath, err)
	}
	if err := spec.RewriteConstants(map[string]interface{}{"dpis_rate": cfg.RatePerSec}); err != nil {
		return nil, fmt.Errorf("dpiscoped: set budget: %w", err)
	}
	l := &loaded{}
	ok := false
	defer func() {
		if !ok {
			l.close()
		}
	}()
	if l.scp, err = findMap("xh_scope", ebpf.Hash, 8, 4); err != nil {
		return nil, err
	}
	if l.mode, err = findMap("xh_scope_mode", ebpf.Array, 4, 4); err != nil {
		return nil, err
	}
	var mode uint32
	if err := l.mode.Lookup(uint32(0), &mode); err != nil {
		return nil, fmt.Errorf("dpiscoped: read scope mode: %w", err)
	}
	if mode != 1 {
		return nil, fmt.Errorf("%w: eBPF sensor is not in workloads mode", errScopeNotReady)
	}
	l.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{"xh_scope": l.scp, "xh_scope_mode": l.mode},
	})
	if err != nil {
		return nil, fmt.Errorf("dpiscoped: load BPF object (stale or incompatible): %w", err)
	}
	prog := l.coll.Programs["dpis_tcp_sendmsg"]
	ring := l.coll.Maps["dpis_ring"]
	if prog == nil || ring == nil || l.coll.Maps["dpis_acct"] == nil || l.coll.Maps["dpis_stats"] == nil {
		return nil, errors.New("dpiscoped: BPF object lacks the expected program or maps")
	}
	if l.rd, err = ringbuf.NewReader(ring); err != nil {
		return nil, fmt.Errorf("dpiscoped: ring reader: %w", err)
	}
	if l.lnk, err = link.AttachTracing(link.TracingOptions{Program: prog}); err != nil {
		return nil, fmt.Errorf("dpiscoped: attach fentry/tcp_sendmsg: %w", err)
	}
	ok = true
	return l, nil
}

func (i *impl) run(ctx context.Context, cfg Config, tab *connstate.Table) {
	log := cfg.Logger
	deadline := time.Now().Add(cfg.ReadyTimeout)
	var l *loaded
	for {
		var err error
		l, err = tryLoad(cfg)
		if err == nil {
			break
		}
		if !errors.Is(err, errScopeNotReady) || time.Now().After(deadline) {
			log.Error("dpi-scoped disabled: nothing is captured", "err", err)
			i.fail(err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	defer l.close()

	proc := newProcessor(tab, cfg.MaxParse)
	i.mu.Lock()
	i.coll, i.scope, i.proc = l.coll, l.scp, proc
	i.retired = map[string]acctVal{}
	i.names = map[uint64]string{}
	i.mu.Unlock()
	i.lastErr.Store(nil)
	i.running.Store(true)
	defer func() {
		i.running.Store(false)
		i.mu.Lock()
		i.coll, i.scope = nil, nil // closed by l.close(); Stats must not touch them
		i.mu.Unlock()
	}()
	log.Info("dpi-scoped started: TLS ClientHello capture for registered workloads only",
		"object", cfg.ObjectPath, "rate_per_sec_per_workload", cfg.RatePerSec)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // retry + housekeeping
		defer wg.Done()
		retry := time.NewTicker(100 * time.Millisecond)
		prune := time.NewTicker(10 * time.Second)
		report := time.NewTicker(30 * time.Second)
		defer retry.Stop()
		defer prune.Stop()
		defer report.Stop()
		var last string
		for {
			select {
			case <-ctx.Done():
				return
			case <-retry.C:
				proc.retry()
			case <-prune.C:
				i.pruneAcct(cfg)
			case <-report.C:
				if line := i.summary(cfg); line != last {
					last = line
					log.Info("dpi-scoped counters", "summary", line)
				}
			}
		}
	}()
	go func() { // unblock Read on shutdown
		defer wg.Done()
		<-ctx.Done()
		l.rd.Close()
	}()
	for {
		rec, err := l.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				break
			}
			log.Warn("dpi-scoped ring read", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		i.ringRead.Add(1)
		ev, err := DecodeEvent(rec.RawSample)
		if err != nil {
			i.badRecords.Add(1)
			continue
		}
		proc.handle(ev)
	}
	// Final counters, so a restart does not hide a loss.
	log.Info("dpi-scoped stopping", "summary", i.summary(cfg))
	// l.rd is closed above; wait for helpers before releasing the maps.
	wg.Wait()
}

// resolveNames maps each registered slice's CURRENT cgroup id to its name.
func resolveNames(cfg Config) map[uint64]string {
	out := map[uint64]string{}
	if cfg.ScopeSlices == nil {
		return out
	}
	for _, p := range cfg.ScopeSlices() {
		var st syscall.Stat_t
		if err := syscall.Stat(p, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			continue
		}
		out[st.Ino] = sliceName(p)
	}
	return out
}

func sliceName(path string) string {
	b := filepath.Base(path)
	b = strings.TrimSuffix(b, ".slice")
	return strings.TrimPrefix(b, "xhelix-")
}

// pruneAcct removes accounting entries of slices that left xh_scope (a
// workload slice removed or recreated), folding their final counters into
// that workload's retired totals so a total never goes backwards and the
// 1024-entry map never fills with dead slices.
func (i *impl) pruneAcct(cfg Config) {
	names := resolveNames(cfg)
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.coll == nil {
		return
	}
	for id, n := range names {
		i.names[id] = n
	}
	acct := i.coll.Maps["dpis_acct"]
	var id uint64
	var v acctVal
	var dead []uint64
	for it := acct.Iterate(); it.Next(&id, &v); {
		var idx uint32
		if err := i.scope.Lookup(id, &idx); err != nil {
			dead = append(dead, id)
		}
	}
	for _, id := range dead {
		if err := acct.Lookup(id, &v); err != nil {
			continue
		}
		name := i.names[id]
		if name == "" {
			name = fmt.Sprintf("slice-%d", id)
		}
		i.retired[name] = i.retired[name].add(v)
		_ = acct.Delete(id)
		delete(i.names, id)
	}
}

func (i *impl) stats(cfg Config) Stats {
	var s Stats
	names := resolveNames(cfg)
	i.mu.Lock()
	defer i.mu.Unlock()
	s.RingRead, s.BadRecords = i.ringRead.Load(), i.badRecords.Load()
	if i.coll == nil || i.proc == nil {
		return s
	}
	for id, n := range names {
		i.names[id] = n
	}
	st := i.coll.Maps["dpis_stats"]
	sum := func(k uint32) uint64 {
		var per []uint64
		if err := st.Lookup(k, &per); err != nil {
			return 0
		}
		var t uint64
		for _, v := range per {
			t += v
		}
		return t
	}
	s.SendCalls, s.OutOfScope, s.InScope, s.AcctFull = sum(0), sum(1), sum(2), sum(3)

	user := i.proc.snapshot()
	byName := map[string]*WorkloadStats{}
	get := func(name string, slice uint64) *WorkloadStats {
		w := byName[name]
		if w == nil {
			w = &WorkloadStats{Name: name, Slice: slice}
			byName[name] = w
		}
		return w
	}
	var id uint64
	var v acctVal
	for it := i.coll.Maps["dpis_acct"].Iterate(); it.Next(&id, &v); {
		name := i.names[id]
		if name == "" {
			name = fmt.Sprintf("slice-%d", id)
		}
		w := get(name, id)
		w.Seen, w.Emitted, w.Lost, w.RateLimited, w.ReadFail = w.Seen+v.Seen, w.Emitted+v.Emitted, w.Lost+v.Lost, w.RateLimited+v.RateLimited, w.ReadFail+v.ReadFail
	}
	for name, r := range i.retired {
		w := get(name, 0)
		w.Seen, w.Emitted, w.Lost, w.RateLimited, w.ReadFail = w.Seen+r.Seen, w.Emitted+r.Emitted, w.Lost+r.Lost, w.RateLimited+r.RateLimited, w.ReadFail+r.ReadFail
	}
	for id, c := range user {
		name := i.names[id]
		if name == "" {
			name = fmt.Sprintf("slice-%d", id)
		}
		if id == 0 {
			name = "(overflow)"
		}
		w := get(name, id)
		w.User.Read += c.Read
		w.User.NoHello += c.NoHello
		w.User.Attached += c.Attached
		w.User.Late += c.Late
		w.User.GaveUp += c.GaveUp
		w.User.PendingDropped += c.PendingDropped
		w.User.Pending += c.Pending
	}
	for _, w := range byName {
		s.Workloads = append(s.Workloads, *w)
	}
	sort.Slice(s.Workloads, func(a, b int) bool { return s.Workloads[a].Name < s.Workloads[b].Name })
	return s
}

// summary is the one-line form of Stats that the periodic log carries.
func (i *impl) summary(cfg Config) string {
	s := i.stats(cfg)
	var b strings.Builder
	fmt.Fprintf(&b, "sends=%d out_of_scope=%d in_scope=%d acct_full=%d ring_read=%d bad=%d",
		s.SendCalls, s.OutOfScope, s.InScope, s.AcctFull, s.RingRead, s.BadRecords)
	for _, w := range s.Workloads {
		fmt.Fprintf(&b, " | %s seen=%d emitted=%d lost=%d ratelimited=%d readfail=%d read=%d attached=%d late=%d nohello=%d gaveup=%d pend_dropped=%d pending=%d",
			w.Name, w.Seen, w.Emitted, w.Lost, w.RateLimited, w.ReadFail, w.User.Read, w.User.Attached, w.User.Late,
			w.User.NoHello, w.User.GaveUp, w.User.PendingDropped, w.User.Pending)
	}
	return b.String()
}
