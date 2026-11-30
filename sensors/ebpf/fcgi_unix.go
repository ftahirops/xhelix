package ebpf

import (
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/sensors"
)

// P2b-F: the FastCGI AF_UNIX capture is gated in the kernel by an allow set of
// listener SOCKET-FILE identities (xh_fcgi_unix_ids, keyed by (s_dev, inode):
// an inode number is only unique per filesystem). BPF cannot glob, so userspace
// resolves sensors.fcgi.unix_paths (globs allowed) to the identity of every
// matching socket file and keeps the kernel set in step on a bounded timer.
// A path that is not (yet) a socket is reported unbound, never silently
// ignored; a php-fpm restart (new socket file, new inode) is picked up within
// one refresh period, or immediately when the exec of a configured worker exe
// is observed.
//
// xh_fcgi_unix_enabled is 1 iff the allow set is non-empty; every unix program
// tests it first, and the probes themselves are attached lazily (see
// linuxBackend.attachDeferredUnix).

// UnixID is the kernel identity of a listener socket file.
type UnixID struct {
	Ino uint64
	Dev uint32 // kernel s_dev encoding (major<<20 | minor)
}

// unixIDMap is the slice of the BPF maps the set drives (a stub in tests).
type unixIDMap interface {
	Put(id UnixID) error
	Delete(id UnixID) error
	// SetEnabled writes xh_fcgi_unix_enabled.
	SetEnabled(on bool) error
}

// maxUnixIDs bounds the allow set (the kernel map holds 256).
const maxUnixIDs = 256

// kickMinInterval rate-limits exec-triggered refresh bursts.
const kickMinInterval = 2 * time.Second

// UnixIDSet resolves glob patterns to socket identities and syncs them into a map.
type UnixIDSet struct {
	patterns   []string
	workerExes []string
	m          unixIDMap
	stat       func(path string) (id UnixID, isSocket bool, err error)
	now        func() time.Time
	// onArm is called (without the lock) when the set is non-empty and has not
	// yet been reported armed successfully; a non-nil error makes the next
	// Refresh call it again. Set before the refresh goroutine starts.
	onArm func() error

	mu         sync.Mutex
	cur        map[UnixID]string // armed identity -> path
	status     []sensors.FCGIUnixPath
	errs       uint64
	refresh    uint64
	enabled    bool
	armedOnce  bool
	kick       chan struct{}
	lastKick   time.Time
	triggers   uint64
	suppressed uint64
}

// NewUnixIDSet builds a set over patterns driving m.
func NewUnixIDSet(patterns []string, m unixIDMap) *UnixIDSet {
	return &UnixIDSet{patterns: append([]string(nil), patterns...), m: m, stat: statSocketID, now: time.Now,
		cur: map[UnixID]string{}, kick: make(chan struct{}, 1)}
}

// SetWorkerExes sets the exec path globs that trigger an immediate refresh.
func (s *UnixIDSet) SetWorkerExes(globs []string) {
	s.mu.Lock()
	s.workerExes = append([]string(nil), globs...)
	s.mu.Unlock()
}

// NoteExec is called for every observed exec. When image is a configured worker
// exe it requests an immediate refresh (rate-limited) and returns true.
func (s *UnixIDSet) NoteExec(image string) bool {
	if image == "" || image[0] != '/' {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	match := false
	for _, g := range s.workerExes {
		if ok, _ := filepath.Match(g, image); ok {
			match = true
			break
		}
	}
	if !match {
		return false
	}
	now := s.now()
	if !s.lastKick.IsZero() && now.Sub(s.lastKick) < kickMinInterval {
		s.suppressed++
		return false
	}
	s.lastKick = now
	s.triggers++
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return true
}

// Kick delivers accepted refresh requests.
func (s *UnixIDSet) Kick() <-chan struct{} { return s.kick }

// Triggers returns (accepted, rate-limited) exec-triggered refresh requests.
func (s *UnixIDSet) Triggers() (accepted, suppressed uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.triggers, s.suppressed
}

// Armed returns how many listeners are in the kernel allow set.
func (s *UnixIDSet) Armed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cur)
}

// Refresh re-resolves the patterns and updates the map. It returns how many
// identities were added and removed. Safe to call concurrently.
func (s *UnixIDSet) Refresh() (added, removed int) {
	want := map[UnixID]string{}
	var status []sensors.FCGIUnixPath
	for _, pat := range s.patterns {
		matches, err := filepath.Glob(pat)
		if err != nil || len(matches) == 0 {
			status = append(status, sensors.FCGIUnixPath{Pattern: pat})
			continue
		}
		sort.Strings(matches)
		for _, path := range matches {
			id, isSock, err := s.stat(path)
			if err != nil || !isSock || id.Ino == 0 {
				status = append(status, sensors.FCGIUnixPath{Pattern: pat, Path: path})
				continue
			}
			if len(want) >= maxUnixIDs {
				status = append(status, sensors.FCGIUnixPath{Pattern: pat, Path: path, Ino: id.Ino, Dev: id.Dev})
				continue
			}
			want[id] = path
			status = append(status, sensors.FCGIUnixPath{Pattern: pat, Path: path, Ino: id.Ino, Dev: id.Dev, Armed: true})
		}
	}
	s.mu.Lock()
	s.refresh++
	for id := range want {
		if _, ok := s.cur[id]; ok {
			continue
		}
		if err := s.m.Put(id); err != nil {
			s.errs++
			delete(want, id)
			for i := range status {
				if status[i].Ino == id.Ino && status[i].Dev == id.Dev {
					status[i].Armed = false
				}
			}
			continue
		}
		added++
	}
	for id := range s.cur {
		if _, ok := want[id]; ok {
			continue
		}
		if err := s.m.Delete(id); err != nil {
			s.errs++
			want[id] = s.cur[id] // still armed in the kernel
			continue
		}
		removed++
	}
	s.cur = want
	s.status = status
	nonEmpty := len(want) > 0
	needArm := nonEmpty && !s.armedOnce && s.onArm != nil
	s.mu.Unlock()

	// Probes first (when deferred), THEN the flag: the flag only ever says "the
	// programs have something to do".
	if needArm {
		if err := s.onArm(); err == nil {
			s.mu.Lock()
			s.armedOnce = true
			s.mu.Unlock()
		} else {
			s.mu.Lock()
			s.errs++
			s.mu.Unlock()
		}
	}
	s.mu.Lock()
	if nonEmpty != s.enabled {
		if err := s.m.SetEnabled(nonEmpty); err != nil {
			s.errs++
		} else {
			s.enabled = nonEmpty
		}
	}
	s.mu.Unlock()
	return added, removed
}

// Status returns the per-path state of the last refresh.
func (s *UnixIDSet) Status() (paths []sensors.FCGIUnixPath, mapErrors, refreshes uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sensors.FCGIUnixPath(nil), s.status...), s.errs, s.refresh
}

// quickWorkerHint is a cheap pre-filter for the exec hot path.
func quickWorkerHint(image string) bool {
	return strings.Contains(image, "php") || strings.Contains(image, "fpm") || strings.Contains(image, "fcgi")
}
