//go:build linux

package fim

import (
	"context"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/model"
)

// maxFIMWatches bounds the total inotify watches a single watcher arms, so a
// recursive watch of a huge tree (e.g. a busy vhost root) can't exhaust the
// kernel's per-instance watch limit or stall startup. The periodic verifier
// still covers anything past the cap.
const maxFIMWatches = 8192

var (
	inotifyMask = uint32(unix.IN_CREATE | unix.IN_CLOSE_WRITE |
		unix.IN_DELETE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM |
		unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF)
	inotifyDirMask = inotifyMask | unix.IN_ONLYDIR
)

// addOne arms a single inotify watch. For a dir it also marks "watch every
// file in this dir" (dirWatchedFor["*"]). Returns true if a watch was added.
// Bounded by maxFIMWatches. Safe for concurrent use.
func (w *inotifyWatcher) addOne(target string, dir bool) bool {
	if target == "" {
		return false
	}
	w.mu.Lock()
	full := len(w.watches) >= maxFIMWatches
	w.mu.Unlock()
	if full {
		w.noteDrop()
		return false
	}
	m := inotifyMask
	if dir {
		m = inotifyDirMask
	}
	wd, err := unix.InotifyAddWatch(w.fd, target, m)
	if err != nil {
		// Permission, ENOENT, ENOTDIR — softfail; periodic verifier covers it.
		w.noteDrop()
		return false
	}
	w.mu.Lock()
	w.watches[wd] = target
	if dir {
		if w.dirWatchedFor[target] == nil {
			w.dirWatchedFor[target] = map[string]bool{}
		}
		w.dirWatchedFor[target]["*"] = true
	}
	w.mu.Unlock()
	return true
}

// armDirTree recursively watches root and every subdirectory under it. inotify
// is NOT recursive, so each directory needs its own watch — without this a
// webshell dropped into e.g. wp-content/uploads/ never produces an event.
// Also called dynamically from handle() when a new subdir is created (so later
// drops into freshly-made dirs are still caught). Bounded by maxFIMWatches.
func (w *inotifyWatcher) armDirTree(root string) int {
	n := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			if err != nil {
				w.noteDrop()
			}
			return nil
		}
		w.mu.Lock()
		full := len(w.watches) >= maxFIMWatches
		w.mu.Unlock()
		if full {
			w.noteDrop()
			return filepath.SkipAll
		}
		if w.addOne(p, true) {
			n++
		}
		return nil
	})
	return n
}

func (w *inotifyWatcher) noteDrop() {
	w.dropped.Add(1)
	if w.onDrop != nil {
		w.onDrop()
	}
}

func (w *inotifyWatcher) DropCount() uint64 { return w.dropped.Load() }

// inotifyWatcher provides real-time file-change detection on top of
// the periodic FIM baseline-hasher. Inotify gives us sub-second
// latency on file create/modify/delete/move events — closing the
// 5-minute hole where the periodic verifier was the only signal.
//
// Why both? The periodic verifier catches:
//   - changes that happened while xhelix was down
//   - changes via bind-mount / direct block-device write that bypass VFS
//   - hash drift caused by partial / incomplete previous events
//
// Inotify catches:
//   - the moment a file is touched
//   - the writer's pid/uid (when correlated against /proc/<pid>/status)
//   - operations on files we haven't yet hashed
//
// They are complementary, not redundant. Inotify is the "loud
// alarm"; periodic verify is the "did anything slip past us?" sweep.
//
// Linux-only. Build-tagged to keep the dev-build green on macOS.
type inotifyWatcher struct {
	fd      int
	out     chan<- model.Event
	host    string
	cancel  context.CancelFunc
	dropped atomic.Uint64
	onDrop  func()

	mu      sync.Mutex
	watches map[int]string // wd → path
	// dirWatchedFor tracks file paths we asked to watch inside a
	// dir-watch (because the file didn't exist yet or inotify
	// rejected the leaf). Keyed by dir, value is set of basenames
	// we care about; "*" means "everything in dir".
	dirWatchedFor map[string]map[string]bool
	moves         map[uint32]string // bounded pending directory rename cookies
}

// newInotify opens an inotify fd and arms watches for every
// resolved path in patterns. Glob patterns are expanded via
// filepath.Glob; non-existing paths register a dir-watch on the
// parent so we still see the create event.
//
// Returns the watcher and a slice of paths it actually watches
// (for logging), or an error if inotify_init fails (in which case
// the caller falls back to periodic-only mode).
func newInotify(patterns []string, out chan<- model.Event, host string) (*inotifyWatcher, []string, error) {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, nil, fmt.Errorf("inotify_init: %w", err)
	}
	w := &inotifyWatcher{
		fd: fd, out: out, host: host,
		watches:       map[int]string{},
		dirWatchedFor: map[string]map[string]bool{},
	}

	// Mask: we want create, write-close, attrib change, delete,
	// move. IN_CLOSE_WRITE is the right "file finished being
	// modified" signal — better than IN_MODIFY which fires on
	// every write() call.
	mask := uint32(unix.IN_CREATE | unix.IN_CLOSE_WRITE |
		unix.IN_DELETE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM |
		unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF)
	dirMask := mask | unix.IN_ONLYDIR

	seen := map[string]bool{}
	add := func(target string, dir bool) {
		if target == "" || seen[target] {
			return
		}
		seen[target] = true
		if len(w.watches) >= maxFIMWatches {
			w.noteDrop()
			return
		}
		m := mask
		if dir {
			m = dirMask
		}
		wd, err := unix.InotifyAddWatch(fd, target, m)
		if err != nil {
			// Permission, ENOENT, ENOTDIR — softfail; the periodic
			// verifier still covers this.
			w.noteDrop()
			return
		}
		w.mu.Lock()
		w.watches[wd] = target
		w.mu.Unlock()
	}

	for _, p := range patterns {
		// Expand globs.
		matches, err := filepath.Glob(p)
		if err != nil || len(matches) == 0 {
			// Even if no current match, watch the parent dir so
			// a future create fires (common case: wp-config.php
			// in a vhost that's being scaffolded).
			parent := filepath.Dir(p)
			if base := filepath.Base(p); !strings.ContainsAny(base, "*?[") {
				// Plain (non-glob) leaf — watch parent dir for create.
				if _, err := os.Stat(parent); err == nil {
					add(parent, true)
					w.mu.Lock()
					if w.dirWatchedFor[parent] == nil {
						w.dirWatchedFor[parent] = map[string]bool{}
					}
					w.dirWatchedFor[parent][base] = true
					w.mu.Unlock()
				}
			}
			continue
		}
		for _, m := range matches {
			st, err := os.Stat(m)
			if err != nil {
				continue
			}
			if st.IsDir() {
				// Recurse: watch this dir AND every subdir, so creates
				// anywhere under it (e.g. wp-content/uploads/shell.php) fire.
				w.armDirTree(m)
			} else {
				// Watch the parent so atomic replacements and recreation
				// after deletion continue to be observed.
				parent := filepath.Dir(m)
				add(parent, true)
				if w.dirWatchedFor[parent] == nil {
					w.dirWatchedFor[parent] = map[string]bool{}
				}
				w.dirWatchedFor[parent][filepath.Base(m)] = true
			}
		}
	}
	got := make([]string, 0, len(w.watches))
	for _, path := range w.watches {
		got = append(got, path)
	}
	return w, got, nil
}

// Run reads events until ctx is done. Decodes inotify_event records
// (struct inotify_event { __s32 wd; __u32 mask; __u32 cookie; __u32 len; char name[]; })
// and emits model.Event for each interesting one.
func (w *inotifyWatcher) Run(ctx context.Context) {
	defer unix.Close(w.fd)

	buf := make([]byte, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := unix.Read(w.fd, buf)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				// Non-blocking: sleep briefly and retry.
				select {
				case <-ctx.Done():
					return
				case <-time.After(10 * time.Millisecond):
				}
				continue
			}
			return
		}
		w.decode(buf[:n])
	}
}

// inotifyEvent header is 16 bytes.
const inotifyHeaderLen = 16

func (w *inotifyWatcher) decode(buf []byte) {
	// inotify_event { int32 wd; uint32 mask; uint32 cookie; uint32 len; char name[len]; }
	for off := 0; off+inotifyHeaderLen <= len(buf); {
		wd := int32(binary.NativeEndian.Uint32(buf[off : off+4]))
		mask := binary.NativeEndian.Uint32(buf[off+4 : off+8])
		cookie := binary.NativeEndian.Uint32(buf[off+8 : off+12])
		nameLen := int(binary.NativeEndian.Uint32(buf[off+12 : off+16]))
		nameStart := off + inotifyHeaderLen
		nameEnd := nameStart + nameLen
		if nameEnd > len(buf) {
			w.noteDrop()
			return
		}
		if mask&unix.IN_Q_OVERFLOW != 0 {
			w.noteDrop()
			off = nameEnd
			continue
		}
		name := ""
		if nameLen > 0 {
			name = strings.TrimRight(string(buf[nameStart:nameEnd]), "\x00")
		}
		if mask&unix.IN_ISDIR != 0 && cookie != 0 {
			w.mu.Lock()
			path := filepath.Join(w.watches[int(wd)], name)
			if mask&unix.IN_MOVED_FROM != 0 {
				if w.moves == nil || len(w.moves) >= maxFIMWatches {
					w.moves = make(map[uint32]string)
				}
				w.moves[cookie] = path
			} else if old := w.moves[cookie]; mask&unix.IN_MOVED_TO != 0 && old != "" {
				for id, watched := range w.watches {
					if watched == old || strings.HasPrefix(watched, old+string(os.PathSeparator)) {
						relocated := path + strings.TrimPrefix(watched, old)
						w.watches[id] = relocated
						w.dirWatchedFor[relocated] = w.dirWatchedFor[watched]
						delete(w.dirWatchedFor, watched)
					}
				}
				delete(w.moves, cookie)
			}
			w.mu.Unlock()
		}
		w.handle(int(wd), mask, name)
		off = nameEnd
	}
}

func (w *inotifyWatcher) handle(wd int, mask uint32, name string) {
	w.mu.Lock()
	watched := w.watches[wd]
	dirSel := w.dirWatchedFor[watched]
	selected := dirSel == nil || dirSel["*"] || dirSel[name]
	if mask&unix.IN_IGNORED != 0 {
		delete(w.watches, wd)
		delete(w.dirWatchedFor, watched)
	}
	w.mu.Unlock()
	if watched == "" {
		return
	}

	var fullPath string
	if name != "" {
		fullPath = filepath.Join(watched, name)
		// If we registered the parent dir only because of a
		// specific leaf (e.g. /var/spool/cron/crontabs for root),
		// filter unrelated names.
		if !selected {
			return
		}
	} else {
		fullPath = watched
	}

	// A new directory appeared under a watched tree: inotify isn't recursive,
	// so arm it (and any children, for mkdir -p) right away to catch later
	// drops into it (e.g. an attacker mkdir'ing wp-content/uploads then
	// dropping a shell). Done before emitting so the race window is minimal.
	if (mask&unix.IN_CREATE != 0 || mask&unix.IN_MOVED_TO != 0) && mask&unix.IN_ISDIR != 0 {
		w.armDirTree(fullPath)
	}

	reason := decodeMask(mask)
	if reason == "" {
		return
	}

	ev := model.NewEvent("fim", model.SeverityHigh)
	ev.Time = time.Now().UTC()
	ev.Host = w.host
	ev.Tags["path"] = fullPath
	ev.Tags["reason"] = reason
	ev.Tags["realtime"] = "true"
	// Boolean tags consumed by rules (write/create/delete) — these
	// were the missing piece that made the existing rules dormant.
	switch {
	case mask&unix.IN_CREATE != 0 || mask&unix.IN_MOVED_TO != 0:
		ev.Tags["create"] = "true"
	case mask&unix.IN_CLOSE_WRITE != 0:
		ev.Tags["write"] = "true"
	case mask&unix.IN_DELETE != 0 || mask&unix.IN_MOVED_FROM != 0:
		ev.Tags["delete"] = "true"
	case mask&unix.IN_ATTRIB != 0:
		ev.Tags["attrib"] = "true"
	}
	// Stamp the file owner if we can stat it (will fail for deletes).
	if st, err := os.Stat(fullPath); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			ev.Tags["file_uid"] = fmt.Sprintf("%d", sys.Uid)
			ev.Tags["file_gid"] = fmt.Sprintf("%d", sys.Gid)
			ev.Tags["file_mode"] = fmt.Sprintf("%o", st.Mode().Perm())
		}
	}

	select {
	case w.out <- ev:
	default:
		// Drop on full channel rather than blocking the inotify
		// reader — losing one fim event is preferable to falling
		// behind on the kernel queue (which would overflow into
		// IN_Q_OVERFLOW and lose far more).
		w.noteDrop()
	}
}

// decodeMask returns the short human-readable reason for an inotify
// event mask, or "" if the mask isn't interesting (overflow, ignored).
func decodeMask(m uint32) string {
	var bits []string
	if m&unix.IN_CREATE != 0 {
		bits = append(bits, "create")
	}
	if m&unix.IN_CLOSE_WRITE != 0 {
		bits = append(bits, "write")
	}
	if m&unix.IN_DELETE != 0 {
		bits = append(bits, "delete")
	}
	if m&unix.IN_MOVED_TO != 0 {
		bits = append(bits, "moved_to")
	}
	if m&unix.IN_MOVED_FROM != 0 {
		bits = append(bits, "moved_from")
	}
	if m&unix.IN_ATTRIB != 0 {
		bits = append(bits, "attrib")
	}
	if m&unix.IN_DELETE_SELF != 0 {
		bits = append(bits, "delete_self")
	}
	if m&unix.IN_MOVE_SELF != 0 {
		bits = append(bits, "move_self")
	}
	if len(bits) == 0 {
		return ""
	}
	return strings.Join(bits, "|")
}
