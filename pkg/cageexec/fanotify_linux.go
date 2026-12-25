//go:build linux

package cageexec

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Runner serves fanotify FAN_OPEN_EXEC_PERM events for one Engine. It owns its
// own fanotify group (independent of pkg/execguard) so a cage decision never
// depends on the host-wide rule set and vice versa.
type Runner struct {
	Engine *Engine
	// OnEvent receives every violation after the verdict was written.
	OnEvent func(Event)
	// RescanEvery is how often /proc/self/mountinfo is re-read to mark
	// filesystems mounted after Start. Default 3s.
	RescanEvery time.Duration

	fd      int
	marked  map[uint64]bool // st_dev of marked filesystems
	unmark  atomic.Uint64   // filesystems that could not be marked
	overflw atomic.Uint64
	cacheMu sync.Mutex
	cache   map[fileKey]string
	done    chan struct{}
}

// pseudo filesystems never hold an executable a workload can run.
var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devtmpfs": true, "devpts": true,
	"mqueue": true, "securityfs": true, "debugfs": true, "tracefs": true, "bpf": true, "pstore": true,
	"fusectl": true, "configfs": true, "hugetlbfs": true, "autofs": true, "binfmt_misc": true, "nsfs": true,
	"selinuxfs": true, "efivarfs": true, "rpc_pipefs": true, "fuse.gvfsd-fuse": true, "fuse.portal": true,
}

// UnmarkedFilesystems counts filesystems that could not be marked: execs from
// them are NOT guarded.
func (r *Runner) UnmarkedFilesystems() uint64 { return r.unmark.Load() }

// Overflows counts kernel queue overflows (events lost: those execs were NOT
// judged and the kernel allowed them).
func (r *Runner) Overflows() uint64 { return r.overflw.Load() }

// Start initialises fanotify, marks every real filesystem and serves events
// until ctx is done. It fails if nothing could be marked.
func (r *Runner) Start(ctx context.Context) error {
	if r.Engine == nil {
		return errors.New("cageexec: no engine")
	}
	fd, err := unix.FanotifyInit(unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_CLASS_CONTENT, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("cageexec: fanotify_init: %w (needs root and CONFIG_FANOTIFY_ACCESS_PERMISSIONS)", err)
	}
	r.fd = fd
	r.marked = map[uint64]bool{}
	n, err := r.scanAndMark()
	if err != nil || n == 0 {
		_ = unix.Close(fd)
		if err == nil {
			err = errors.New("no filesystem could be marked")
		}
		return fmt.Errorf("cageexec: %w", err)
	}
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		defer unix.Close(fd)
		r.loop(ctx)
	}()
	every := r.RescanEvery
	if every <= 0 {
		every = 3 * time.Second
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _ = r.scanAndMark()
			}
		}
	}()
	return nil
}

// Wait blocks until the event loop has exited.
func (r *Runner) Wait() { <-r.done }

func (r *Runner) scanAndMark() (int, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	marks := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		mp, fstype, ok := parseMountinfo(sc.Text())
		if !ok || pseudoFS[fstype] {
			continue
		}
		var st unix.Stat_t
		if err := unix.Stat(mp, &st); err != nil {
			continue
		}
		dev := uint64(st.Dev)
		if r.marked[dev] {
			continue
		}
		if err := unix.FanotifyMark(r.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, unix.FAN_OPEN_EXEC_PERM, unix.AT_FDCWD, mp); err != nil {
			r.unmark.Add(1)
			continue
		}
		r.marked[dev] = true
		marks++
	}
	return len(r.marked), sc.Err()
}

// parseMountinfo returns the mount point and fs type of one mountinfo line.
func parseMountinfo(line string) (mountPoint, fstype string, ok bool) {
	pre, post, found := strings.Cut(line, " - ")
	if !found {
		return "", "", false
	}
	fields := strings.Fields(pre)
	rest := strings.Fields(post)
	if len(fields) < 5 || len(rest) < 1 {
		return "", "", false
	}
	return unescapeMount(fields[4]), rest[0], true
}

func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

const metaSize = 24

func (r *Runner) loop(ctx context.Context) {
	buf := make([]byte, 16384)
	for {
		if ctx.Err() != nil {
			return
		}
		pfd := []unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(pfd, 250); err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		if pfd[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, err := unix.Read(r.fd, buf)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			return
		}
		r.handle(buf[:n])
	}
}

func (r *Runner) handle(buf []byte) {
	for len(buf) >= metaSize {
		evLen := binary.LittleEndian.Uint32(buf[0:4])
		mask := binary.LittleEndian.Uint64(buf[8:16])
		efd := int32(binary.LittleEndian.Uint32(buf[16:20]))
		pid := int32(binary.LittleEndian.Uint32(buf[20:24]))
		if evLen < metaSize || int(evLen) > len(buf) {
			return
		}
		buf = buf[evLen:]
		if mask&unix.FAN_Q_OVERFLOW != 0 {
			r.overflw.Add(1)
			continue
		}
		if efd < 0 {
			continue
		}
		allow := true
		var ev *Event
		if mask&unix.FAN_OPEN_EXEC_PERM != 0 {
			allow, ev = r.judge(pid, int(efd))
		}
		r.respond(efd, allow)
		_ = unix.Close(int(efd))
		if ev != nil && r.OnEvent != nil {
			r.OnEvent(*ev)
		}
	}
}

func (r *Runner) respond(efd int32, allow bool) {
	var resp [8]byte
	binary.LittleEndian.PutUint32(resp[0:4], uint32(efd))
	v := uint32(unix.FAN_ALLOW)
	if !allow {
		v = unix.FAN_DENY
	}
	binary.LittleEndian.PutUint32(resp[4:8], v)
	_, _ = unix.Write(r.fd, resp[:])
}

func (r *Runner) judge(pid int32, efd int) (bool, *Event) {
	cg := cgroupOf(pid)
	path := ""
	// The path is only needed once the process is known to be caged; an
	// uncaged exec costs one /proc read.
	if cg != "" {
		if _, w := r.Engine.owner(cg); w != nil {
			if p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(efd)); err == nil {
				path = p
			}
		}
	}
	return r.Engine.Judge(pid, cg, path, func() (string, error) { return r.hashFD(efd) })
}

// cgroupOf returns the unified-hierarchy cgroup path of a pid, "" if unreadable.
func cgroupOf(pid int32) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::")
		}
	}
	return ""
}

type fileKey struct {
	dev, ino    uint64
	size        int64
	mtime, ctim int64
}

const maxHashBytes = 512 << 20

// hashFD hashes the very file the kernel will execute (the event fd), with
// pread so the shared file offset is untouched. The result is cached by
// (dev, ino, size, mtime, ctime): any write changes the key.
func (r *Runner) hashFD(efd int) (string, error) {
	var st unix.Stat_t
	if err := unix.Fstat(efd, &st); err != nil {
		return "", err
	}
	if st.Size > maxHashBytes {
		return "", errors.New("binary larger than the hash limit")
	}
	key := fileKey{uint64(st.Dev), st.Ino, st.Size, st.Mtim.Nano(), st.Ctim.Nano()}
	r.cacheMu.Lock()
	v, ok := r.cache[key]
	r.cacheMu.Unlock()
	if ok {
		return v, nil
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var off int64
	for off < st.Size {
		n, err := unix.Pread(efd, buf, off)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return "", err
		}
		if n == 0 {
			break
		}
		h.Write(buf[:n])
		off += int64(n)
	}
	if off != st.Size {
		return "", errors.New("short read")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	r.cacheMu.Lock()
	if r.cache == nil || len(r.cache) >= 4096 {
		r.cache = map[fileKey]string{}
	}
	r.cache[key] = sum
	r.cacheMu.Unlock()
	return sum, nil
}
