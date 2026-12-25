package imagecache

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/xhelix/xhelix/pkg/budget"
)

// ProcessIdentity binds an executable observation to one PID lifetime in one
// boot and cgroup. PID alone is never sufficient because it can be reused.
type ProcessIdentity struct {
	BootID      string
	PID         uint32
	StartBootNS uint64
	CGroupID    uint64
}

// ProcessExecutable is a verified image digest observed at a kernel exec
// event. ExecBootNS identifies the process image generation; event-time lookup
// prevents a delayed event from being attributed to a later exec by the same
// PID.
type ProcessExecutable struct {
	SHA256     string
	Path       string
	ExecBootNS uint64
	Device     int64
	Inode      int64
	Size       int64
	ChangeNS   int64
	// Source is "" for a kernel-exec-bound (journaled) record and
	// SourceProcBootstrap for an in-memory bootstrap binding.
	Source string
}

// SourceProcBootstrap marks a binding made for a process that was already
// running when the daemon started (no exec record was observed). It is kept
// in memory only — never journaled — so after a restart it is re-derived.
const SourceProcBootstrap = "proc_bootstrap"

const (
	maxProcessIdentityBindings = 65536
	maxProcessExecutions       = 8
	processIdentityMaxAgeNS    = uint64(24 * 60 * 60 * 1_000_000_000)
)

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type processImageHistory struct {
	entries        []ProcessExecutable
	lastSeenBootNS uint64
}

func (id ProcessIdentity) valid() bool {
	return id.BootID != "" && len(id.BootID) <= 128 && !strings.ContainsAny(id.BootID, "\x00\r\n") && id.PID != 0 && id.StartBootNS != 0 && id.CGroupID != 0
}

// BindProcessExecutable records a verified complete-file digest for one
// kernel-observed exec generation. It rejects caller-created or incomplete
// Image records, has a hard process/history cap, and expires idle bindings.
func (c *Cache) BindProcessExecutable(id ProcessIdentity, execBootNS uint64, image *Image) error {
	if c == nil {
		return errors.New("imagecache: nil cache")
	}
	if !id.valid() || execBootNS < id.StartBootNS {
		return errors.New("imagecache: complete kernel process identity required")
	}
	if image == nil || !image.Verified || image.Path == "" || len(image.Path) > 4096 || strings.ContainsRune(image.Path, '\x00') || image.Size < 0 || image.Size > MaxHashSize || !sha256HexPattern.MatchString(image.SHA256) {
		return errors.New("imagecache: verified complete executable digest required")
	}
	return c.bindProcessExecutable(id, execBootNS, image, "")
}

// BindProcessExecutableBootstrap binds a verified digest of a live process's
// CURRENT image (hashed through /proc/<pid>/exe by ComputeProcessExe) from
// eventBootNS on. The caller must have verified the process start time and
// cgroup against the kernel event identity. The binding is memory-only and
// tagged Source=SourceProcBootstrap; a later kernel exec record of the same
// process generation supersedes it for events after that exec.
func (c *Cache) BindProcessExecutableBootstrap(id ProcessIdentity, eventBootNS uint64, image *Image) error {
	if c == nil {
		return errors.New("imagecache: nil cache")
	}
	if !id.valid() || eventBootNS < id.StartBootNS {
		return errors.New("imagecache: complete kernel process identity required")
	}
	if image == nil || !image.Verified || image.Path == "" || len(image.Path) > 4096 || strings.ContainsRune(image.Path, '\x00') || image.Size < 0 || image.Size > MaxHashSize || !sha256HexPattern.MatchString(image.SHA256) {
		return errors.New("imagecache: verified complete executable digest required")
	}
	return c.bindProcessExecutable(id, eventBootNS, image, SourceProcBootstrap)
}

func (c *Cache) bindProcessExecutable(id ProcessIdentity, execBootNS uint64, image *Image, source string) error {
	record := ProcessExecutable{SHA256: image.SHA256, Path: image.Path, ExecBootNS: execBootNS, Device: image.Device, Inode: image.Inode, Size: image.Size, ChangeNS: image.ChangeNS, Source: source}

	c.processMu.Lock()
	defer c.processMu.Unlock()
	if c.processJournalFailed {
		return errors.New("imagecache: process journal unavailable")
	}
	c.pruneProcessBindingsLocked(execBootNS)
	history := c.processImages[id]
	if history != nil && processBindingExpired(history, execBootNS) {
		delete(c.processImages, id)
		history = nil
	}
	if history == nil && len(c.processImages) >= maxProcessIdentityBindings {
		return fmt.Errorf("imagecache: process identity capacity %d reached", maxProcessIdentityBindings)
	}
	if source == "" { // bootstrap bindings are memory-only
		if err := c.persistProcessExecutable(id, execBootNS, image); err != nil {
			if !errors.Is(err, errProcessJournalCapacity) && !errors.Is(err, budget.ErrCapacityExceeded) {
				c.processJournalFailed = true
				c.processImages = make(map[ProcessIdentity]*processImageHistory)
			}
			return fmt.Errorf("imagecache: durable process executable binding failed: %w", err)
		}
	}
	if history == nil {
		history = &processImageHistory{}
		c.processImages[id] = history
	}
	index := sort.Search(len(history.entries), func(i int) bool { return history.entries[i].ExecBootNS >= execBootNS })
	if index < len(history.entries) && history.entries[index].ExecBootNS == execBootNS {
		history.entries[index] = record
	} else {
		history.entries = append(history.entries, ProcessExecutable{})
		copy(history.entries[index+1:], history.entries[index:])
		history.entries[index] = record
	}
	if len(history.entries) > maxProcessExecutions {
		history.entries = append([]ProcessExecutable(nil), history.entries[len(history.entries)-maxProcessExecutions:]...)
	}
	if execBootNS > history.lastSeenBootNS {
		history.lastSeenBootNS = execBootNS
	}
	return nil
}

// ProcessExecutableAt returns the most recent verified exec generation no
// later than eventBootNS. Missing, expired, pre-exec, or out-of-history events
// return false so callers can preserve detection while withholding learning.
func (c *Cache) ProcessExecutableAt(id ProcessIdentity, eventBootNS uint64) (ProcessExecutable, bool) {
	if c == nil || !id.valid() || eventBootNS < id.StartBootNS {
		return ProcessExecutable{}, false
	}
	c.processMu.Lock()
	defer c.processMu.Unlock()
	if c.processJournalFailed {
		return ProcessExecutable{}, false
	}
	c.pruneProcessBindingsLocked(eventBootNS)
	history := c.processImages[id]
	if history != nil && processBindingExpired(history, eventBootNS) {
		delete(c.processImages, id)
		history = nil
	}
	if history == nil {
		return ProcessExecutable{}, false
	}
	index := sort.Search(len(history.entries), func(i int) bool { return history.entries[i].ExecBootNS > eventBootNS }) - 1
	if index < 0 {
		return ProcessExecutable{}, false
	}
	if eventBootNS > history.lastSeenBootNS {
		history.lastSeenBootNS = eventBootNS
	}
	return history.entries[index], true
}

// ForgetProcessExecutable drops all exec generations for an exited process.
func (c *Cache) ForgetProcessExecutable(id ProcessIdentity) error {
	if c == nil || !id.valid() {
		return nil
	}
	c.processMu.Lock()
	defer c.processMu.Unlock()
	if err := c.deleteProcessJournalIdentity(id); err != nil {
		c.processJournalFailed = true
		c.processImages = make(map[ProcessIdentity]*processImageHistory)
		return fmt.Errorf("imagecache: durable process binding deletion failed: %w", err)
	}
	delete(c.processImages, id)
	return nil
}

// pruneIntervalNS bounds how often the idle-binding sweep runs. The sweep
// walks every tracked process, so running it on every exec and every lookup
// made each dispatch-goroutine event O(live processes) (VM profile
// 2026-12-01: 8.5% of all CPU). Expiry itself stays exact: bindProcess and
// ProcessExecutableAt also check the one identity they touch.
const pruneIntervalNS = uint64(1_000_000_000)

func (c *Cache) pruneProcessBindingsLocked(nowBootNS uint64) {
	// Sweep only when kernel time has moved a full interval FORWARD. Events of
	// different workloads reach dispatch out of time order (a flooder's backlog
	// is older than a neighbour's fresh events); an older event must neither
	// trigger a sweep nor move the marker back, or every alternation sweeps.
	if c.lastPruneBootNS != 0 && nowBootNS < c.lastPruneBootNS+pruneIntervalNS {
		return
	}
	c.lastPruneBootNS = nowBootNS
	c.pruneSweeps++
	for id, history := range c.processImages {
		if processBindingExpired(history, nowBootNS) {
			delete(c.processImages, id)
		}
	}
}

func processBindingExpired(history *processImageHistory, nowBootNS uint64) bool {
	return nowBootNS > history.lastSeenBootNS && nowBootNS-history.lastSeenBootNS > processIdentityMaxAgeNS
}
