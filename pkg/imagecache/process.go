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
}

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
	record := ProcessExecutable{SHA256: image.SHA256, Path: image.Path, ExecBootNS: execBootNS, Device: image.Device, Inode: image.Inode, Size: image.Size, ChangeNS: image.ChangeNS}

	c.processMu.Lock()
	defer c.processMu.Unlock()
	if c.processJournalFailed {
		return errors.New("imagecache: process journal unavailable")
	}
	c.pruneProcessBindingsLocked(execBootNS)
	history := c.processImages[id]
	if history == nil && len(c.processImages) >= maxProcessIdentityBindings {
		return fmt.Errorf("imagecache: process identity capacity %d reached", maxProcessIdentityBindings)
	}
	if err := c.persistProcessExecutable(id, execBootNS, image); err != nil {
		if !errors.Is(err, errProcessJournalCapacity) && !errors.Is(err, budget.ErrCapacityExceeded) {
			c.processJournalFailed = true
			c.processImages = make(map[ProcessIdentity]*processImageHistory)
		}
		return fmt.Errorf("imagecache: durable process executable binding failed: %w", err)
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

func (c *Cache) pruneProcessBindingsLocked(nowBootNS uint64) {
	for id, history := range c.processImages {
		if nowBootNS > history.lastSeenBootNS && nowBootNS-history.lastSeenBootNS > processIdentityMaxAgeNS {
			delete(c.processImages, id)
		}
	}
}
