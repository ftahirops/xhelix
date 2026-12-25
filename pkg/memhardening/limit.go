package memhardening

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Derived-default memory limit.
//
// When memory_limit_mb is 0 (unset) the daemon derives a soft limit of
// limitPercent of min(host MemTotal, tightest cgroup limit), floored at
// minLimitMB. Motivation: on a 2 GB VM under an event flood the daemon
// grew to ~1.5 GB RSS and was OOM-killed three times; with 1300 MB
// (65%) the same flood peaked at 1.28 GB, fell back to ~860 MB and
// survived.
//
// HONEST LIMIT: debug.SetMemoryLimit is a SOFT limit. Near the limit the
// GC works harder (Go caps GC CPU at about 50% to avoid a death spiral).
// It does NOT prevent an OOM kill if the LIVE heap itself exceeds what
// the host can hold; it only shrinks garbage headroom.
const (
	limitPercent = 65
	minLimitMB   = 256
)

// Limit source labels, logged once at startup.
const (
	SourceExplicit = "explicit"
	SourceHost     = "host RAM"
	SourceCgroup   = "cgroup"
	SourceDisabled = "disabled"
	SourceNone     = "none (fallback)"
)

// EffectiveLimitMB resolves the soft memory limit in MB (0 = set no
// limit) and which source decided it. root is the filesystem root to
// read /proc and /sys under ("" = "/"); it exists so tests never touch
// the real /proc or /sys. A non-nil err means the limit could not be
// derived: the result is then 0 (NO limit), never a guessed small value.
func EffectiveLimitMB(configured int64, root string) (mb int64, source string, err error) {
	if configured > 0 {
		return configured, SourceExplicit, nil
	}
	if configured < 0 {
		return 0, SourceDisabled, nil
	}
	if root == "" {
		root = "/"
	}
	hostBytes, err := readMemTotal(filepath.Join(root, "proc/meminfo"))
	if err != nil {
		return 0, SourceNone, err
	}
	base, source := hostBytes, SourceHost
	cg, cgErr := cgroupLimit(root)
	if cgErr != nil {
		// Fail closed: a cgroup we cannot read could be tighter than host.
		return 0, SourceNone, cgErr
	}
	if cg > 0 && cg < base {
		base, source = cg, SourceCgroup
	}
	mb = base / (1024 * 1024) * limitPercent / 100
	if mb < minLimitMB {
		mb = minLimitMB
	}
	return mb, source, nil
}

func readMemTotal(p string) (int64, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(ln, "MemTotal:") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 3 || f[2] != "kB" {
			return 0, fmt.Errorf("malformed MemTotal line %q", ln)
		}
		kb, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || kb <= 0 {
			return 0, fmt.Errorf("malformed MemTotal value %q", ln)
		}
		return kb * 1024, nil
	}
	return 0, fmt.Errorf("MemTotal not found in %s", p)
}

// cgroupLimit returns the tightest finite memory limit (bytes) of the
// daemon's own cgroup or any ancestor, 0 if none is set. Missing limit
// files are skipped (the root cgroup has none); present-but-malformed
// ones are an error.
func cgroupLimit(root string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup"))
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil // no cgroup info: host RAM only
		}
		return 0, err
	}
	var best int64
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if ln == "" {
			continue
		}
		parts := strings.SplitN(ln, ":", 3)
		if len(parts) != 3 {
			return 0, fmt.Errorf("malformed /proc/self/cgroup line %q", ln)
		}
		var base, file string
		switch {
		case parts[0] == "0" && parts[1] == "":
			base, file = "sys/fs/cgroup", "memory.max"
		case hasController(parts[1], "memory"):
			base, file = "sys/fs/cgroup/memory", "memory.limit_in_bytes"
		default:
			continue
		}
		cur := path.Clean("/" + parts[2])
		for {
			v, err := readLimitFile(filepath.Join(root, base, cur, file))
			if err != nil {
				return 0, err
			}
			if v > 0 && (best == 0 || v < best) {
				best = v
			}
			if cur == "/" {
				break
			}
			cur = path.Dir(cur)
		}
	}
	return best, nil
}

func hasController(list, want string) bool {
	for _, c := range strings.Split(list, ",") {
		if c == want {
			return true
		}
	}
	return false
}

// readLimitFile returns the finite limit in bytes, or 0 for "max" or a
// missing file. A present but malformed file is an error.
func readLimitFile(p string) (int64, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	s := strings.TrimSpace(string(b))
	if s == "max" {
		return 0, nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("malformed cgroup limit in %s: %q", p, s)
	}
	return v, nil
}
