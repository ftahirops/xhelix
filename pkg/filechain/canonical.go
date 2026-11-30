package filechain

import (
	"path"
	"strings"
	"sync"
	"time"
)

// Canonical-path trust for benign writers and readers.
//
// POLICY: a name is attacker-controlled (basename of the exe, comm, argv[0],
// environment such as npm_lifecycle_event). None of them may grant benign
// status. A process is a benign writer only when its exec image is a CANONICAL
// path (matches an allowlisted path glob) AND that path, every directory above
// it and (through symlinks) its resolved target are owned by root and not
// group/world writable, AND the writer lives in the daemon's own PID
// namespace (a path seen inside a container's mount namespace cannot be
// verified from the host). A name that looks benign but fails any of these is
// reported as "claimed, unverified": treated as NOT benign and made visible.
//
// Additional oracles that exist elsewhere in the tree (pkg/tier dpkg
// ownership with a content hash, vendorcatalog, imagecache digests) are NOT
// consulted here: they need a SHA-256 of the image, which the per-write hot
// path does not have. Config.TrustOracle is the hook for them (nil = not
// required); it is documented as unwired in cmd/xhelix.

// SystemBinDirs are the directories a bare name in a configured list expands
// over.
var SystemBinDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin"}

// FileStat is the subset of lstat the trust check needs.
type FileStat struct {
	UID  uint32
	Mode uint32 // full st_mode (type + permission bits)
}

const (
	modeFmt     = 0o170000
	modeSymlink = 0o120000
	modeDir     = 0o040000
)

// untrustedPrefixes are refused even if a (mis)configured glob matches them.
var untrustedPrefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/", "/proc/", "/mnt/", "/media/", "/var/www/", "/srv/"}

// ExpandCanonical turns a configured list into absolute path globs: an entry
// starting with "/" is kept; a bare name expands over SystemBinDirs.
func ExpandCanonical(list []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range list {
		s = strings.TrimSpace(s)
		switch {
		case s == "":
		case strings.HasPrefix(s, "/"):
			add(path.Clean(s))
		case !strings.ContainsAny(s, "/*?["):
			for _, d := range SystemBinDirs {
				add(d + "/" + s)
			}
		}
	}
	return out
}

// namesOf returns the set of plain basenames the (expanded) list contains: the
// "looks benign" vocabulary used only to flag a spoof, never to grant trust.
func namesOf(globs []string) map[string]bool {
	m := map[string]bool{}
	for _, g := range globs {
		b := path.Base(g)
		if !strings.ContainsAny(b, "*?[") {
			m[b] = true
		}
	}
	return m
}

// Verdict is the outcome of a canonical-path check.
type Verdict struct {
	Benign bool
	Class  string // base name of the verified image when Benign
	// Claimed: the name/path looks like an allowlisted tool but the image is not
	// verified canonical (copied to /tmp, not root-owned, container namespace...).
	Claimed bool
}

type trustEntry struct {
	ok bool
	at time.Time
}

type trustCache struct {
	mu sync.Mutex
	m  map[string]trustEntry
}

const (
	trustCacheCap = 4096
	trustCacheTTL = time.Minute
)

func (e *Engine) trustedPath(p string) bool {
	e.trust.mu.Lock()
	if te, ok := e.trust.m[p]; ok && e.now().Sub(te.at) < trustCacheTTL {
		e.trust.mu.Unlock()
		return te.ok
	}
	e.trust.mu.Unlock()
	ok := e.checkChain(p)
	e.trust.mu.Lock()
	if e.trust.m == nil || len(e.trust.m) >= trustCacheCap {
		e.trust.m = map[string]trustEntry{}
	}
	e.trust.m[p] = trustEntry{ok: ok, at: e.now()}
	e.trust.mu.Unlock()
	return ok
}

func untrustedLocation(p string) bool {
	for _, pre := range untrustedPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// chainOwned: every component of an already-clean absolute path is root-owned
// and not group/world writable (symlinks: root-owned link).
func (e *Engine) chainOwned(p string) (bool, bool) {
	cur := "/"
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	links := false
	check := func(c string) bool {
		st, ok := e.cfg.Stat(c)
		if !ok || st.UID != 0 {
			return false
		}
		if st.Mode&modeFmt == modeSymlink {
			links = true
			return true
		}
		return st.Mode&0o022 == 0
	}
	if !check("/") {
		return false, false
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = path.Join(cur, part)
		if !check(cur) {
			return false, links
		}
	}
	return true, links
}

func (e *Engine) checkChain(p string) bool {
	if untrustedLocation(p) || e.cfg.Stat == nil {
		return false
	}
	ok, links := e.chainOwned(p)
	if !ok {
		return false
	}
	if links && e.cfg.EvalSymlinks != nil {
		real, err := e.cfg.EvalSymlinks(p)
		if err != nil || !path.IsAbs(real) || untrustedLocation(real) {
			return false
		}
		if ok, _ := e.chainOwned(path.Clean(real)); !ok {
			return false
		}
	} else if links {
		return false
	}
	if e.cfg.TrustOracle != nil && !e.cfg.TrustOracle(p) {
		return false
	}
	return true
}

func matchAny(globs []string, p string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, p); ok {
			return true
		}
	}
	return false
}

func (e *Engine) classify(exe string, pidns uint64, globs []string, names map[string]bool) Verdict {
	if exe == "" {
		return Verdict{}
	}
	claimed := names[path.Base(exe)]
	if !path.IsAbs(exe) || path.Clean(exe) != exe || !matchAny(globs, exe) {
		return Verdict{Claimed: claimed}
	}
	if e.cfg.HostPIDNS != 0 && pidns != e.cfg.HostPIDNS {
		return Verdict{Claimed: true}
	}
	if !e.trustedPath(exe) {
		return Verdict{Claimed: true}
	}
	return Verdict{Benign: true, Class: path.Base(exe)}
}

// BenignExe classifies a writer's exec image (a full path from the kernel exec
// record). pidns is the writer's PID namespace inode (0 = unknown).
func (e *Engine) BenignExe(exe string, pidns uint64) Verdict {
	return e.classify(exe, pidns, e.benignGlobs, e.benignNames)
}

// BenignAncestor classifies an ancestor's exec image; Class is "under_<name>".
func (e *Engine) BenignAncestor(exe string, pidns uint64) Verdict {
	v := e.classify(exe, pidns, e.ancGlobs, e.ancNames)
	if v.Benign {
		v.Class = "under_" + v.Class
	}
	return v
}

// ClaimsBenignName reports whether a (spoofable) name such as comm looks like
// an allowlisted tool. It NEVER grants trust; callers use it only to flag
// dropped_benign_claimed_unverified.
func (e *Engine) ClaimsBenignName(name string) bool {
	return name != "" && (e.benignNames[name] || e.ancNames[name])
}

// ReaderGlobs resolves a configured reader list (nil = the built-in default) to
// the canonical image globs the kernel prefilter arms.
func ReaderGlobs(configured []string) []string {
	if configured == nil {
		configured = DefaultReaderExes
	}
	return ExpandCanonical(configured)
}

// AncestorCtx are the facts that bound the benign-ANCESTOR exemption. The
// exemption is "this writer is a postinstall script / build step run by a
// package manager or build tool". It must not be launderable by an attacker who
// simply runs `make -f evil` / `go run` from a webshell, so it holds only when:
//
//   - the ancestor is in the writer's cgroup (the same service/session);
//   - the ancestor was started within AncestorWindow before the write (a
//     package manager's own lifetime), except long-lived package daemons;
//   - the writer is not itself inside a web request (a package manager or
//     compiler is never a legitimate child of a request);
//   - the writer's own exec image, when known, is not under an untrusted
//     (world-writable / non-root) location.
type AncestorCtx struct {
	Exe             string // the ancestor's exec image
	PIDNS           uint64
	SameCgroup      bool
	AncestorStartNS uint64 // ancestor process start (boot ns); 0 = unknown
	WriteNS         uint64 // time of the write (boot ns); 0 = unknown
	WriterExe       string // the writer's own exec image ("" = unknown)
	WriterInRequest bool
}

// AncestorWindow bounds the ancestor-to-write distance.
const AncestorWindow = 300 * time.Second

// longLivedAncestors are package daemons that legitimately outlive a window.
var longLivedAncestors = map[string]bool{"packagekitd": true, "snapd": true}

// BenignAncestorBounded is BenignAncestor plus the bounds above. A failed bound
// downgrades to Claimed (visible, tracked in full), never to benign.
func (e *Engine) BenignAncestorBounded(c AncestorCtx) Verdict {
	v := e.BenignAncestor(c.Exe, c.PIDNS)
	if !v.Benign {
		return v
	}
	deny := false
	switch {
	case !c.SameCgroup, c.WriterInRequest:
		deny = true
	case c.WriterExe != "" && (!path.IsAbs(c.WriterExe) || untrustedLocation(c.WriterExe) || !e.trustedPath(path.Clean(c.WriterExe))):
		deny = true
	case c.AncestorStartNS != 0 && c.WriteNS > c.AncestorStartNS &&
		time.Duration(c.WriteNS-c.AncestorStartNS) > AncestorWindow &&
		!longLivedAncestors[path.Base(c.Exe)]:
		deny = true
	}
	if deny {
		e.Ctr.AncestorExemptionDenied.Add(1)
		return Verdict{Claimed: true}
	}
	return v
}
