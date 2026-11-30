package pipeline

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
)

// enrichExecutableIdentity establishes a full-file digest before baseline
// admission. A missing/failed digest leaves the event available to detection,
// but it cannot teach the baseline a path-only executable identity.
func (p *Pipeline) enrichExecutableIdentity(ctx context.Context, ev *model.Event) {
	if ev == nil {
		return
	}
	if ev.Tags == nil {
		ev.Tags = make(map[string]string)
	}
	delete(ev.Tags, "exe_sha256") // digest tags are derived here, never trusted from event input
	delete(ev.Tags, "executable_identity")
	delete(ev.Tags, "executable_identity_reason")
	delete(ev.Tags, "exe_bound_path")
	delete(ev.Tags, "exe_digest_source")
	ev.Tags["exe_hash_status"] = "unavailable"
	// Signed runtime adapters have a separately authenticated source identity
	// and report module-scoped operations. They do not claim a kernel-observed
	// executable digest, so do not make those execution records depend on the
	// process-event digest cache.
	if ev.Sensor == "runtime.adapter" && ev.Execution != nil && ev.Execution.Authenticated && ev.Execution.LearningAllowed {
		ev.Tags["executable_identity"] = "authenticated_runtime_source"
		delete(ev.Tags, "executable_identity_reason")
		return
	}
	isExec := ev.Sensor == "ebpf.spawn" || ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn"
	if ev.PID == 0 {
		// These sensor events are attributable to a process or executable. If
		// their process identity is absent, retain the event for detection but
		// never let it train an executable-scoped baseline.
		if isExec || ev.Image != "" || strings.HasPrefix(ev.Sensor, "ebpf.") || strings.HasPrefix(ev.Sensor, "fim") || strings.HasPrefix(ev.Sensor, "netids") {
			p.excludeExecutableLearning(ev, "process PID unavailable for executable identity binding")
		}
		return // host-level events without executable claims do not teach executable identity
	}
	id, ok := executableProcessIdentity(*ev)
	if !ok {
		p.excludeExecutableLearning(ev, "kernel process identity unavailable for executable binding")
		return
	}
	path := ev.Tags["path"]
	if path == "" {
		path = ev.Image
	}
	isExit := ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_exit"
	if p == nil || p.ImageCache == nil {
		p.excludeExecutableLearning(ev, "executable digest service unavailable")
		return
	}
	var digest, boundPath, source string
	if isExec {
		if path == "" {
			p.excludeExecutableLearning(ev, "executable path unavailable for digest")
			return
		}
		img, err := p.execImage(ctx, ev, id, path)
		if err != nil {
			p.excludeExecutableLearning(ev, "executable digest unavailable")
			return
		}
		verifiedDigest, valid := completeDigest(img, path)
		if !valid {
			p.excludeExecutableLearning(ev, "executable digest is not complete and identity-bound")
			return
		}
		if err := p.ImageCache.BindProcessExecutable(id, ev.KernelIdentity.EventBootNS, img); err != nil {
			p.excludeExecutableLearning(ev, "verified executable could not be bound to process lifetime")
			return
		}
		digest, boundPath, source = verifiedDigest, path, "exec_bound"
	} else {
		image, found := p.ImageCache.ProcessExecutableAt(id, ev.KernelIdentity.EventBootNS)
		if !found && !isExit {
			image, found = p.bootstrapProcessDigest(ctx, ev, id)
		}
		if found {
			digest, boundPath, source = image.SHA256, image.Path, "exec_bound"
			if image.Source == imagecache.SourceProcBootstrap {
				source = imagecache.SourceProcBootstrap
			}
		} else {
			p.excludeExecutableLearning(ev, "verified executable digest unavailable for this process generation")
		}
	}
	if digest != "" {
		ev.Tags["exe_sha256"] = digest
		ev.Tags["exe_hash_status"] = "verified_process_generation"
		ev.Tags["executable_identity"] = "verified_process_generation"
		ev.Tags["exe_digest_source"] = source
		if boundPath != "" {
			ev.Tags["exe_bound_path"] = boundPath
		}
	}
	if isExit {
		if err := p.ImageCache.ForgetProcessExecutable(id); err != nil {
			p.excludeExecutableLearning(ev, "durable executable identity journal unavailable")
		}
	}
}

func executableProcessIdentity(ev model.Event) (imagecache.ProcessIdentity, bool) {
	k := ev.KernelIdentity
	if ev.PID == 0 || ev.CGroupID == 0 || k == nil || !k.Observed || k.BootID == "" || k.StartBootNS == 0 || k.EventBootNS < k.StartBootNS {
		return imagecache.ProcessIdentity{}, false
	}
	return imagecache.ProcessIdentity{BootID: k.BootID, PID: ev.PID, StartBootNS: k.StartBootNS, CGroupID: ev.CGroupID}, true
}

func completeDigest(img *imagecache.Image, path string) (string, bool) {
	if img == nil || !img.Verified || img.Path != path || img.Size < 0 || img.Size > imagecache.MaxHashSize {
		return "", false
	}
	digest := strings.ToLower(img.SHA256)
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	return digest, true
}

func (p *Pipeline) excludeExecutableLearning(ev *model.Event, reason string) {
	ev.Tags["executable_identity"] = "unknown"
	ev.Tags["executable_identity_reason"] = reason
	ev.Tags["learnable"] = "false"
	if ev.Tags["learning_exclusion"] == "" {
		ev.Tags["learning_exclusion"] = fmt.Sprintf("%s", reason)
	}
}

// execImage hashes the image of a kernel exec record. When the exec'd
// process is still alive as the same generation (start time within one
// tick), the image is hashed through an fd on /proc/<pid>/exe, so a path
// swapped between exec and this processing cannot change what is hashed.
// The fd result is used only when the kernel's exe link names the exec path
// (directly or via symlink resolution) — otherwise the process may already
// have exec'd something else — and the generation is re-checked after
// hashing. Residual: when the process already exited (or re-exec'd), the
// path is hashed as before (imagecache.Compute guards only against changes
// DURING hashing, not a swap before it).
func (p *Pipeline) execImage(ctx context.Context, ev *model.Event, id imagecache.ProcessIdentity, path string) (*imagecache.Image, error) {
	if procGenerationMatches(ev.PID, id.StartBootNS) {
		if img, err := p.ImageCache.ComputeProcessExe(ctx, ev.PID); err == nil && execPathMatches(img.Path, path) && procGenerationMatches(ev.PID, id.StartBootNS) {
			img.Path = path
			return img, nil
		}
	}
	return p.ImageCache.Compute(ctx, path)
}

func execPathMatches(link, path string) bool {
	if link == "" || path == "" {
		return false
	}
	if link == path {
		return true
	}
	if !filepath.IsAbs(path) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == link
}

// procGenerationMatches reports whether live pid is the process generation
// the kernel identified by startBootNS: /proc/<pid>/stat starttime is the
// kernel start_boot_ns truncated to clock ticks.
func procGenerationMatches(pid uint32, startBootNS uint64) bool {
	start, tick := proctree.ProcStartBootNS(pid)
	return start != 0 && tick != 0 && startBootNS >= start && startBootNS < start+tick
}

const maxProcBootstrapTried = 65536

// procBootstrapState bounds digest bootstrap for processes that were already
// running when the daemon started (their exec was never observed).
type procBootstrapState struct {
	once   sync.Once
	cutoff uint64 // processes with StartBootNS < cutoff predate the daemon
	mu     sync.Mutex
	tried  map[imagecache.ProcessIdentity]struct{}
}

func (s *procBootstrapState) eligible(id imagecache.ProcessIdentity) bool {
	s.once.Do(func() {
		if start, tick := proctree.ProcStartBootNS(uint32(os.Getpid())); start != 0 {
			s.cutoff = start + tick
		}
	})
	if s.cutoff == 0 || id.StartBootNS >= s.cutoff {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, done := s.tried[id]; done {
		return false
	}
	if s.tried == nil || len(s.tried) >= maxProcBootstrapTried {
		s.tried = make(map[imagecache.ProcessIdentity]struct{}, 1024)
	}
	s.tried[id] = struct{}{}
	return true
}

// bootstrapProcessDigest binds a verified digest for a process that predates
// the daemon, once per process generation: the live pid's start time must
// match the kernel event identity within one tick and its cgroup v2 id must
// equal the event's cgroup id (before and after hashing), and the image is
// hashed through /proc/<pid>/exe (fd, not path). The binding starts at this
// event (earlier late events stay unattributed) and is memory-only with
// Source=proc_bootstrap. Residual: an exec racing between the event and the
// hash binds the newer image from this event on; that exec's own record
// rebinds from its exec time.
func (p *Pipeline) bootstrapProcessDigest(ctx context.Context, ev *model.Event, id imagecache.ProcessIdentity) (imagecache.ProcessExecutable, bool) {
	if ev.KernelIdentity == nil {
		return imagecache.ProcessExecutable{}, false
	}
	return p.bootstrapIdentity(ctx, id, ev.KernelIdentity.EventBootNS)
}

// bootstrapIdentity is bootstrapProcessDigest for any kernel-identified
// process generation (also a fork record's parent).
func (p *Pipeline) bootstrapIdentity(ctx context.Context, id imagecache.ProcessIdentity, eventBootNS uint64) (imagecache.ProcessExecutable, bool) {
	if p.ImageCache == nil || !p.procBootstrap.eligible(id) {
		return imagecache.ProcessExecutable{}, false
	}
	same := func() bool {
		cg, ok := procCgroupID(id.PID)
		return ok && cg == id.CGroupID && procGenerationMatches(id.PID, id.StartBootNS)
	}
	if !same() {
		return imagecache.ProcessExecutable{}, false
	}
	img, err := p.ImageCache.ComputeProcessExe(ctx, id.PID)
	if err != nil || !same() {
		return imagecache.ProcessExecutable{}, false
	}
	if err := p.ImageCache.BindProcessExecutableBootstrap(id, eventBootNS, img); err != nil {
		return imagecache.ProcessExecutable{}, false
	}
	return p.ImageCache.ProcessExecutableAt(id, eventBootNS)
}
