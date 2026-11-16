package pipeline

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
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
	var digest string
	if isExec {
		if path == "" {
			p.excludeExecutableLearning(ev, "executable path unavailable for digest")
			return
		}
		img, err := p.ImageCache.Compute(ctx, path)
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
		digest = verifiedDigest
	} else {
		image, found := p.ImageCache.ProcessExecutableAt(id, ev.KernelIdentity.EventBootNS)
		if found {
			digest = image.SHA256
		} else {
			p.excludeExecutableLearning(ev, "verified executable digest unavailable for this process generation")
		}
	}
	if digest != "" {
		ev.Tags["exe_sha256"] = digest
		ev.Tags["exe_hash_status"] = "verified_process_generation"
		ev.Tags["executable_identity"] = "verified_process_generation"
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
