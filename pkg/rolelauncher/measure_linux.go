//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func readProc(pid uint32, name string, limit int) ([]byte, error) {
	// Only fixed procfs entry names below are used, never request-supplied paths.
	f, err := os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/" + name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, fmt.Errorf("actual procfs process evidence required")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, fmt.Errorf("bounded live process read unavailable")
	}
	return raw, nil
}
func readLiveStatus(raw []byte, uid, gid uint32) (*secretrelease.ConfinementLaunchEvidenceV2, error) {
	evidence := &secretrelease.ConfinementLaunchEvidenceV2{ExecMethod: secretrelease.ConfinementPinnedExecMethod}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := fields[0]
		switch key {
		case "Uid:", "Gid:", "NoNewPrivs:", "CapEff:", "CapPrm:", "CapInh:", "CapAmb:", "CapBnd:", "Groups:":
		default:
			continue
		}
		if seen[key] {
			return nil, fmt.Errorf("ambiguous live process security status")
		}
		seen[key] = true
		if key == "Uid:" || key == "Gid:" {
			if len(fields) != 5 {
				return nil, fmt.Errorf("complete process credentials required")
			}
			var values [4]uint32
			expected := uid
			if key == "Gid:" {
				expected = gid
			}
			for i := range values {
				v, err := strconv.ParseUint(fields[i+1], 10, 32)
				if err != nil || uint32(v) != expected {
					return nil, fmt.Errorf("live process credentials differ from role")
				}
				values[i] = uint32(v)
			}
			if key == "Uid:" {
				evidence.RealUID, evidence.EffectiveUID, evidence.SavedUID, evidence.FilesystemUID = values[0], values[1], values[2], values[3]
			} else {
				evidence.RealGID, evidence.EffectiveGID, evidence.SavedGID, evidence.FilesystemGID = values[0], values[1], values[2], values[3]
			}
			continue
		}
		if key == "Groups:" {
			if len(fields) != 1 {
				return nil, fmt.Errorf("supplementary groups must be empty")
			}
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("complete process security flags required")
		}
		if key == "NoNewPrivs:" {
			if fields[1] != "1" {
				return nil, fmt.Errorf("live process no-new-privileges required")
			}
			evidence.NoNewPrivileges = true
			continue
		}
		cap, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil || cap != 0 {
			return nil, fmt.Errorf("live process capability sets including bounding must be empty")
		}
	}
	if len(seen) != 9 {
		return nil, fmt.Errorf("incomplete live process security evidence")
	}
	return evidence, nil
}
func inspectExecuted(ctx context.Context, cfg Config, p *Process, app *os.File, pin *secretrelease.PinnedPeer, request ApprovalRequest) (*secretrelease.ConfinementLaunchEvidenceV2, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snapshot, err := pin.Snapshot()
	if err != nil || snapshot.StartTicks != request.StartTicks || snapshot.CgroupID != request.Process.CgroupID {
		return nil, fmt.Errorf("executed child lifetime changed")
	}
	status, err := readProc(p.PID, "status", 32<<10)
	if err != nil {
		return nil, err
	}
	evidence, err := readLiveStatus(status, cfg.Floor.Floor.Role.UID, cfg.Floor.Floor.Role.GID)
	if err != nil {
		return nil, err
	}
	label, err := readProc(p.PID, "attr/apparmor/current", 512)
	if err != nil || strings.TrimSpace(string(label)) != cfg.Floor.Floor.Profile+" (enforce)" {
		return nil, fmt.Errorf("executed child lacks exact approved enforce profile")
	}
	for name, expected := range map[string]uint64{"pid": cfg.HostNamespaces.PID, "cgroup": cfg.HostNamespaces.Cgroup, "user": cfg.HostNamespaces.User, "mnt": cfg.HostNamespaces.Mount} {
		fd, e := unix.Open("/proc/"+strconv.FormatUint(uint64(p.PID), 10)+"/ns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, e
		}
		var st unix.Stat_t
		var fs unix.Statfs_t
		e = unix.Fstat(fd, &st)
		fe := unix.Fstatfs(fd, &fs)
		unix.Close(fd)
		if e != nil || fe != nil || int64(fs.Type) != unix.NSFS_MAGIC || st.Ino != expected {
			return nil, fmt.Errorf("executed child namespace differs from approved host")
		}
	}
	exe, err := os.Open("/proc/" + strconv.FormatUint(uint64(p.PID), 10) + "/exe")
	if err != nil {
		return nil, err
	}
	defer exe.Close()
	var actual, approved unix.Stat_t
	if unix.Fstat(int(exe.Fd()), &actual) != nil || unix.Fstat(int(app.Fd()), &approved) != nil || actual.Dev != approved.Dev || actual.Ino != approved.Ino || !sameArtifactStamp(actual, approved) {
		return nil, fmt.Errorf("child did not execute pinned approved application")
	}
	raw, err := io.ReadAll(io.LimitReader(exe, artifactLimit+1))
	if err != nil || len(raw) > artifactLimit {
		return nil, fmt.Errorf("bounded executed image read unavailable")
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != cfg.Floor.Floor.AppSHA256 {
		return nil, fmt.Errorf("executed image differs from independent approval")
	}
	evidence.ExeDevice, evidence.ExeInode = uint64(actual.Dev), actual.Ino
	return evidence, nil
}

func measureExecuted(ctx context.Context, cfg Config, p *Process, app *os.File, pin *secretrelease.PinnedPeer, request ApprovalRequest) (*secretrelease.ConfinementLaunchEvidenceV2, error) {
	if _, err := inspectExecuted(ctx, cfg, p, app, pin, request); err != nil {
		return nil, err
	}

	// Arm a fresh post-exec barrier AFTER live image verification. A prior
	// helper syscall cannot satisfy this observation. CPU-only apps without a
	// later syscall remain unqualified and receive no receipt.
	after, err := runtimecontext.BootNS()
	if err != nil {
		return nil, err
	}
	watch, err := cfg.Probe.Arm(ctx, p.PID, after)
	if err != nil {
		return nil, err
	}
	defer watch.Close()
	sample, err := watch.Sample(ctx)
	if err != nil {
		return nil, err
	}
	if err = validateMeasurement(sample, p.PID, cfg.Floor.Floor.Role.UID, cfg.CgroupID, request.Process.StartBootNS, after); err != nil {
		return nil, err
	}
	snapshot, err := pin.Snapshot()
	if err != nil || snapshot.StartTicks != request.StartTicks || snapshot.CgroupID != request.Process.CgroupID {
		return nil, fmt.Errorf("executed child changed during measurement")
	}
	return inspectExecuted(ctx, cfg, p, app, pin, request)
}
func publishReceipt(directory *os.File, ref workloadidentity.ProcessRef, signed secretrelease.SignedConfinementLaunch) error {
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > 32<<10 {
		return fmt.Errorf("bounded signed launch receipt required")
	}
	// Upgrade the retained O_PATH directory object; never reopen its pathname.
	dir, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	name := fmt.Sprintf("%d-%d-%d.json", ref.PID, ref.StartBootNS, ref.CgroupID)
	temp := ".launch-" + signed.Launch.Evidence.SessionNonce
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dir, temp, 0)
	f := os.NewFile(uintptr(fd), "signed launch receipt")
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = unix.Renameat2(dir, temp, dir, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err = unix.Fsync(dir); err != nil {
		// Rename made the receipt visible; fsync failure is an uncertain publication,
		// never a successful launch. Withdraw its name and let Launch kill/join the
		// supervised group. Bytes already read by another process cannot be recalled.
		removeErr := unix.Unlinkat(dir, name, 0)
		flushErr := unix.Fsync(dir)
		return errors.Join(err, removeErr, flushErr)
	}
	return nil
}
