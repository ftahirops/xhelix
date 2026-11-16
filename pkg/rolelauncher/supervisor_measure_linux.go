//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func supervisorTicks(raw []byte, pid uint32) (uint64, error) {
	prefix := strconv.FormatUint(uint64(pid), 10) + " ("
	end := strings.LastIndex(string(raw), ") ")
	if !strings.HasPrefix(string(raw), prefix) || end < 0 {
		return 0, fmt.Errorf("exact supervisor proc lifetime required")
	}
	fields := strings.Fields(string(raw[end+2:]))
	if len(fields) < 20 {
		return 0, fmt.Errorf("supervisor proc lifetime truncated")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return 0, fmt.Errorf("positive supervisor proc birth required")
	}
	return ticks, nil
}
func supervisorRootStatus(raw []byte, watchdog bool) error {
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := fields[0]
		switch key {
		case "Uid:":
		case "NoNewPrivs:", "CapEff:", "CapPrm:", "CapInh:", "CapAmb:", "CapBnd:", "Groups:":
			if !watchdog {
				continue
			}
		default:
			continue
		}
		if seen[key] {
			return fmt.Errorf("ambiguous supervisor status")
		}
		seen[key] = true
		if key == "Uid:" {
			if len(fields) != 5 {
				return fmt.Errorf("supervisor UID record incomplete")
			}
			for _, value := range fields[1:] {
				if value != "0" {
					return fmt.Errorf("supervisor must retain all four root UIDs")
				}
			}
			continue
		}
		if key == "Groups:" {
			if len(fields) != 1 {
				return fmt.Errorf("watchdog supplementary groups must be empty")
			}
			continue
		}
		if len(fields) != 2 {
			return fmt.Errorf("complete watchdog security status required")
		}
		if key == "NoNewPrivs:" {
			if fields[1] != "1" {
				return fmt.Errorf("watchdog no-new-privileges required")
			}
			continue
		}
		value, err := strconv.ParseUint(fields[1], 16, 64)
		expected := uint64(1) << uint(unix.CAP_KILL)
		if key == "CapInh:" || key == "CapAmb:" {
			expected = 0
		}
		if err != nil || value != expected {
			return fmt.Errorf("watchdog must retain only kill capability")
		}
	}
	expected := 1
	if watchdog {
		expected = 8
	}
	if len(seen) != expected {
		return fmt.Errorf("supervisor security status incomplete")
	}
	return nil
}
func supervisorCgroup(pid uint32) (uint64, error) {
	raw, err := readProc(pid, "cgroup", 4096)
	if err != nil {
		return 0, err
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "0::/") || strings.ContainsRune(line, '\n') {
		return 0, fmt.Errorf("supervisor host cgroupv2 identity required")
	}
	relative := strings.TrimPrefix(line, "0::/")
	if relative == "" {
		relative = "."
	}
	root, err := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(root)
	fd, err := unix.Openat2(root, relative, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Ino == 0 {
		return 0, fmt.Errorf("actual supervisor cgroup filesystem required")
	}
	return st.Ino, nil
}
func supervisorNamespaces(cfg Config, pid uint32) error {
	for name, want := range map[string]uint64{"pid": cfg.HostNamespaces.PID, "cgroup": cfg.HostNamespaces.Cgroup, "user": cfg.HostNamespaces.User, "mnt": cfg.HostNamespaces.Mount} {
		fd, err := unix.Open("/proc/"+strconv.FormatUint(uint64(pid), 10)+"/ns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		var fs unix.Statfs_t
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		fsErr := unix.Fstatfs(fd, &fs)
		unix.Close(fd)
		if err != nil || fsErr != nil || int64(fs.Type) != unix.NSFS_MAGIC || st.Ino != want {
			return fmt.Errorf("supervisor host namespace mismatch")
		}
	}
	return nil
}
func measureSupervisor(ctx context.Context, cfg Config, pid uint32, pidfd int, watchdog bool) (workloadidentity.ProcessRef, uint64, error) {
	empty := workloadidentity.ProcessRef{}
	if exited, err := pidfdExited(pidfd); err != nil || exited {
		return empty, 0, fmt.Errorf("live supervisor pidfd required")
	}
	status, err := readProc(pid, "status", 32<<10)
	if err != nil {
		return empty, 0, err
	}
	if err = supervisorRootStatus(status, watchdog); err != nil {
		return empty, 0, err
	}
	if err = supervisorNamespaces(cfg, pid); err != nil {
		return empty, 0, err
	}
	stat, err := readProc(pid, "stat", 16<<10)
	if err != nil {
		return empty, 0, err
	}
	ticks, err := supervisorTicks(stat, pid)
	if err != nil {
		return empty, 0, err
	}
	group, err := supervisorCgroup(pid)
	if err != nil {
		return empty, 0, err
	}
	if group == cfg.CgroupID {
		return empty, 0, fmt.Errorf("supervisor must remain outside application launch group")
	}
	after, err := runtimecontext.BootNS()
	if err != nil {
		return empty, 0, err
	}
	watch, err := cfg.Probe.Arm(ctx, pid, after)
	if err != nil {
		return empty, 0, err
	}
	defer watch.Close()
	sample, err := watch.Sample(ctx)
	if err != nil {
		return empty, 0, err
	}
	if err = validateMeasurement(sample, pid, 0, group, 0, after); err != nil {
		return empty, 0, err
	}
	final, err := readProc(pid, "stat", 16<<10)
	if err != nil {
		return empty, 0, err
	}
	latest, err := supervisorTicks(final, pid)
	if err != nil || latest != ticks {
		return empty, 0, fmt.Errorf("supervisor process lifetime changed")
	}
	if exited, e := pidfdExited(pidfd); e != nil || exited {
		return empty, 0, fmt.Errorf("supervisor exited during kernel measurement")
	}
	return workloadidentity.ProcessRef{PID: pid, StartBootNS: sample.StartBootNS, CgroupID: sample.CgroupID}, ticks, nil
}
func watchdogImage(helper *os.File, pid uint32, expected string) (uint64, uint64, error) {
	actual, err := os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
	if err != nil {
		return 0, 0, err
	}
	defer actual.Close()
	var before, approved unix.Stat_t
	if unix.Fstat(int(actual.Fd()), &before) != nil || unix.Fstat(int(helper.Fd()), &approved) != nil || !sameArtifactStamp(before, approved) {
		return 0, 0, fmt.Errorf("watchdog did not execute exact pinned approved helper")
	}
	raw, err := io.ReadAll(io.LimitReader(actual, artifactLimit+1))
	if err != nil || len(raw) > artifactLimit {
		return 0, 0, fmt.Errorf("bounded watchdog image read required")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expected {
		return 0, 0, fmt.Errorf("watchdog image differs from reviewed helper digest")
	}
	var after unix.Stat_t
	if unix.Fstat(int(actual.Fd()), &after) != nil || !sameArtifactStamp(before, after) {
		return 0, 0, fmt.Errorf("watchdog executable changed during read")
	}
	return uint64(after.Dev), after.Ino, nil
}
