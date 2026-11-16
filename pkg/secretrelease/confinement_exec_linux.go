//go:build linux

package secretrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const maxConfinementExecutableBytes = 64 << 20

// Only the fixed proc executable magic-link is followed, with a live pidfd and
// exact birth checks retained by withPeer. Hashes are compared to independent
// signed floors; observing a new file can never authorize its hash.
func verifyConfinementV2Executable(ctx context.Context, proc int, pid uint32, e *ConfinementLaunchEvidenceV2) error {
	if e == nil {
		return fmt.Errorf("measured exec evidence required")
	}
	path := strconv.FormatUint(uint64(pid), 10) + "/exe"
	fd, err := unix.Openat(proc, path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&0022 != 0 || before.Mode&07000 != 0 || before.Nlink != 1 || before.Size <= 4 || before.Size > maxConfinementExecutableBytes || before.Dev != e.ExeDevice || before.Ino != e.ExeInode {
		return fmt.Errorf("approved immutable executed ELF identity required")
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	total := 0
	first := true
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			if first {
				if n < 4 || string(buf[:4]) != "\x7fELF" {
					return fmt.Errorf("native pinned ELF executable required")
				}
				first = false
			}
			total += n
			if total > maxConfinementExecutableBytes {
				return fmt.Errorf("executed ELF exceeds budget")
			}
			h.Write(buf[:n])
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if unix.Fstat(fd, &after) != nil || !sameBootstrapStamp(before, after) || hex.EncodeToString(h.Sum(nil)) != e.AppSHA256 {
		return fmt.Errorf("executed ELF differs from approved measured image")
	}
	return nil
}
func verifyConfinementV2Credentials(raw []byte, e *ConfinementLaunchEvidenceV2) error {
	if e == nil {
		return fmt.Errorf("measured credentials required")
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		switch name {
		case "Uid:", "Gid:", "NoNewPrivs:", "CapEff:", "CapPrm:", "CapInh:", "CapAmb:", "CapBnd:", "Groups:":
		default:
			continue
		}
		if seen[name] {
			return fmt.Errorf("ambiguous measured credentials")
		}
		seen[name] = true
		switch name {
		case "Uid:", "Gid:":
			want := [4]uint32{e.RealUID, e.EffectiveUID, e.SavedUID, e.FilesystemUID}
			if name == "Gid:" {
				want = [4]uint32{e.RealGID, e.EffectiveGID, e.SavedGID, e.FilesystemGID}
			}
			if len(fields) != 5 {
				return fmt.Errorf("incomplete measured identity")
			}
			for i, v := range fields[1:] {
				n, err := strconv.ParseUint(v, 10, 32)
				if err != nil || uint32(n) != want[i] {
					return fmt.Errorf("live exec credentials differ from launcher receipt")
				}
			}
		case "Groups:":
			if len(fields) != 1 {
				return fmt.Errorf("supplementary groups must be cleared before measured exec")
			}
		case "NoNewPrivs:":
			if len(fields) != 2 || fields[1] != "1" || !e.NoNewPrivileges {
				return fmt.Errorf("measured no-new-privileges required")
			}
		default:
			if len(fields) != 2 {
				return fmt.Errorf("incomplete measured capabilities")
			}
			n, err := strconv.ParseUint(fields[1], 16, 64)
			if err != nil || n != 0 {
				return fmt.Errorf("all measured capabilities including bounding set must be empty")
			}
		}
	}
	if len(seen) != 9 {
		return fmt.Errorf("complete measured exec credentials required")
	}
	return nil
}
