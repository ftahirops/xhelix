//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const artifactLimit = 64 << 20

func cleanPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && len(path) <= 4096 && !strings.ContainsAny(path, "\x00\r\n")
}
func checkedDirectory(path string, private bool) (*os.File, error) {
	if !cleanPath(path) {
		return nil, fmt.Errorf("explicit absolute protected launcher directory required")
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.File, error) { unix.Close(fd); return nil, err }
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i := 0; i <= len(parts); i++ {
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			return fail(err)
		}
		leaf := i == len(parts)
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 && !(st.Mode&unix.S_ISVTX != 0 && !leaf) || st.Mode&07000&^uint32(unix.S_ISVTX) != 0 || leaf && st.Mode&07000 != 0 || leaf && private && st.Mode&0077 != 0 {
			return fail(fmt.Errorf("root-protected launcher directory custody required"))
		}
		if leaf {
			return os.NewFile(uintptr(fd), path), nil
		}
		next, e := unix.Openat(fd, parts[i], unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return fail(e)
		}
		unix.Close(fd)
		fd = next
	}
	return fail(fmt.Errorf("invalid launcher traversal"))
}
func checkedArtifact(path string, max int, private bool) (*os.File, []byte, error) {
	if !cleanPath(path) || max < 1 || max > artifactLimit {
		return nil, nil, fmt.Errorf("bounded protected launcher artifact required")
	}
	parent, err := checkedDirectory(filepath.Dir(path), false)
	if err != nil {
		return nil, nil, err
	}
	defer parent.Close()
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(path), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if err = unix.Fstat(fd, &before); err != nil {
		return nil, nil, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&0022 != 0 || before.Mode&07000 != 0 || before.Nlink != 1 || before.Size < 0 || before.Size > int64(max) || private && before.Mode&0077 != 0 {
		return nil, nil, fmt.Errorf("unsafe root-owned launcher artifact")
	}
	proc, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, nil, fmt.Errorf("launcher requires real procfs descriptor reopen")
	}
	readable, err := unix.Openat(proc, strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(readable), path)
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(raw) > max {
		f.Close()
		return nil, nil, fmt.Errorf("launcher artifact read budget exceeded")
	}
	var after unix.Stat_t
	if unix.Fstat(readable, &after) != nil || !sameArtifactStamp(before, after) {
		f.Close()
		return nil, nil, fmt.Errorf("launcher artifact changed during read")
	}
	return f, raw, nil
}
func sameArtifactStamp(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
func checkStaticImage(f *os.File, raw []byte, expected string) error {
	if len(expected) != 64 || strings.ToLower(expected) != expected {
		return fmt.Errorf("independent executable digest required")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expected {
		return fmt.Errorf("approved executable digest mismatch")
	}
	st, err := f.Stat()
	if err != nil || st.Mode()&0111 == 0 {
		return fmt.Errorf("approved executable mode required")
	}
	image, err := elf.NewFile(f)
	if err != nil {
		return fmt.Errorf("approved static ELF required")
	}
	if image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN {
		return fmt.Errorf("unsupported executable type")
	}
	machines := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
	if image.Class != elf.ELFCLASS64 || machines[runtime.GOARCH] == elf.EM_NONE || image.Machine != machines[runtime.GOARCH] {
		return fmt.Errorf("unsupported native executable architecture")
	}
	executableEntry := false
	for _, p := range image.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			if p.Flags&elf.PF_W != 0 {
				return fmt.Errorf("writable executable segment unsupported")
			}
			if image.Entry >= p.Vaddr && image.Entry-p.Vaddr < p.Memsz {
				executableEntry = true
			}
		}
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("dynamic interpreter is outside launcher support")
		}
	}
	if !executableEntry {
		return fmt.Errorf("native executable entry required")
	}
	_, err = f.Seek(0, 0)
	return err
}
func loadLauncherKey(path string, public ed25519.PublicKey) (ed25519.PrivateKey, error) {
	f, raw, err := checkedArtifact(path, 1024, true)
	if err != nil {
		return nil, err
	}
	f.Close()
	defer clear(raw)
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != ed25519.PrivateKeySize {
		clear(key)
		return nil, fmt.Errorf("existing base64 64-byte launcher private key required")
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	if len(public) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(key, derived) != 1 || subtle.ConstantTimeCompare(key[ed25519.SeedSize:], public) != 1 {
		clear(key)
		return nil, fmt.Errorf("launcher key does not match independently provisioned authority")
	}
	return ed25519.PrivateKey(key), nil
}
