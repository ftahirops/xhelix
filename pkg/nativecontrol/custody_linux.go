//go:build linux

package nativecontrol

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const stateName = "native-authority.json"
const markerName = ".native-authority.initialized"
const lockName = ".native-authority.lock"
const sessionName = ".native-authority.session"

type fileCustody struct {
	dir, lock                       int
	path, target                    string
	dirStamp, lockStamp, stateStamp unix.Stat_t
	initialized                     bool
	session                         bool
	sessionStamp                    unix.Stat_t
}

func directory(path string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 || path == "/" {
		return -1, st, fmt.Errorf("absolute clean private authority directory required")
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if err != nil {
			return -1, st, err
		}
		fd = next
	}
	err = unix.Fstat(fd, &st)
	if err == nil && (st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0) {
		err = fmt.Errorf("authority directory must be private and daemon owned")
	}
	if err != nil {
		unix.Close(fd)
		return -1, st, err
	}
	return fd, st, nil
}
func checkFile(fd int, max int64) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0600 || st.Mode&07000 != 0 || st.Nlink != 1 || st.Size < 0 || st.Size > max) {
		err = fmt.Errorf("unsafe native authority file")
	}
	return st, err
}

func readPrivateArtifact(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("absolute clean artifact path required")
	}
	dir, _, err := directory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if _, err = checkFile(fd, max); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return readBounded(fd, max)
}
func (f *fileCustody) openFile(name string) (int, unix.Stat_t, error) {
	fd, err := unix.Openat(f.dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	max := int64(maxStateBytes)
	if name != stateName {
		max = 4096
	}
	st, err := checkFile(fd, max)
	if err != nil {
		unix.Close(fd)
		return -1, st, err
	}
	return fd, st, nil
}
func openCustody(path, target string) (custody, error) { return openFileCustody(path, target, true) }
func openSessionCustody(path, target string) (sessionCustody, error) {
	return openFileCustody(path, target, false)
}
func openFileCustody(path, target string, create bool) (*fileCustody, error) {
	dir, st, err := directory(path)
	if err != nil {
		return nil, err
	}
	f := &fileCustody{dir: dir, lock: -1, path: path, target: target, dirStamp: st}
	flags := unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if create {
		flags |= unix.O_CREAT
	}
	f.lock, err = unix.Openat(dir, lockName, flags, 0600)
	if err == nil {
		f.lockStamp, err = checkFile(f.lock, 4096)
	}
	if err == nil {
		err = unix.Flock(f.lock, unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		_ = f.close(false)
		return nil, fmt.Errorf("native authority writer unavailable: %w", err)
	}
	return f, nil
}
func readBounded(fd int, max int64) ([]byte, error) {
	file := os.NewFile(uintptr(fd), "native-authority")
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, max+1))
	if err == nil && int64(len(raw)) > max {
		err = fmt.Errorf("native authority file too large")
	}
	return raw, err
}
func (f *fileCustody) read() ([]byte, error)         { return f.readState(true) }
func (f *fileCustody) readExisting() ([]byte, error) { return f.readState(false) }
func (f *fileCustody) readState(initialize bool) ([]byte, error) {
	mfd, _, merr := f.openFile(markerName)
	sfd, st, serr := f.openFile(stateName)
	if merr == nil {
		marker, err := readBounded(mfd, 4096)
		if err != nil || string(marker) != "xhelix.native-control.v1\n"+f.target+"\n" {
			if serr == nil {
				unix.Close(sfd)
			}
			return nil, fmt.Errorf("invalid native authority initialization marker")
		}
	}
	if initialize && errors.Is(merr, unix.ENOENT) && errors.Is(serr, unix.ENOENT) {
		// Marker precedes state. A crash between them becomes a startup error.
		if err := f.atomicWrite(markerName, []byte("xhelix.native-control.v1\n"+f.target+"\n"), false); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if merr != nil || serr != nil {
		if serr == nil {
			unix.Close(sfd)
		}
		return nil, fmt.Errorf("native authority marker/state missing or unsafe")
	}
	f.stateStamp = st
	f.initialized = true
	return readBounded(sfd, maxStateBytes)
}
func sameFile(a, b unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }
func sameStamp(a, b unix.Stat_t) bool {
	return sameFile(a, b) && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim && a.Mode == b.Mode && a.Uid == b.Uid && a.Nlink == b.Nlink
}
func (f *fileCustody) start(session Session) error {
	raw, err := json.Marshal(session)
	if err != nil {
		return err
	}
	if err := f.atomicWrite(sessionName, raw, false); err != nil {
		return fmt.Errorf("native authority session unavailable; unclean sessions require explicit recovery: %w", err)
	}
	fd, st, err := f.openFile(sessionName)
	if err != nil {
		return err
	}
	unix.Close(fd)
	f.session = true
	f.sessionStamp = st
	return nil
}

func (f *fileCustody) inspectSession() (*Session, string, error) {
	fd, st, err := f.openFile(sessionName)
	if errors.Is(err, unix.ENOENT) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	raw, err := readBounded(fd, 4096)
	if err != nil {
		return nil, "", err
	}
	var session Session
	if string(raw) == "xhelix.native-control.active.v1\n"+f.target+"\n" {
		session = Session{Target: f.target}
	} else {
		if err = decodeOne(raw, &session); err != nil {
			return nil, "", err
		}
		if session.Version != 1 || session.Target != f.target || !bootID(session.BootID) || !hexString(session.Nonce, 32) || !hexString(session.StartingHash, 64) || session.StartedAt.IsZero() {
			return nil, "", fmt.Errorf("invalid native authority session identity")
		}
		canonical, err := json.Marshal(session)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, "", fmt.Errorf("noncanonical native authority session")
		}
	}
	f.session = true
	f.sessionStamp = st
	return &session, sessionHash(raw), nil
}

func (f *fileCustody) clearSession(expected string) error {
	if err := f.check(); err != nil {
		return err
	}
	session, hash, err := f.inspectSession()
	if err != nil {
		return err
	}
	if session == nil || hash != expected {
		return fmt.Errorf("native authority session changed before recovery completion")
	}
	if err = unix.Unlinkat(f.dir, sessionName, 0); err != nil {
		return err
	}
	f.session = false
	return unix.Fsync(f.dir)
}
func (f *fileCustody) check() error {
	fd, st, err := directory(f.path)
	if err != nil {
		return err
	}
	unix.Close(fd)
	if !sameFile(st, f.dirStamp) {
		return fmt.Errorf("native authority directory replaced")
	}
	fd, st, err = f.openFile(lockName)
	if err != nil {
		return err
	}
	unix.Close(fd)
	if !sameFile(st, f.lockStamp) {
		return fmt.Errorf("native authority lock replaced")
	}
	if f.session {
		fd, st, err = f.openFile(sessionName)
		if err != nil {
			return err
		}
		unix.Close(fd)
		if !sameStamp(st, f.sessionStamp) {
			return fmt.Errorf("native authority session replaced or modified")
		}
	}
	fd, _, err = f.openFile(markerName)
	if err != nil {
		return err
	}
	marker, err := readBounded(fd, 4096)
	if err != nil || string(marker) != "xhelix.native-control.v1\n"+f.target+"\n" {
		return fmt.Errorf("native authority marker changed")
	}
	fd, st, err = f.openFile(stateName)
	if err != nil {
		return err
	}
	unix.Close(fd)
	if !f.initialized || !sameStamp(st, f.stateStamp) {
		return fmt.Errorf("native authority state replaced or modified")
	}
	return nil
}
func (f *fileCustody) atomicWrite(name string, raw []byte, replace bool) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := ".native-authority.tmp-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(f.dir, temp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(f.dir, temp, 0)
	file := os.NewFile(uintptr(fd), "native-authority-write")
	_, err = file.Write(raw)
	if err == nil {
		err = file.Sync()
	}
	cerr := file.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if replace {
		err = unix.Renameat(f.dir, temp, f.dir, name)
	} else {
		err = unix.Renameat2(f.dir, temp, f.dir, name, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return err
	}
	return unix.Fsync(f.dir)
}
func (f *fileCustody) write(raw []byte) error {
	if len(raw) > maxStateBytes {
		return fmt.Errorf("native authority file capacity exceeded")
	}
	if f.initialized {
		if err := f.check(); err != nil {
			return err
		}
	}
	if err := f.atomicWrite(stateName, raw, f.initialized); err != nil {
		return err
	}
	fd, st, err := f.openFile(stateName)
	if err != nil {
		return err
	}
	unix.Close(fd)
	f.stateStamp = st
	f.initialized = true
	return nil
}
func (f *fileCustody) close(clean bool) error {
	var err error
	if clean && f.session {
		err = f.check()
		if err == nil {
			err = unix.Unlinkat(f.dir, sessionName, 0)
		}
		if err == nil {
			err = unix.Fsync(f.dir)
		}
		f.session = false
	}
	if f.lock >= 0 {
		e := unix.Close(f.lock)
		if err == nil {
			err = e
		}
		f.lock = -1
	}
	if f.dir >= 0 {
		e := unix.Close(f.dir)
		if err == nil {
			err = e
		}
		f.dir = -1
	}
	return err
}
