// Package cageworkload is the workload registry of the workload cage
// (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md, piece 1).
//
// A workload is one application the owner wants its own policy for. The
// registry only NAMES things: it grants nothing, cages nothing and is not a
// security boundary. A workload is identified at runtime solely by the kernel
// cgroup path of its cage slice,
//
//	/xhelix.slice/xhelix-<name>.slice/...
//
// never by comm, argv, environment, uid or event tags.
//
// It is unrelated to pkg/workloadidentity (signed workload intent).
package cageworkload

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/xhelix/xhelix/pkg/systemdroot"
)

const (
	// DefaultDir holds one or more *.yaml registry files.
	DefaultDir = "/etc/xhelix/workloads.d"

	// RootSlice is the cgroup subtree reserved for cage slices. It is the
	// value hardening.egressguard.dedicated_cgroup_root must point at
	// (/sys/fs/cgroup + RootSlicePath).
	RootSlice     = "xhelix.slice"
	RootSlicePath = "/" + RootSlice

	KindSystemd  = "systemd"
	KindLauncher = "launcher"
	// KindContainer is a Docker/Podman container created under the cage slice
	// (container.go). User is the numeric non-root uid:gid it runs as.
	KindContainer = "container"

	// MaxWorkloads bounds the registry; MaxFiles and MaxFileBytes bound what
	// Load will read.
	MaxWorkloads = 256
	MaxFiles     = 512
	MaxFileBytes = 64 << 10
	maxNameBytes = 48
	// systemd refuses unit names longer than 255 bytes.
	maxUnitBytes = 255
	// maxDirEntries bounds the directory listing itself.
	maxDirEntries = 4096
	lockFileName  = ".lock"
)

// Names may not contain '-': systemd nests slices on dashes, so
// xhelix-a-b.slice would live INSIDE xhelix-a.slice and a policy on workload
// "a" would silently cage workload "a-b" as well.
var (
	namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,47}$`)
	userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	// A service unit name systemd accepts, minus two legal forms this registry
	// deliberately refuses: backslash escapes (the name is shown to the owner
	// inside shell commands) and a leading '-' or '@'.
	unitPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@-]*\.service$`)
)

// Workload is one registered application.
type Workload struct {
	Name string `yaml:"name" json:"name"`
	Kind string `yaml:"kind" json:"kind"`
	// Unit is the systemd service the workload runs as (kind: systemd).
	// Instance units are allowed and are NOT collapsed to their template.
	Unit string `yaml:"unit,omitempty" json:"unit,omitempty"`
	// User is the non-root account the launcher runs the workload as
	// (kind: launcher).
	User string `yaml:"user,omitempty" json:"user,omitempty"`
	// UnixAllow lists the unix sockets the workload may connect to without a
	// report (its own stack's database or FastCGI socket): absolute clean
	// paths, or abstract names written "@name". Anything else a caged
	// workload connects to raises workload_unix_connect_unlisted, because a
	// local service is not covered by the egress cage. Detection only: the
	// kernel does not refuse the connect. Sockets that hand out host
	// authority (docker, containerd, the system bus) alert regardless.
	UnixAllow []string `yaml:"unix_allow,omitempty" json:"unix_allow,omitempty"`
}

// MaxUnixAllow bounds a workload's unix_allow list.
const MaxUnixAllow = 64

// maxUnixPath is sizeof(sockaddr_un.sun_path): the longest name the kernel
// sensor reports.
const maxUnixPath = 108

func validateUnixAllow(name string, list []string) error {
	if len(list) > MaxUnixAllow {
		return fmt.Errorf("workload %q: unix_allow has %d entries, limit is %d", name, len(list), MaxUnixAllow)
	}
	seen := map[string]bool{}
	for _, p := range list {
		if p == "" || len(p) > maxUnixPath {
			return fmt.Errorf("workload %q: unix_allow entry %q: need 1-%d bytes", name, p, maxUnixPath)
		}
		for _, c := range []byte(p) {
			if c < 0x20 || c == 0x7f {
				return fmt.Errorf("workload %q: unix_allow entry %q holds a control character", name, p)
			}
		}
		if strings.HasPrefix(p, "@") {
			if len(p) < 2 {
				return fmt.Errorf("workload %q: unix_allow entry %q: an abstract name needs characters after '@'", name, p)
			}
		} else if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
			return fmt.Errorf("workload %q: unix_allow entry %q: want an absolute clean path (no '..', no '//') or @abstract-name", name, p)
		}
		if seen[p] {
			return fmt.Errorf("workload %q: unix_allow entry %q is listed twice", name, p)
		}
		seen[p] = true
	}
	return nil
}

// UnixAllowed reports whether the workload's unix_allow list names this socket
// (a /var/run path is compared as /run). False for an unknown workload.
func (r *Registry) UnixAllowed(workload, sock string) bool {
	w, ok := r.byName[workload]
	if !ok {
		return false
	}
	sock = foldVarRun(sock)
	for _, p := range w.UnixAllow {
		if foldVarRun(p) == sock {
			return true
		}
	}
	return false
}

func foldVarRun(p string) string {
	if strings.HasPrefix(p, "/var/run/") {
		return "/run/" + strings.TrimPrefix(p, "/var/run/")
	}
	return p
}

type file struct {
	Workloads []Workload `yaml:"workloads"`
}

// Validate checks one workload definition in isolation.
func (w Workload) Validate() error {
	if !namePattern.MatchString(w.Name) {
		return fmt.Errorf("workload name %q: need 1-%d chars of [a-z0-9_], starting with a letter or digit (no '-': systemd nests slices on dashes)", w.Name, maxNameBytes)
	}
	if err := validateUnixAllow(w.Name, w.UnixAllow); err != nil {
		return err
	}
	switch w.Kind {
	case KindSystemd:
		if w.User != "" {
			return fmt.Errorf("workload %q: 'user' is only for kind %q (a systemd unit sets its own User=)", w.Name, KindLauncher)
		}
		if len(w.Unit) > maxUnitBytes || !unitPattern.MatchString(w.Unit) || !systemdroot.IsServiceUnit(w.Unit) {
			return fmt.Errorf("workload %q: unit %q is not a valid service unit name", w.Name, w.Unit)
		}
		// A template (name@.service) is not one application: a drop-in on it
		// applies to EVERY instance, which would put them all in one slice
		// with one learning key and one policy.
		if strings.Contains(w.Unit, "@.service") {
			return fmt.Errorf("workload %q: %q is a template; register each instance (name@instance.service) as its own workload", w.Name, w.Unit)
		}
		if w.Unit == "xhelix.service" {
			return fmt.Errorf("workload %q: the xhelix daemon cannot be a caged workload", w.Name)
		}
	case KindLauncher:
		if w.Unit != "" {
			return fmt.Errorf("workload %q: 'unit' is only for kind %q", w.Name, KindSystemd)
		}
		if !userPattern.MatchString(w.User) {
			return fmt.Errorf("workload %q: user %q is not a valid account name", w.Name, w.User)
		}
		if w.User == "root" {
			return fmt.Errorf("workload %q: a launcher workload must not run as root (root can leave its cage)", w.Name)
		}
	case KindContainer:
		if w.Unit != "" {
			return fmt.Errorf("workload %q: 'unit' is only for kind %q", w.Name, KindSystemd)
		}
		return validateContainerUser(w.Name, w.User)
	default:
		return fmt.Errorf("workload %q: kind %q must be %q, %q or %q", w.Name, w.Kind, KindSystemd, KindLauncher, KindContainer)
	}
	return nil
}

// SliceUnit is the workload's cage slice unit name.
func (w Workload) SliceUnit() string { return SliceUnit(w.Name) }

// SlicePath is the workload's cage slice as a kernel cgroup path.
func (w Workload) SlicePath() string { return SlicePath(w.Name) }

// LearningKey is the identity the learning brain files this workload under.
func (w Workload) LearningKey() string { return "workload:" + w.Name }

func SliceUnit(name string) string { return "xhelix-" + name + ".slice" }
func SlicePath(name string) string { return RootSlicePath + "/" + SliceUnit(name) }

// Registry is an immutable, validated set of workloads.
type Registry struct {
	byName map[string]Workload
	byUnit map[string]string
	order  []string
}

// New validates a set of workloads as a whole (unique names, unique units).
func New(list []Workload) (*Registry, error) {
	if len(list) > MaxWorkloads {
		return nil, fmt.Errorf("registry holds %d workloads, limit is %d", len(list), MaxWorkloads)
	}
	r := &Registry{byName: make(map[string]Workload, len(list)), byUnit: make(map[string]string)}
	for _, w := range list {
		if err := w.Validate(); err != nil {
			return nil, err
		}
		if _, dup := r.byName[w.Name]; dup {
			return nil, fmt.Errorf("workload %q is defined more than once", w.Name)
		}
		if w.Unit != "" {
			if other, dup := r.byUnit[w.Unit]; dup {
				return nil, fmt.Errorf("unit %q belongs to both workload %q and %q", w.Unit, other, w.Name)
			}
			r.byUnit[w.Unit] = w.Name
		}
		r.byName[w.Name] = w
		r.order = append(r.order, w.Name)
	}
	sort.Strings(r.order)
	return r, nil
}

// Len is the number of registered workloads.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.order)
}

// All returns the workloads sorted by name.
func (r *Registry) All() []Workload {
	if r == nil {
		return nil
	}
	out := make([]Workload, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.byName[n])
	}
	return out
}

func (r *Registry) ByName(name string) (Workload, bool) {
	if r == nil {
		return Workload{}, false
	}
	w, ok := r.byName[name]
	return w, ok
}

func (r *Registry) ByUnit(unit string) (Workload, bool) {
	if r == nil {
		return Workload{}, false
	}
	name, ok := r.byUnit[unit]
	if !ok {
		return Workload{}, false
	}
	return r.byName[name], true
}

// ResolveCgroup maps a kernel cgroup path to the registered workload whose
// cage slice contains it. The path must be exactly the slice or below it:
//
//	/xhelix.slice/xhelix-<name>.slice[/...]
//
// Anything else (a different root, an unregistered name, a malformed or
// non-canonical path) resolves to nothing.
func (r *Registry) ResolveCgroup(path string) (Workload, bool) {
	if r == nil || len(path) > 4096 || !strings.HasPrefix(path, RootSlicePath+"/") {
		return Workload{}, false
	}
	if strings.ContainsAny(path, "\x00\r\n") || filepath.Clean(path) != path {
		return Workload{}, false
	}
	rest := path[len(RootSlicePath)+1:]
	seg := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		seg = rest[:i]
	}
	if !strings.HasPrefix(seg, "xhelix-") || !strings.HasSuffix(seg, ".slice") {
		return Workload{}, false
	}
	name := seg[len("xhelix-") : len(seg)-len(".slice")]
	w, ok := r.byName[name]
	return w, ok
}

// StrayUnit reports whether a kernel cgroup path is a registered systemd
// workload's unit running OUTSIDE its cage slice, under /system.slice (its
// drop-in was removed, or it was never enrolled). Such a process is neither
// learned nor judged as the workload, so a shadow soak for that workload must
// not count the time as observed.
func (r *Registry) StrayUnit(path string) (Workload, bool) {
	const system = "/system.slice/"
	if r == nil || len(r.byUnit) == 0 || len(path) > 4096 || !strings.HasPrefix(path, system) {
		return Workload{}, false
	}
	for _, seg := range strings.Split(path[len(system):], "/") {
		if seg == "" {
			return Workload{}, false
		}
		if strings.HasSuffix(seg, ".slice") {
			continue
		}
		return r.ByUnit(seg) // the first non-slice segment is the unit
	}
	return Workload{}, false
}

// Load reads every *.yaml file in dir. A missing directory is an empty
// registry, not an error. The directory and every file must be owned by root
// (or by the calling user) and not writable by group or others; symlinks are
// not followed; unknown fields are rejected. A regular file with a .yml or
// differently-cased extension is an error, not silently ignored: a workload
// the owner believes is registered must never be quietly absent.
func Load(dir string) (*Registry, error) {
	list, err := loadDir(dir)
	if err != nil {
		return nil, err
	}
	return New(list)
}

func openDir(dir string) (*os.File, error) {
	dir = filepath.Clean(dir)
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err == nil {
		err = checkTrusted(dir, info, true)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func loadDir(dir string) ([]Workload, error) {
	d, err := openDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("workload registry %s: %w", dir, err)
	}
	defer d.Close()
	names, err := d.Readdirnames(maxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("list workload registry %s: %w", dir, err)
	}
	if len(names) > maxDirEntries {
		return nil, fmt.Errorf("workload registry %s has more than %d entries", dir, maxDirEntries)
	}
	sort.Strings(names)
	var all []Workload
	files := 0
	for _, name := range names {
		if strings.HasPrefix(name, ".") {
			continue // lock file, in-progress temp files
		}
		lower := strings.ToLower(name)
		if !strings.HasSuffix(name, ".yaml") {
			if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
				return nil, fmt.Errorf("workload registry %s: %s would be ignored; registry files must end in .yaml", dir, name)
			}
			continue
		}
		path := filepath.Join(filepath.Clean(dir), name)
		if info, err := os.Lstat(path); err == nil && info.IsDir() {
			continue
		}
		if files++; files > MaxFiles {
			return nil, fmt.Errorf("workload registry %s has more than %d files", dir, MaxFiles)
		}
		list, err := loadFile(path)
		if err != nil {
			return nil, err
		}
		all = append(all, list...)
	}
	return all, nil
}

func loadFile(path string) ([]Workload, error) {
	// O_NONBLOCK: a FIFO swapped in for the file must not hang the daemon.
	// Trust is checked on the OPEN file, not on the path.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s (symlinks are not followed): %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if err := checkTrusted(path, info, false); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, MaxFileBytes)
	}
	var doc file
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("parse %s: more than one YAML document", path)
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, w := range doc.Workloads {
		if err := w.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return doc.Workloads, nil
}

// checkTrusted refuses a registry object another local user could have written.
func checkTrusted(path string, info os.FileInfo, wantDir bool) error {
	if wantDir && !info.IsDir() {
		return fmt.Errorf("%s: not a directory", path)
	}
	if !wantDir && !info.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by group or others (mode %04o)", path, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: owner unavailable", path)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s: owned by uid %d, want root", path, st.Uid)
	}
	return nil
}

// lockDir serialises Add and Remove across processes. Without it two
// concurrent Adds could each pass validation and together leave a registry
// that no longer loads (one unit in two workloads).
func lockDir(dir string) (unlock func(), err error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFileName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock workload registry %s: %w", dir, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock workload registry %s: %w", dir, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Add writes one workload to dir/<name>.yaml after checking it against the
// whole current registry, under the registry lock. It never overwrites an
// existing file, and the file appears complete or not at all.
func Add(dir string, w Workload) error {
	if err := w.Validate(); err != nil {
		return err
	}
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := Load(dir)
	if err != nil {
		return err
	}
	if _, err := New(append(cur.All(), w)); err != nil {
		return err
	}
	data, err := yaml.Marshal(file{Workloads: []Workload{w}})
	if err != nil {
		return err
	}
	final := filepath.Join(dir, w.Name+".yaml")
	tmp := filepath.Join(dir, "."+w.Name+".yaml.tmp") // dot-files are skipped by Load
	_ = os.Remove(tmp)                                // a leftover from a crashed Add; we hold the lock
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	// Link fails if final exists: publish without ever overwriting.
	if err := os.Link(tmp, final); err != nil {
		return fmt.Errorf("create %s: %w", final, err)
	}
	return syncDir(dir)
}

// Remove deletes the workload's own file dir/<name>.yaml. A workload defined
// inside a hand-written multi-workload file is not edited: the owner removes
// it there.
func Remove(dir, name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("invalid workload name %q", name)
	}
	dir = filepath.Clean(dir)
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("workload %q is not registered", name)
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := Load(dir)
	if err != nil {
		return err
	}
	if _, ok := cur.ByName(name); !ok {
		return fmt.Errorf("workload %q is not registered", name)
	}
	path := filepath.Join(dir, name+".yaml")
	list, err := loadFile(path)
	if err != nil {
		return fmt.Errorf("workload %q is not in its own file %s (edit the file that defines it): %w", name, path, err)
	}
	if len(list) != 1 || list[0].Name != name {
		return fmt.Errorf("%s does not define exactly workload %q; edit it by hand", path, name)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDir(dir)
}
