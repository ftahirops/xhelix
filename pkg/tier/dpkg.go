package tier

import (
	"bufio"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// DpkgOwnership answers "is this executable owned by an installed Debian
// package, and is the file the profile's digest?" for the SAFE precondition
// "binary package-owned". A path is owned only when:
//
//  1. an installed package's .list names it (or its /usr-merge alias),
//  2. that package's .md5sums entry matches the file's current MD5, and
//  3. the file's current SHA-256 equals the profile digest (so a replaced
//     binary at a package path is never "owned").
//
// Anything else is No (not listed / md5 mismatch) or Unknown (no dpkg
// database, unreadable file, digest differs — e.g. upgraded since). Results
// are cached per (path, digest) and invalidated when /var/lib/dpkg/status
// changes. Non-Debian hosts get Unknown for everything (never SAFE).
type DpkgOwnership struct {
	InfoDir    string // default /var/lib/dpkg/info
	StatusFile string // default /var/lib/dpkg/status

	mu       sync.Mutex
	statusMt time.Time
	owner    map[string]string // path -> package ("" = not listed)
	cache    map[string]ownResult
}

type ownResult struct {
	t      Tri
	detail string
}

const maxOwnershipCache = 4096

func (d *DpkgOwnership) dirs() (string, string) {
	info, status := d.InfoDir, d.StatusFile
	if info == "" {
		info = "/var/lib/dpkg/info"
	}
	if status == "" {
		status = filepath.Join(filepath.Dir(info), "status")
	}
	return info, status
}

func usrMergeAliases(p string) []string {
	out := []string{p}
	for _, pre := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, "/usr"+pre) {
			out = append(out, strings.TrimPrefix(p, "/usr"))
		} else if strings.HasPrefix(p, pre) {
			out = append(out, "/usr"+p)
		}
	}
	return out
}

// refreshLocked drops caches when the dpkg status file changed.
func (d *DpkgOwnership) refreshLocked() bool {
	info, status := d.dirs()
	st, err := os.Stat(status)
	if fi, ierr := os.Stat(info); err != nil || ierr != nil || !fi.IsDir() {
		d.owner, d.cache = nil, nil
		return false
	}
	if !st.ModTime().Equal(d.statusMt) || d.owner == nil {
		d.statusMt = st.ModTime()
		d.owner = map[string]string{}
		d.cache = map[string]ownResult{}
	}
	return true
}

// Prefetch resolves the owning package of every uncached path with one
// pass over the .list files.
func (d *DpkgOwnership) Prefetch(paths []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.refreshLocked() {
		return
	}
	want := map[string]string{} // alias -> requested path
	for _, p := range paths {
		if _, ok := d.owner[p]; ok || p == "" || len(d.owner) >= maxOwnershipCache {
			continue
		}
		for _, a := range usrMergeAliases(p) {
			want[a] = p
		}
		d.owner[p] = ""
	}
	if len(want) == 0 {
		return
	}
	info, _ := d.dirs()
	entries, err := os.ReadDir(info)
	if err != nil {
		for p := range want {
			delete(d.owner, want[p]) // unresolved, not "unowned"
		}
		return
	}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".list") {
			continue
		}
		f, err := os.Open(filepath.Join(info, n))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if p, ok := want[sc.Text()]; ok && d.owner[p] == "" {
				d.owner[p] = strings.TrimSuffix(n, ".list") + "\x00" + sc.Text()
			}
		}
		f.Close()
	}
}

// Owned implements the ownership oracle.
func (d *DpkgOwnership) Owned(path, sha string) (Tri, string) {
	if path == "" {
		return Unknown, "no verified executable path"
	}
	d.mu.Lock()
	if !d.refreshLocked() {
		d.mu.Unlock()
		return Unknown, "dpkg database unavailable"
	}
	if r, ok := d.cache[path+"\x00"+sha]; ok {
		d.mu.Unlock()
		return r.t, r.detail
	}
	_, known := d.owner[path]
	d.mu.Unlock()
	if !known {
		d.Prefetch([]string{path})
	}
	d.mu.Lock()
	entry, resolved := d.owner[path]
	d.mu.Unlock()
	if !resolved {
		return Unknown, "dpkg database unreadable"
	}
	r := d.check(path, sha, entry)
	d.mu.Lock()
	if d.cache != nil && len(d.cache) < maxOwnershipCache {
		d.cache[path+"\x00"+sha] = r
	}
	d.mu.Unlock()
	return r.t, r.detail
}

func (d *DpkgOwnership) check(path, sha, entry string) ownResult {
	if entry == "" {
		return ownResult{No, "not listed by any installed dpkg package"}
	}
	pkg, listed, _ := strings.Cut(entry, "\x00")
	info, _ := d.dirs()
	want := ""
	if f, err := os.Open(filepath.Join(info, pkg+".md5sums")); err == nil {
		sc := bufio.NewScanner(f)
		rel := strings.TrimPrefix(listed, "/")
		for sc.Scan() {
			if fields := strings.Fields(sc.Text()); len(fields) == 2 && fields[1] == rel {
				want = fields[0]
				break
			}
		}
		f.Close()
	}
	if want == "" {
		return ownResult{Unknown, "dpkg:" + pkg + " has no md5sums entry"}
	}
	f, err := os.Open(path)
	if err != nil {
		return ownResult{Unknown, "file unreadable"}
	}
	defer f.Close()
	m, s := md5.New(), sha256.New()
	if _, err := io.Copy(io.MultiWriter(m, s), io.LimitReader(f, 1<<30)); err != nil {
		return ownResult{Unknown, "file unreadable"}
	}
	if hex.EncodeToString(m.Sum(nil)) != want {
		return ownResult{No, "dpkg:" + pkg + " md5sums mismatch (file modified)"}
	}
	if sha != "" && hex.EncodeToString(s.Sum(nil)) != sha {
		return ownResult{Unknown, "dpkg:" + pkg + " file on disk is not the profile digest (upgraded or replaced since)"}
	}
	return ownResult{Yes, "dpkg:" + pkg}
}

// packageManagerPaths are the canonical executable paths of package
// managers that legitimately fetch from GitHub/SaaS (the §6.2 carve-out
// exception). A basename match is not enough (/tmp/apt is not apt), and
// the path must also be package-owned with a matching digest.
var packageManagerPaths = map[string]bool{
	"/usr/bin/apt": true, "/usr/bin/apt-get": true, "/usr/bin/aptitude": true, "/usr/bin/dpkg": true,
	"/usr/bin/unattended-upgrade": true, "/usr/libexec/packagekitd": true, "/usr/lib/packagekit/packagekitd": true,
	"/usr/bin/dnf": true, "/usr/bin/dnf5": true, "/usr/bin/yum": true, "/usr/bin/rpm": true, "/usr/bin/zypper": true,
	"/usr/lib/snapd/snapd": true, "/usr/bin/snap": true, "/usr/bin/flatpak": true,
	"/usr/libexec/fwupd/fwupd": true, "/usr/lib/fwupd/fwupd": true, "/usr/bin/fwupdmgr": true,
	"/sbin/apk": true, "/usr/bin/pacman": true,
}

// packageManagerDirs: apt's fetch methods (http, https, ...) are the
// processes that actually connect.
var packageManagerDirs = []string{"/usr/lib/apt/methods/"}

// IsPackageManager reports whether exePath is a canonical package-manager
// executable AND package-owned (owned must be the ownership oracle's
// verdict for that path and the profile digest; anything but Yes is false).
func IsPackageManager(exePath string, owned Tri) bool {
	if owned != Yes || exePath == "" || strings.Contains(exePath, "/../") || strings.Contains(exePath, "/./") {
		return false
	}
	if packageManagerPaths[exePath] {
		return true
	}
	for _, d := range packageManagerDirs {
		if rest, ok := strings.CutPrefix(exePath, d); ok && rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}
