// Package cagedns gives caged workloads hostname-aware egress WITHOUT
// weakening the IP-based kernel cage. The kernel still matches only
// IP/protocol/port tuples; this package periodically resolves the names the
// owner DECLARED for a workload and hands the kernel layer a replacement allow
// set = static policy endpoints UNION validated resolved addresses.
//
// Trust model: the resolver (network, upstream DNS, /etc/hosts) is NOT
// trusted. It can only choose WHICH public addresses stand behind a name the
// owner already declared; it can never add a name, never reach loopback,
// link-local, multicast, the cloud metadata address, or (unless the
// declaration says so) private space, and never exceed MaxAddrsPerName per
// name. On any failure the previous set is kept, with a bounded staleness.
package cagedns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const (
	// DefaultDir is where NAME.dns.json files live, next to the registry.
	DefaultDir = "/etc/xhelix/workloads.d"
	FileSuffix = ".dns.json"

	MaxFileBytes    = 16 << 10
	MaxNamesPerFile = 32
	MaxFiles        = 256
	maxHostBytes    = 253
	maxLabelBytes   = 63
)

var workloadName = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,47}$`)

// Name is one declared destination.
type Name struct {
	Host  string `json:"host"`
	Port  uint16 `json:"port"`
	Proto string `json:"proto"` // "tcp" or "udp"
}

// ProtoNumber is the IP protocol number of the declaration.
func (n Name) ProtoNumber() uint8 {
	if n.Proto == "udp" {
		return 17
	}
	return 6
}

// Decl is the content of one NAME.dns.json.
type Decl struct {
	// AllowPrivate lets this workload's names resolve into RFC1918 / ULA /
	// CGNAT space. Loopback, link-local, multicast and metadata stay refused.
	AllowPrivate bool   `json:"allow_private,omitempty"`
	Names        []Name `json:"names"`
}

// Validate checks a declaration in isolation.
func (d Decl) Validate() error {
	if len(d.Names) == 0 {
		return errors.New("no names declared")
	}
	if len(d.Names) > MaxNamesPerFile {
		return fmt.Errorf("%d names declared; at most %d", len(d.Names), MaxNamesPerFile)
	}
	seen := map[Name]bool{}
	for _, n := range d.Names {
		if err := ValidateHost(n.Host); err != nil {
			return err
		}
		if n.Port == 0 {
			return fmt.Errorf("name %q: port 0", n.Host)
		}
		if n.Proto != "tcp" && n.Proto != "udp" {
			return fmt.Errorf("name %q: proto %q must be tcp or udp", n.Host, n.Proto)
		}
		if seen[n] {
			return fmt.Errorf("name %s:%d/%s declared twice", n.Host, n.Port, n.Proto)
		}
		seen[n] = true
	}
	return nil
}

// ValidateHost accepts a lowercase LDH name with at least two labels, no
// trailing dot, no wildcard, and not an IP literal.
func ValidateHost(h string) error {
	if h == "" || len(h) > maxHostBytes {
		return fmt.Errorf("host %q: length must be 1-%d", h, maxHostBytes)
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return fmt.Errorf("host %q: need at least two labels", h)
	}
	for _, l := range labels {
		if l == "" || len(l) > maxLabelBytes {
			return fmt.Errorf("host %q: empty or over-long label", h)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("host %q: label starts or ends with '-'", h)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("host %q: only lowercase letters, digits and '-' are allowed (no wildcards)", h)
			}
		}
	}
	// The last label of a real name is never all digits: this refuses IPv4
	// literals (and octal/decimal tricks) that must go in the static policy.
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
		}
	}
	if allDigits {
		return fmt.Errorf("host %q: looks like an IP literal; put IPs in the static policy", h)
	}
	return nil
}

// LoadDir reads every NAME.dns.json in dir (a missing dir is empty). Any
// problem with any file is an error: nothing is half-loaded.
func LoadDir(dir string) (map[string]Decl, error) {
	dir = filepath.Clean(dir)
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Decl{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("dns declarations %s: %w", dir, err)
	}
	defer d.Close()
	info, err := d.Stat()
	if err == nil {
		err = checkTrusted(dir, info, true)
	}
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	if len(names) > 4096 {
		return nil, fmt.Errorf("%s has more than 4096 entries", dir)
	}
	sort.Strings(names)
	out := map[string]Decl{}
	for _, fn := range names {
		if strings.HasPrefix(fn, ".") {
			continue
		}
		if !strings.HasSuffix(fn, FileSuffix) {
			if strings.HasSuffix(strings.ToLower(fn), ".dns.json") {
				return nil, fmt.Errorf("%s would be ignored; declaration files must end in %s", fn, FileSuffix)
			}
			continue
		}
		w := strings.TrimSuffix(fn, FileSuffix)
		if !workloadName.MatchString(w) {
			return nil, fmt.Errorf("%s: %q is not a valid workload name", fn, w)
		}
		if len(out) >= MaxFiles {
			return nil, fmt.Errorf("more than %d declaration files", MaxFiles)
		}
		decl, err := loadFile(filepath.Join(dir, fn))
		if err != nil {
			return nil, err
		}
		out[w] = decl
	}
	return out, nil
}

func loadFile(path string) (Decl, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Decl{}, fmt.Errorf("open %s (symlinks are not followed): %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Decl{}, fmt.Errorf("stat %s: %w", path, err)
	}
	if err := checkTrusted(path, info, false); err != nil {
		return Decl{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return Decl{}, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > MaxFileBytes {
		return Decl{}, fmt.Errorf("%s is larger than %d bytes", path, MaxFileBytes)
	}
	return ParseDecl(data, path)
}

// ParseDecl strictly decodes one declaration document.
func ParseDecl(data []byte, label string) (Decl, error) {
	var d Decl
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Decl{}, fmt.Errorf("parse %s: %w", label, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Decl{}, fmt.Errorf("parse %s: trailing data after the JSON document", label)
	}
	if err := d.Validate(); err != nil {
		return Decl{}, fmt.Errorf("%s: %w", label, err)
	}
	return d, nil
}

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
