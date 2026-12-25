// Package cageexplain is the read-only explanation layer of the workload cage
// (docs/XHELIX_NETWORK_CAGE_FINAL_REVIEW_2026-12-25.md findings 6 and 10):
//
//   - boundary.go: what isolation boundary a registered workload really is, and
//     whether one slice appears to hold several independently deployed
//     applications (a shared runtime);
//   - explain.go: the provenance of every permission of a workload's policy.
//
// Nothing here writes, enforces, signs or talks to a daemon. Every input is
// passed in, so the logic is a pure function of its arguments.
//
// Honesty rule: the boundary heuristic only ever INCREASES suspicion from
// evidence it prints. It never proves isolation: the best positive verdict is
// "single application verified" (heuristic), and a multi-tenant runtime with
// at most one visible tenant is "cannot determine", because process data
// cannot show which vhost a worker request belongs to.
package cageexplain

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Verdict is the boundary conclusion.
type Verdict string

const (
	VerdictSingle  Verdict = "single application verified"
	VerdictShared  Verdict = "shared boundary suspected"
	VerdictUnknown Verdict = "cannot determine"
)

// Bounds. Nothing grows without a cap.
const (
	MaxProcs        = 4096 // processes examined per slice
	MaxArgs         = 64   // argv tokens examined per process
	MaxTenants      = 64   // tenants listed per boundary
	MaxExecutables  = 64   // executables listed per boundary
	MaxEvidenceRows = 16   // evidence strings kept per tenant
	maxText         = 200
)

// Proc is one live process found in a workload slice.
type Proc struct {
	PID  int      `json:"pid"`
	UID  int      `json:"uid"`
	Exe  string   `json:"exe,omitempty"`
	Argv []string `json:"argv,omitempty"`
	Cwd  string   `json:"cwd,omitempty"`
}

// ProcSource lists the processes inside a cage slice (for example from the
// cgroup filesystem). An error means "cannot see", never "empty".
type ProcSource interface {
	Processes(slicePath string) ([]Proc, error)
}

// Profile is the learned dossier view of one executable digest of a workload.
type Profile struct {
	SHA256    string   `json:"sha256"`
	ExePaths  []string `json:"exe_paths,omitempty"`
	ExecPaths []string `json:"exec_paths,omitempty"` // images executed (children included)
	// FilePaths are exact sensitive file paths the profile touched.
	FilePaths []string `json:"file_paths,omitempty"`
}

// Input is everything the heuristic may look at for one workload.
type Input struct {
	Workload cageworkload.Workload
	Profiles []Profile
	Procs    []Proc
	// ProcsErr is why Procs could not be read ("" when they were read).
	ProcsErr string
	// DossierErr is why Profiles are missing ("" when they were read).
	DossierErr string
}

// Executable is one distinct executable seen in the slice.
type Executable struct {
	Path     string   `json:"path"`
	SHA256   []string `json:"sha256,omitempty"` // only from learned data, never computed here
	LiveProc int      `json:"live_processes"`
	Source   string   `json:"source"` // live | dossier | live+dossier
}

// Tenant is one application identity the heuristic extracted. Kind is "pool"
// (php-fpm pool name) or "root" (application directory).
type Tenant struct {
	Kind     string   `json:"kind"`
	Key      string   `json:"key"`
	Evidence []string `json:"evidence"`
	Count    int      `json:"count"`
}

// Boundary is the verified-or-not isolation boundary of one workload.
type Boundary struct {
	Workload   string       `json:"workload"`
	Unit       string       `json:"unit,omitempty"`
	Slice      string       `json:"slice"`
	Verdict    Verdict      `json:"verdict"`
	Rule       string       `json:"rule"` // which rule produced the verdict
	Reasons    []string     `json:"reasons"`
	LiveProcs  int          `json:"live_processes"`
	Executable []Executable `json:"executables"`
	Tenants    []Tenant     `json:"tenants"`
	Truncated  []string     `json:"truncated,omitempty"`
	Caveat     string       `json:"caveat"`
}

const boundaryCaveat = "heuristic over process argv/cwd and learned paths; it can raise suspicion, it cannot prove isolation"

// multiTenantRuntimes are executables that routinely serve many independent
// applications from one process pool. Matched on the base name.
var multiTenantRuntimes = []string{
	"php-fpm", "lsphp", "frankenphp", "apache2", "httpd", "litespeed", "lshttpd",
	"uwsgi", "gunicorn", "passenger", "puma", "unicorn",
}

func isMultiTenantRuntime(exe string) bool {
	b := path.Base(exe)
	if b == "php" || (strings.HasPrefix(b, "php") && len(b) > 3 && b[3] >= '0' && b[3] <= '9') {
		return true // php, php8.2, php-fpm8.2 handled below
	}
	for _, r := range multiTenantRuntimes {
		if b == r || strings.HasPrefix(b, r+"-") || strings.HasPrefix(b, r+".") || (strings.HasPrefix(b, r) && len(b) > len(r) && b[len(r)] >= '0' && b[len(r)] <= '9') {
			return true
		}
	}
	return false
}

var (
	poolRe = regexp.MustCompile(`php-fpm: pool ([A-Za-z0-9._@-]+)`)
	// An application root: the first directory below a conventional hosting
	// parent. /var/www/vhosts/<domain> (Plesk) keeps the domain.
	rootRe = regexp.MustCompile(`^(/var/www/vhosts/[A-Za-z0-9._-]+|/var/www/[A-Za-z0-9._-]+|/srv/www/[A-Za-z0-9._-]+|/srv/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|/opt/[A-Za-z0-9._-]+|/usr/share/nginx/[A-Za-z0-9._-]+)`)
)

// rootOf extracts the application root of an absolute path, "" when none.
func rootOf(p string) string {
	if !strings.HasPrefix(p, "/") {
		// "--chdir=/x" style tokens: look after the first '='.
		if i := strings.IndexByte(p, '='); i >= 0 {
			p = p[i+1:]
		}
		if !strings.HasPrefix(p, "/") {
			return ""
		}
	}
	return rootRe.FindString(path.Clean(p))
}

type tenantSet struct {
	m map[string]*Tenant
}

func (s *tenantSet) add(kind, key, ev string) {
	k := kind + "\x00" + key
	t := s.m[k]
	if t == nil {
		t = &Tenant{Kind: kind, Key: Clean(key)}
		s.m[k] = t
	}
	t.Count++
	if len(t.Evidence) < MaxEvidenceRows {
		t.Evidence = append(t.Evidence, Clean(ev))
	}
}

// Clean makes an untrusted string safe to print: control characters, bidi
// controls and invalid bytes become '?', and the length is bounded.
func Clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxText {
			b.WriteString("~")
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0xfffd || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

// AssessBoundary applies the heuristic to one workload. Rules, in order:
//
//	R1 no live process list AND no learned data        -> cannot determine
//	R2 >=2 distinct pools OR >=2 distinct app roots    -> shared boundary suspected
//	R3 a multi-tenant runtime is present and <=1 tenant visible
//	                                                   -> cannot determine
//	R4 live processes read, no multi-tenant runtime    -> single application verified
//	R5 anything else (no live processes, empty slice)  -> cannot determine
func AssessBoundary(in Input) Boundary {
	w := in.Workload
	b := Boundary{Workload: Clean(w.Name), Unit: Clean(w.Unit), Slice: w.SlicePath(), Caveat: boundaryCaveat,
		Executable: []Executable{}, Tenants: []Tenant{}, Reasons: []string{}}

	procs := in.Procs
	if len(procs) > MaxProcs {
		procs = procs[:MaxProcs]
		b.Truncated = append(b.Truncated, "processes: only the first "+strconv.Itoa(MaxProcs)+" examined")
	}
	b.LiveProcs = len(procs)

	ts := &tenantSet{m: map[string]*Tenant{}}
	exes := map[string]*Executable{}
	exeOf := func(p string) *Executable {
		e := exes[p]
		if e == nil {
			e = &Executable{Path: Clean(p)}
			exes[p] = e
		}
		return e
	}
	runtime := false
	for _, p := range procs {
		if p.Exe != "" {
			e := exeOf(p.Exe)
			e.LiveProc++
			e.Source = "live"
			if isMultiTenantRuntime(p.Exe) {
				runtime = true
			}
		}
		args := p.Argv
		if len(args) > MaxArgs {
			args = args[:MaxArgs]
		}
		if m := poolRe.FindStringSubmatch(strings.Join(args, " ")); m != nil {
			ts.add("pool", m[1], "pid "+strconv.Itoa(p.PID)+" argv: php-fpm: pool "+m[1])
		}
		for _, a := range args {
			if r := rootOf(a); r != "" {
				ts.add("root", r, "pid "+strconv.Itoa(p.PID)+" argv token "+a)
			}
		}
		if r := rootOf(p.Cwd); r != "" {
			ts.add("root", r, "pid "+strconv.Itoa(p.PID)+" cwd "+p.Cwd)
		}
	}
	for _, pr := range in.Profiles {
		for _, p := range pr.ExePaths {
			e := exeOf(p)
			e.SHA256 = appendUniq(e.SHA256, pr.SHA256)
			switch e.Source {
			case "live":
				e.Source = "live+dossier"
			case "":
				e.Source = "dossier"
			}
			if isMultiTenantRuntime(p) {
				runtime = true
			}
		}
		for _, p := range pr.ExecPaths {
			if r := rootOf(p); r != "" {
				ts.add("root", r, "learned exec "+p)
			}
		}
		for _, p := range pr.FilePaths {
			if r := rootOf(p); r != "" {
				ts.add("root", r, "learned file "+p)
			}
		}
	}

	// Stable, bounded listings.
	for _, e := range exes {
		b.Executable = append(b.Executable, *e)
	}
	sort.Slice(b.Executable, func(i, j int) bool { return b.Executable[i].Path < b.Executable[j].Path })
	if len(b.Executable) > MaxExecutables {
		b.Truncated = append(b.Truncated, "executables: "+strconv.Itoa(len(b.Executable))+" found, "+strconv.Itoa(MaxExecutables)+" listed")
		b.Executable = b.Executable[:MaxExecutables]
	}
	pools, roots := 0, 0
	for _, t := range ts.m {
		b.Tenants = append(b.Tenants, *t)
		if t.Kind == "pool" {
			pools++
		} else {
			roots++
		}
	}
	sort.Slice(b.Tenants, func(i, j int) bool {
		if b.Tenants[i].Kind != b.Tenants[j].Kind {
			return b.Tenants[i].Kind < b.Tenants[j].Kind
		}
		return b.Tenants[i].Key < b.Tenants[j].Key
	})
	if len(b.Tenants) > MaxTenants {
		b.Truncated = append(b.Truncated, "tenants: "+strconv.Itoa(len(b.Tenants))+" found, "+strconv.Itoa(MaxTenants)+" listed (the verdict used all of them)")
		b.Tenants = b.Tenants[:MaxTenants]
	}

	if in.ProcsErr != "" {
		b.Reasons = append(b.Reasons, "live processes unreadable: "+Clean(in.ProcsErr))
	}
	if in.DossierErr != "" {
		b.Reasons = append(b.Reasons, "learned data unavailable: "+Clean(in.DossierErr))
	}

	switch {
	case in.ProcsErr != "" && len(in.Profiles) == 0:
		b.Verdict, b.Rule = VerdictUnknown, "R1"
		b.Reasons = append(b.Reasons, "no process list and no learned data: nothing to judge")
	case pools >= 2 || roots >= 2:
		b.Verdict, b.Rule = VerdictShared, "R2"
		if pools >= 2 {
			b.Reasons = append(b.Reasons, strconv.Itoa(pools)+" distinct php-fpm pools in one slice")
		}
		if roots >= 2 {
			b.Reasons = append(b.Reasons, strconv.Itoa(roots)+" distinct application roots in one slice")
		}
		b.Reasons = append(b.Reasons, "one slice means one combined permission set for all of them")
	case runtime && pools+roots <= 1:
		b.Verdict, b.Rule = VerdictUnknown, "R3"
		b.Reasons = append(b.Reasons, "multi-tenant runtime present ("+strconv.Itoa(pools+roots)+" tenant visible): process data cannot show which site a worker serves, so the absence of a second tenant is not isolation")
	case in.ProcsErr == "" && len(procs) > 0 && !runtime:
		b.Verdict, b.Rule = VerdictSingle, "R4"
		b.Reasons = append(b.Reasons, strconv.Itoa(len(procs))+" live processes read, no multi-tenant runtime, "+strconv.Itoa(pools+roots)+" application root(s) seen")
	default:
		b.Verdict, b.Rule = VerdictUnknown, "R5"
		if in.ProcsErr == "" && len(procs) == 0 {
			b.Reasons = append(b.Reasons, "the slice has no live process (service stopped or not enrolled)")
		}
		b.Reasons = append(b.Reasons, "not enough evidence for a verified verdict")
	}
	return b
}

func appendUniq(l []string, s string) []string {
	if s == "" {
		return l
	}
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

// Boundaries assesses the workloads of the registry (all, or only the named
// one), sorted by name. Each registered workload owns exactly one slice, so
// distinct workloads are always distinct boundaries. The profiles callback
// may be nil.
func Boundaries(reg *cageworkload.Registry, only string, procs ProcSource, profiles func(w cageworkload.Workload) ([]Profile, error)) []Boundary {
	out := []Boundary{}
	for _, w := range reg.All() {
		if only != "" && w.Name != only {
			continue
		}
		in := Input{Workload: w}
		if procs == nil {
			in.ProcsErr = "no process source"
		} else if ps, err := procs.Processes(w.SlicePath()); err != nil {
			in.ProcsErr = err.Error()
		} else {
			in.Procs = ps
		}
		if profiles != nil {
			if pr, err := profiles(w); err != nil {
				in.DossierErr = err.Error()
			} else {
				in.Profiles = pr
			}
		} else {
			in.DossierErr = "no dossier source"
		}
		out = append(out, AssessBoundary(in))
	}
	return out
}
