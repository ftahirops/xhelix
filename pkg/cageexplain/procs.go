package cageexplain

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CgroupProcs is the default ProcSource: it reads cgroup.procs of the slice
// and of every cgroup below it (bounded) and describes each pid from /proc.
// It only reads. A slice that does not exist or cannot be read is an ERROR,
// never an empty list. A process that exits while being read is skipped.
type CgroupProcs struct {
	CgroupRoot string // default /sys/fs/cgroup
	ProcRoot   string // default /proc
}

const maxCgroupDirs = 1024

func (c CgroupProcs) roots() (string, string) {
	cg, pr := c.CgroupRoot, c.ProcRoot
	if cg == "" {
		cg = "/sys/fs/cgroup"
	}
	if pr == "" {
		pr = "/proc"
	}
	return cg, pr
}

// Processes implements ProcSource.
func (c CgroupProcs) Processes(slicePath string) ([]Proc, error) {
	cg, pr := c.roots()
	base := filepath.Join(cg, filepath.Clean("/"+slicePath))
	if _, err := os.Stat(base); err != nil {
		return nil, fmt.Errorf("cgroup %s: %w", slicePath, err)
	}
	var pids []int
	dirs := []string{base}
	for i := 0; i < len(dirs) && i < maxCgroupDirs; i++ {
		raw, err := os.ReadFile(filepath.Join(dirs[i], "cgroup.procs"))
		if err != nil {
			if i == 0 {
				return nil, fmt.Errorf("cgroup %s: %w", slicePath, err)
			}
			continue
		}
		for _, f := range strings.Fields(string(raw)) {
			if n, err := strconv.Atoi(f); err == nil && n > 0 {
				pids = append(pids, n)
			}
		}
		ents, _ := os.ReadDir(dirs[i])
		for _, e := range ents {
			if e.IsDir() {
				dirs = append(dirs, filepath.Join(dirs[i], e.Name()))
			}
		}
		if len(pids) >= MaxProcs {
			break
		}
	}
	var out []Proc
	unreadable := 0
	for _, pid := range pids {
		if len(out) >= MaxProcs {
			break
		}
		p, err := readProc(pr, pid)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) { // ENOENT: exited meanwhile
				unreadable++
			}
			continue
		}
		out = append(out, p)
	}
	if unreadable > 0 {
		// Fail closed: a partial list could hide a second application.
		return nil, fmt.Errorf("%d of %d processes in %s could not be read (run as root)", unreadable, len(pids), slicePath)
	}
	return out, nil
}

func readProc(procRoot string, pid int) (Proc, error) {
	d := filepath.Join(procRoot, strconv.Itoa(pid))
	p := Proc{PID: pid, UID: -1}
	raw, err := os.ReadFile(filepath.Join(d, "cmdline"))
	if err != nil {
		return p, err
	}
	for _, a := range strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00") {
		if a != "" {
			p.Argv = append(p.Argv, a)
		}
		if len(p.Argv) >= MaxArgs {
			break
		}
	}
	p.Exe, _ = os.Readlink(filepath.Join(d, "exe"))
	p.Cwd, _ = os.Readlink(filepath.Join(d, "cwd"))
	if st, err := os.ReadFile(filepath.Join(d, "status")); err == nil {
		for _, ln := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(ln, "Uid:") {
				if f := strings.Fields(ln); len(f) > 1 {
					if n, err := strconv.Atoi(f[1]); err == nil {
						p.UID = n
					}
				}
				break
			}
		}
	}
	return p, nil
}
