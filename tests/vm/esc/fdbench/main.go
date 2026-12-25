//go:build linux && xhelix_vm

// fdbench times pkg/cagepivot.FDScanner on a live /proc over N scans of the
// given workload slice (VM measurement of the scan's CPU cost).
//
//	fdbench /xhelix.slice/xhelix-cagetest.slice 200
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepivot"
)

func main() {
	slice := os.Args[1]
	n, _ := strconv.Atoi(os.Args[2])
	sc := cagepivot.NewFDScanner(cagepivot.FDScanConfig{
		Workloads: func() []cagepivot.FDWorkload { return []cagepivot.FDWorkload{{Name: "bench", SlicePath: slice}} },
		Allowed:   func(string) (func(netip.AddrPort) bool, error) { return func(netip.AddrPort) bool { return true }, nil },
	})
	var r0, r1 syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &r0)
	t0 := time.Now()
	var pids int
	for i := 0; i < n; i++ {
		_, st := sc.Scan()
		pids = st.PIDs
	}
	wall := time.Since(t0)
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &r1)
	cpu := time.Duration(r1.Utime.Nano()-r0.Utime.Nano()) + time.Duration(r1.Stime.Nano()-r0.Stime.Nano())
	fmt.Printf("FDBENCH scans=%d pids_per_scan=%d wall_per_scan=%s cpu_per_scan=%s\n", n, pids, wall/time.Duration(n), cpu/time.Duration(n))
}
