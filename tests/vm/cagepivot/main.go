//go:build xhelix_vm

// cagepivot drives pkg/cagepivot's loopback relay detector against the REAL
// /proc of a test VM, with no daemon involved: it reports what the detector
// itself sees for a caged process.
//
//	cagepivot <caged-pid> <loopback-port> [slice-prefix]
//
// slice-prefix defaults to /xhelix.slice/xhelix-cagetest.slice. It prints the
// uncaged listener (or "none") and then every relay finding of the next ~20 s.
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepivot"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: cagepivot <caged-pid> <loopback-port> [slice-prefix]")
		os.Exit(2)
	}
	pid, _ := strconv.Atoi(os.Args[1])
	port, _ := strconv.Atoi(os.Args[2])
	prefix := "/xhelix.slice/xhelix-cagetest.slice"
	if len(os.Args) > 3 {
		prefix = os.Args[3]
	}
	inCage := func(cg string) (string, bool) { return "cagetest", strings.HasPrefix(cg, prefix) }
	found := make(chan cagepivot.RelayFinding, 8)
	r := cagepivot.NewRelay(cagepivot.RelayConfig{}, inCage, func(f cagepivot.RelayFinding) { found <- f })
	start := time.Now()
	l := r.CagedConnect("cagetest", pid, netip.MustParseAddr("127.0.0.1"), uint16(port), time.Now())
	fmt.Printf("lookup took %s\n", time.Since(start))
	if l == nil {
		fmt.Println("listener: none (nothing listens, or the listener is itself caged)")
	} else {
		fmt.Printf("listener: pid=%d comm=%s uid=%d cgroup=%s\n", l.PID, l.Comm, l.UID, l.CgroupPath)
	}
	deadline := time.After(22 * time.Second)
	for {
		select {
		case f := <-found:
			fmt.Printf("RELAY FINDING: listener %s(%d) dialled %s (dialer pid %d) after caged connect to :%d\n", f.ListenerComm, f.ListenerPID, f.Remote, f.DialerPID, f.LocalPort)
		case <-deadline:
			fmt.Println("watch window over")
			return
		}
	}
}
