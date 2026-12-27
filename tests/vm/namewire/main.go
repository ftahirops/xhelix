//go:build linux && xhelix_vm

// namecheck judges the name history the DAEMON wrote (shadow-names.json, fed
// by the cage DNS refresher as it applied answers to the kernel) with the real
// shadow evaluator. TEST ONLY (xhelix_vm tag; never part of a release).
//
//	namecheck HISTORY_FILE HOST PORT OLD_ADDR NEW_ADDR MIN_HOURS
//
// It checks, at event times taken from the daemon's own virtual clock:
//   - OLD is Allowed from the first applied answer until the rotation,
//   - OLD is a would-block from the rotation on, NEW is Allowed from then on,
//   - NEW is a would-block before the rotation,
//   - the answers span at least MIN_HOURS virtual hours (simulated windows),
//   - the history stayed bounded (a few snapshots, not one per refresh),
//   - with NO name source the same policy lists the name as unshadowable.
package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/shadowgate"
)

var failed bool

func check(ok bool, msg string) {
	if ok {
		fmt.Println("PASS:", msg)
	} else {
		fmt.Println("FAIL:", msg)
		failed = true
	}
}

type fileDoc struct {
	Names []struct {
		Host  string `json:"host"`
		Port  uint16 `json:"port"`
		Proto string `json:"proto"`
		Snaps []struct {
			At      time.Time `json:"at"`
			Expires time.Time `json:"expires"`
			Addrs   []string  `json:"addrs"`
		} `json:"snaps"`
	} `json:"names"`
}

func main() {
	if len(os.Args) != 7 {
		fmt.Println("usage: namecheck HISTORY_FILE HOST PORT OLD NEW MIN_HOURS")
		os.Exit(2)
	}
	path, host := os.Args[1], os.Args[2]
	port, _ := strconv.Atoi(os.Args[3])
	oldA, newA := netip.MustParseAddr(os.Args[4]), netip.MustParseAddr(os.Args[5])
	minH, _ := strconv.Atoi(os.Args[6])

	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Println("FAIL: read history:", err)
		os.Exit(1)
	}
	var doc fileDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Println("FAIL: parse history:", err)
		os.Exit(1)
	}
	var first, rot time.Time
	nsnaps := 0
	for _, n := range doc.Names {
		if n.Host != host || int(n.Port) != port {
			continue
		}
		nsnaps = len(n.Snaps)
		for _, s := range n.Snaps {
			if len(s.Addrs) == 1 && s.Addrs[0] == oldA.String() && first.IsZero() {
				first = s.At
			}
			if len(s.Addrs) == 1 && s.Addrs[0] == newA.String() && rot.IsZero() {
				rot = s.At
			}
		}
	}
	fmt.Printf("history: %d snapshot(s) for %s:%d, first answer %s, rotation applied %s\n", nsnaps, host, port, first.Format(time.RFC3339), rot.Format(time.RFC3339))
	check(!first.IsZero() && !rot.IsZero() && rot.After(first), "the old and the new answer were both recorded, in order")
	check(nsnaps >= 2 && nsnaps <= 8, fmt.Sprintf("history bounded: %d snapshots (identical answers coalesced)", nsnaps))
	span := rot.Sub(first)
	check(span >= time.Duration(minH)*time.Hour, fmt.Sprintf("answers span %s of virtual time (>= %d simulated hourly windows)", span.Round(time.Minute), minH))

	hist := &shadowgate.NameHistory{Path: path}
	if err := hist.Load(rot.Add(24 * time.Hour)); err != nil {
		fmt.Println("FAIL: load:", err)
		os.Exit(1)
	}
	pol := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: "workload:nwapp",
		SHA256: strings.Repeat("e", 64),
		Egress: []cagepolicy.EgressAllow{}, EgressNamed: []cagepolicy.NamedAllow{{Name: host, Port: uint16(port), Proto: "tcp"}},
		Exec: []cagepolicy.ExecAllow{}, Listen: []cagepolicy.ListenAllow{}, Files: []cagepolicy.FileAllow{}, Records: []cagepolicy.RecordAllow{}}
	pol.Hash = pol.ComputeHash()
	ev, err := shadowgate.NewEvaluatorWith(pol, hist)
	if err != nil {
		fmt.Println("FAIL: evaluator:", err)
		os.Exit(1)
	}
	obs := func(a netip.Addr, at time.Time) shadowgate.Result {
		return ev.Eval(shadowgate.Observation{Kind: shadowgate.KindEgress, Addr: a, Port: uint16(port), Proto: 6, At: at}).Result
	}
	mid := first.Add(span / 2)
	check(obs(oldA, first.Add(time.Second)) == shadowgate.Allowed, "old address Allowed right after the first applied answer")
	check(obs(oldA, mid) == shadowgate.Allowed, "old address Allowed mid-way through the simulated hours")
	check(obs(newA, mid) == shadowgate.WouldBlock, "new address is a would-block BEFORE the rotation (event-time judging)")
	check(obs(oldA, rot.Add(time.Second)) == shadowgate.WouldBlock, "old address is a would-block AFTER the rotation")
	check(obs(newA, rot.Add(time.Second)) == shadowgate.Allowed, "new address Allowed after the rotation")

	evNone, err := shadowgate.NewEvaluatorWith(pol, nil)
	if err != nil {
		fmt.Println("FAIL: evaluator (no source):", err)
		os.Exit(1)
	}
	listed := false
	for _, c := range evNone.CannotShadow {
		if strings.Contains(c, host) {
			listed = true
		}
	}
	check(listed, "wiring OFF: the named entry stays in CannotShadow (gate HOLDS): "+strings.Join(evNone.CannotShadow, "; "))
	v := evNone.Eval(shadowgate.Observation{Kind: shadowgate.KindEgress, Addr: newA, Port: uint16(port), Proto: 6, At: rot.Add(time.Second)})
	check(v.Result == shadowgate.WouldBlock, "wiring OFF: the same connect is a would-block (no silent pass)")
	if failed {
		fmt.Println("NAMEWIRE_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("NAMEWIRE_RESULT=PASS")
}
