//go:build xhelix_vm

// mkpolicy writes a hand-sealed cage policy for the stand-in policy source of
// the xhelix_vm daemon build (cmd/xhelix/cage_policy_source_vm.go). TEST ONLY.
//
//	mkpolicy OUTDIR NAME VERSION [ip:port/proto | listen:tcp:PORT | name:host:port/proto ...]
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: mkpolicy OUTDIR NAME VERSION [ip:port/proto ...]")
		os.Exit(2)
	}
	ver, err := strconv.Atoi(os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: ver,
		Unit: "workload:" + os.Args[2], SHA256: strings.Repeat("e", 64),
		Egress: []cagepolicy.EgressAllow{}, EgressNamed: []cagepolicy.NamedAllow{}, Exec: []cagepolicy.ExecAllow{},
		Listen: []cagepolicy.ListenAllow{}, Files: []cagepolicy.FileAllow{}, Records: []cagepolicy.RecordAllow{}}
	for _, spec := range os.Args[4:] {
		if rest, ok := strings.CutPrefix(spec, "listen:"); ok { // listen:tcp:9201
			pp := strings.SplitN(rest, ":", 2)
			port, err := strconv.Atoi(pp[len(pp)-1])
			if len(pp) != 2 || err != nil {
				fmt.Fprintln(os.Stderr, "bad listen spec", spec)
				os.Exit(2)
			}
			p.Listen = append(p.Listen, cagepolicy.ListenAllow{Proto: pp[0], Port: uint16(port)})
			continue
		}
		if rest, ok := strings.CutPrefix(spec, "name:"); ok { // name:example.com:443/tcp
			proto := "tcp"
			if i := strings.LastIndex(rest, "/"); i >= 0 {
				rest, proto = rest[:i], rest[i+1:]
			}
			i := strings.LastIndex(rest, ":")
			port, err := strconv.Atoi(rest[i+1:])
			if i < 0 || err != nil {
				fmt.Fprintln(os.Stderr, "bad name spec", spec)
				os.Exit(2)
			}
			p.EgressNamed = append(p.EgressNamed, cagepolicy.NamedAllow{Name: rest[:i], Port: uint16(port), Proto: proto})
			continue
		}
		proto := "tcp"
		if i := strings.LastIndex(spec, "/"); i >= 0 {
			spec, proto = spec[:i], spec[i+1:]
		}
		i := strings.LastIndex(spec, ":")
		if i < 0 {
			fmt.Fprintln(os.Stderr, "bad spec", spec)
			os.Exit(2)
		}
		port, err := strconv.Atoi(spec[i+1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad spec", spec)
			os.Exit(2)
		}
		p.Egress = append(p.Egress, cagepolicy.EgressAllow{IP: spec[:i], Port: uint16(port), Proto: proto})
	}
	p.Hash = p.ComputeHash()
	raw, err := p.Encode()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.MkdirAll(os.Args[1], 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[1]+"/"+os.Args[2]+".json", raw, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := p.EgressEndpoints(); err != nil {
		fmt.Fprintln(os.Stderr, "policy does not verify:", err)
		os.Exit(1)
	}
}
