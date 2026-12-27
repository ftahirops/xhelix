package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageexplain"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// `cage effective` and `cage verify --deep` (review finding 8): what the
// KERNEL currently enforces for a workload, from the daemon's cage.effective
// (receipt + generation + a fresh kernel readback).

// cageCoverage is the scope statement shown in both commands' help and in the
// text output: say what is and is not covered.
const cageCoverage = `COVERAGE. This view lists the EGRESS allow tuples (ip, port, proto) that the
kernel read back for the workload's cage, plus the signed hostnames that
resolve into them. The cage itself enforces egress and bind only; this
command does not read back the bind rules. Inbound, exec, file and unix-socket
rules in a policy are NOT kernel-enforced and are NOT covered here. A root
workload can leave its cage slice; that is reported elsewhere, not prevented.`

// The daemon's cage.effective reply (pkg/cagearm/effective_api.go).
type (
	cageEffectivePayload = cagearm.EffectivePayload
	cageEffectiveEntry   = cagearm.ExplainedEntry
)

// askEffective is the raw daemon call: only a transport failure is an error.
func askEffective(sock, name string) (cageEffectivePayload, error) {
	var p cageEffectivePayload
	if err := cageCall(sock, "cage.effective", map[string]any{"workload": name}, &p); err != nil {
		return p, fmt.Errorf("cannot ask the xhelix daemon what the kernel enforces for %s (%v); nothing is claimed", san(name), err)
	}
	return p, nil
}

func notVerified(name string, p cageEffectivePayload) error {
	reason := p.Reason
	if reason == "" {
		reason = "no reason given"
	}
	return fmt.Errorf("the cage of %s is not verified (state %s): %s; nothing is claimed", san(name), san(string(p.State)), san(reason))
}

// fetchEffective asks the daemon. It fails closed: an unreachable daemon and an
// unverified cage are both errors, and no entry is ever reported from them.
func fetchEffective(sock, name string) (cageEffectivePayload, error) {
	p, err := askEffective(sock, name)
	if err != nil {
		return p, err
	}
	if !p.Verified {
		return p, notVerified(name, p)
	}
	return p, nil
}

func fmtEntry(e cagearm.EffectiveEntry) string {
	return net.JoinHostPort(e.IP, strconv.Itoa(int(e.Port))) + "/" + e.Proto
}

func newCageEffectiveCmd() *cobra.Command {
	var sock string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "effective NAME",
		Short: "Print exactly what the kernel enforces for a workload's cage (verified readback)",
		Long: "Asks the daemon for the VERIFIED effective allow set of the workload: every allowed\n" +
			"ip/port/proto read back from the kernel, the reason each entry is there (static policy\n" +
			"or the hostname that resolved to it), the signed hostnames with their addresses, the\n" +
			"age of each DNS answer and of the last kernel verification, the policy hash and the\n" +
			"generation. Fails (non-zero) when the daemon is unreachable or the cage is not verified.\n\n" + cageCoverage,
		Args: cobra.ExactArgs(1), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := fetchEffective(sock, args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(out).Encode(p)
			}
			renderEffective(out, p)
			return nil
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

func renderEffective(out io.Writer, p cageEffectivePayload) {
	fmt.Fprintf(out, "Workload      %s   state %s   source %s\n", san(p.Workload), san(string(p.State)), san(p.Source))
	fmt.Fprintf(out, "Policy        v%d  %s   generation %d   allow-set digest %s\n", p.PolicyVersion, san(p.PolicyHash), p.Generation, san(p.AllowSetDigest))
	fmt.Fprintf(out, "Verified      %s (kernel readback just now)\n", p.VerifiedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(out, "Entries       %d egress tuples enforced by the kernel\n", len(p.Entries))
	src := map[string][]string{}
	for _, x := range p.Explained {
		src[fmtEntry(x.EffectiveEntry)] = x.Sources
	}
	for _, e := range p.Entries {
		fmt.Fprintf(out, "  %-40s %s\n", san(fmtEntry(e)), san(strings.Join(src[fmtEntry(e)], "; ")))
	}
	if len(p.Names) > 0 {
		fmt.Fprintln(out, "Hostnames")
		for _, n := range p.Names {
			age := "never resolved"
			if n.AgeSeconds >= 0 {
				age = fmt.Sprintf("answer age %ds", n.AgeSeconds)
			}
			kv := "kernel never verified with these addresses"
			if n.KernelAgeSecs >= 0 {
				kv = fmt.Sprintf("kernel verified %ds ago", n.KernelAgeSecs)
			}
			fmt.Fprintf(out, "  %s:%d/%s -> %s   (%s; %s)\n", san(n.Host), n.Port, san(n.Proto), san(strings.Join(n.Addrs, ", ")), age, kv)
			if n.LastError != "" {
				fmt.Fprintf(out, "    last error: %s\n", san(n.LastError))
			}
		}
	}
	if p.ProvenanceError != "" {
		fmt.Fprintf(out, "NOTE          %s\n", san(p.ProvenanceError))
	}
	fmt.Fprintln(out, "\nCoverage: egress allow tuples only (the cage enforces egress and bind only; see --help).")
}

// cageDeepVerify is `cage verify --deep`: the signed policy's expanded allow
// set against the kernel readback. It is NOT the start gate.
func cageDeepVerify(out io.Writer, sock, name string) error {
	p, err := askEffective(sock, name)
	if err != nil {
		return err
	}
	if p.Deep == nil {
		if !p.Verified {
			return notVerified(name, p)
		}
		return fmt.Errorf("no policy-versus-kernel comparison could be made for %s: %s", san(name), san(p.ProvenanceError))
	}
	if p.Verified && p.Deep.Match {
		fmt.Fprintf(out, "MATCH: the kernel enforces exactly the signed policy's allow set for %s (%d tuples, policy %s, generation %d)\n", san(name), len(p.Entries), san(p.PolicyHash), p.Generation)
		return nil
	}
	if p.Verified {
		fmt.Fprintf(out, "MISMATCH for %s (policy %s, generation %d)\n", san(name), san(p.PolicyHash), p.Generation)
	} else {
		fmt.Fprintf(out, "MISMATCH for %s\n", san(name))
	}
	if !p.Verified {
		fmt.Fprintf(out, "  the cage does NOT verify (state %s): %s\n  the tuples below come from an UNVERIFIED raw kernel listing\n", san(string(p.State)), san(p.Reason))
	}
	for _, e := range p.Deep.Missing {
		fmt.Fprintf(out, "  MISSING in kernel (the signed policy requires it): %s\n", san(fmtEntry(e)))
	}
	for _, e := range p.Deep.Extra {
		fmt.Fprintf(out, "  EXTRA in kernel (not in the signed policy or any current name answer): %s\n", san(fmtEntry(e)))
	}
	if !p.Verified && p.Deep.Match {
		return notVerified(name, p)
	}
	return fmt.Errorf("the kernel allow set of %s differs from the signed policy: %d missing, %d extra", san(name), len(p.Deep.Missing), len(p.Deep.Extra))
}

// daemonEffective is the EffectiveSource of `cage explain`: the VERIFIED
// kernel readback via cage.effective. Anything it cannot verify, or a view of a
// different policy than the one being explained, is "no answer" (UNAVAILABLE),
// never a static approximation.
type daemonEffective struct{ sock, policyHash string }

func (d daemonEffective) EffectiveSet(workload string) (uint64, []cageexplain.EffectiveEntry, time.Time, bool) {
	p, err := fetchEffective(d.sock, workload)
	if err != nil || (d.policyHash != "" && p.PolicyHash != d.policyHash) {
		return 0, nil, time.Time{}, false
	}
	src := map[string]string{}
	for _, x := range p.Explained {
		src[fmtEntry(x.EffectiveEntry)] = strings.Join(x.Sources, "; ")
	}
	out := make([]cageexplain.EffectiveEntry, 0, len(p.Entries))
	for _, e := range p.Entries {
		out = append(out, cageexplain.EffectiveEntry{IP: e.IP, Port: e.Port, Proto: e.Proto, Source: src[fmtEntry(e)]})
	}
	return p.Generation, out, p.VerifiedAt, true
}

func defaultEffective(sock string, pol cagepolicy.Policy) cageexplain.EffectiveSource {
	return daemonEffective{sock: sock, policyHash: pol.Hash}
}
