package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageexplain"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/review"
)

// `cage boundary` and `cage explain`: read-only views (docs/
// XHELIX_NETWORK_CAGE_FINAL_REVIEW_2026-12-25.md findings 6 and 10). They
// change no file, arm nothing and sign nothing. Everything learned comes from
// the daemon's existing read APIs; the live process list comes from the cgroup
// filesystem.

// Test seams.
var (
	cageProcSource       cageexplain.ProcSource = cageexplain.CgroupProcs{}
	cageBoundaryProfiles                        = fetchBoundaryProfiles
	cageExplainFetch                            = fetchExplainData
	cageEffectiveFor                            = defaultEffective
)

// defaultCandidatesDir is where the daemon keeps review candidates when its
// state directory is the packaged default (<state>/baseline/units/review/
// candidates). A different baseline.store_dir needs --candidates-dir.
const defaultCandidatesDir = "/var/lib/xhelix/baseline/units/review/candidates"

func workloadKey(w cageworkload.Workload) string { return baseline.WorkloadKey(w.Name) }

func fetchBoundaryProfiles(sock string) func(w cageworkload.Workload) ([]cageexplain.Profile, error) {
	return func(w cageworkload.Workload) ([]cageexplain.Profile, error) {
		_, reply, err := callUnitAPI(sock, "behavior.dossier", map[string]any{"unit": workloadKey(w)})
		if err != nil {
			return nil, err
		}
		if !reply.Enabled || reply.Dossier == nil {
			return nil, fmt.Errorf("unit learning disabled: %s", reply.Reason)
		}
		var out []cageexplain.Profile
		for _, p := range reply.Dossier.Profiles {
			pr := cageexplain.Profile{SHA256: p.Readiness.SHA256, ExePaths: p.ExePaths}
			for _, x := range p.Execs {
				pr.ExecPaths = append(pr.ExecPaths, x.Path)
			}
			for _, x := range p.ChildExecs {
				pr.ExecPaths = append(pr.ExecPaths, x.Path)
			}
			for _, f := range p.SensitiveFiles {
				pr.FilePaths = append(pr.FilePaths, f.Path)
			}
			out = append(out, pr)
		}
		return out, nil
	}
}

func newCageBoundaryCmd() *cobra.Command {
	var sock, dir string
	var asJSON, noLive bool
	cmd := &cobra.Command{Use: "boundary [NAME]", Short: "Show each workload's isolation boundary and warn when one slice appears to hold several applications (read-only heuristic)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := cageworkload.Load(dir)
			if err != nil {
				return err
			}
			only := ""
			if len(args) == 1 {
				only = args[0]
				if _, ok := reg.ByName(only); !ok {
					return fmt.Errorf("workload %q is not registered in %s", san(only), san(dir))
				}
			}
			var procs cageexplain.ProcSource
			if !noLive {
				procs = cageProcSource
			}
			bs := cageexplain.Boundaries(reg, only, procs, cageBoundaryProfiles(sock))
			out := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(out).Encode(map[string]any{"dir": dir, "boundaries": bs})
			}
			renderBoundaries(out, bs)
			return nil
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket (learned data)")
	cmd.Flags().StringVar(&dir, "dir", cageworkload.DefaultDir, "workload registry directory")
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	cmd.Flags().BoolVar(&noLive, "no-live", false, "do not read live processes from /proc (learned data only)")
	return cmd
}

func renderBoundaries(out io.Writer, bs []cageexplain.Boundary) {
	if len(bs) == 0 {
		fmt.Fprintln(out, "No workloads registered.")
		return
	}
	shared, unknown := 0, 0
	for _, b := range bs {
		switch b.Verdict {
		case cageexplain.VerdictShared:
			shared++
		case cageexplain.VerdictUnknown:
			unknown++
		}
	}
	fmt.Fprintf(out, "%d workload(s) = %d independent isolation boundary(ies): %d shared boundary suspected, %d cannot determine, %d single application verified.\n",
		len(bs), len(bs), shared, unknown, len(bs)-shared-unknown)
	fmt.Fprintln(out, "Each registered workload owns its own cage slice. Applications served by one runtime process pool still share ONE slice and ONE permission set.")
	for _, b := range bs {
		fmt.Fprintf(out, "\nWorkload   %s\nSlice      %s\n", san(b.Workload), san(b.Slice))
		if b.Unit != "" {
			fmt.Fprintf(out, "Unit       %s\n", san(b.Unit))
		}
		fmt.Fprintf(out, "Boundary   %s   (rule %s, %d live process(es))\n", strings.ToUpper(string(b.Verdict)), san(b.Rule), b.LiveProcs)
		for _, r := range b.Reasons {
			fmt.Fprintf(out, "  - %s\n", san(r))
		}
		if b.Verdict == cageexplain.VerdictShared {
			fmt.Fprintln(out, "  WARNING: independent isolation of these applications cannot be guaranteed: they share one cgroup, so one combined permission set. Separate them into their own workloads/slices to give each its own policy.")
		}
		if len(b.Executable) > 0 {
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "  EXECUTABLE\tLIVE PROCS\tSHA256\tSOURCE")
			for _, e := range b.Executable {
				sha := "-"
				if len(e.SHA256) > 0 {
					var s []string
					for _, h := range e.SHA256 {
						if len(h) > 12 {
							h = h[:12]
						}
						s = append(s, h)
					}
					sha = strings.Join(s, ",")
				}
				fmt.Fprintf(tw, "  %s\t%d\t%s\t%s\n", san(e.Path), e.LiveProc, san(sha), san(e.Source))
			}
			_ = tw.Flush()
		}
		for _, t := range b.Tenants {
			fmt.Fprintf(out, "  application %s %s  (%d sighting(s); e.g. %s)\n", san(t.Kind), san(t.Key), t.Count, san(firstOf(t.Evidence)))
		}
		for _, tr := range b.Truncated {
			fmt.Fprintf(out, "  TRUNCATED: %s\n", san(tr))
		}
		fmt.Fprintf(out, "  note: %s\n", san(b.Caveat))
	}
}

// ---------------------------------------------------------------- explain

type explainData struct {
	Policy   cagepolicy.Policy
	Status   string // active | candidate
	Frozen   map[string]cageexplain.ItemEvidence
	Live     map[string]cageexplain.ItemEvidence
	ExePaths []string
	Notes    []string
}

func fetchExplainData(sock, candDir string, w cageworkload.Workload) (explainData, error) {
	key := workloadKey(w)
	var d explainData
	// The ACTIVE policy; when none, the newest compiled (candidate) one.
	reply, _, err := policyCall(sock, "active", map[string]any{"unit": key})
	if err == nil && reply.Active != nil && reply.Active.Policy != nil && reply.Active.State == "active" {
		d.Policy, d.Status = *reply.Active.Policy, "active"
	} else {
		if err != nil {
			d.Notes = append(d.Notes, "no active policy ("+err.Error()+"): showing the newest compiled version")
		}
		sh, _, err2 := policyCall(sock, "show", map[string]any{"unit": key})
		if err2 != nil || sh.Policy == nil {
			if err2 == nil {
				err2 = errors.New("daemon returned no policy")
			}
			return d, fmt.Errorf("workload %s has no policy to explain: %v", w.Name, err2)
		}
		d.Policy, d.Status = *sh.Policy, "candidate"
	}
	// Live learned items (observations of the CURRENT dossier).
	if raw, err := callRaw(sock, "behavior.items", map[string]any{"unit": key, "sha": d.Policy.SHA256}); err != nil {
		d.Notes = append(d.Notes, "current learned items unavailable: "+err.Error())
	} else {
		var ir struct {
			Enabled bool                   `json:"enabled"`
			Items   []*baseline.TieredItem `json:"items"`
		}
		if json.Unmarshal(raw, &ir) == nil && ir.Enabled {
			d.Live = map[string]cageexplain.ItemEvidence{}
			for _, it := range ir.Items {
				d.Live[it.Key] = cageexplain.ItemEvidence{Key: it.Key, Evidence: it.Evidence, FirstSeen: it.FirstSeen, LastSeen: it.LastSeen, Source: "live learned items"}
			}
		}
	}
	if profs, err := cageBoundaryProfiles(sock)(w); err == nil {
		for _, p := range profs {
			if p.SHA256 == d.Policy.SHA256 {
				d.ExePaths = p.ExePaths
			}
		}
	}
	// Frozen evidence: the exact candidate the policy was compiled from.
	if candDir != "" {
		p := filepath.Join(candDir, key, d.Policy.SHA256, fmt.Sprintf("candidate-v%04d.json", d.Policy.Source.Revision))
		c, err := review.LoadCandidate(p)
		switch {
		case err != nil:
			d.Notes = append(d.Notes, "review candidate not readable ("+err.Error()+"); pass --candidates-dir if baseline.store_dir is not the default")
		case c.ComputeHash() != d.Policy.Source.CandidateHash:
			d.Notes = append(d.Notes, "the candidate file on disk does not match the hash the policy was compiled from: NOT used as evidence")
		default:
			d.Frozen = cageexplain.FromCandidate(c)
		}
	}
	return d, nil
}

// defaultEffective is the ADVISORY effective set: the static receipt of the
// workload (via cage.status) and the policy it names. It never reads the
// kernel.
func defaultEffective(sock string, pol cagepolicy.Policy) cageexplain.EffectiveSource {
	return cageexplain.StaticEffective{Lookup: func(workload string) (uint64, cagepolicy.Policy, bool) {
		var list []cagearm.Status
		if err := cageCall(sock, "cage.status", nil, &list); err != nil {
			return 0, cagepolicy.Policy{}, false
		}
		for _, st := range list {
			if st.Workload == workload && st.Record != nil && st.Record.PolicyHash == pol.Hash {
				return st.Record.Receipt.Generation, pol, true
			}
		}
		return 0, cagepolicy.Policy{}, false
	}}
}

func newCageExplainCmd() *cobra.Command {
	var sock, dir, candDir, decision string
	var asJSON bool
	var limit int
	cmd := &cobra.Command{Use: "explain NAME", Short: "Trace every permission of a workload's policy to its observations, responsible executable and review decision (read-only)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := cageworkload.Load(dir)
			if err != nil {
				return err
			}
			w, ok := reg.ByName(args[0])
			if !ok {
				return fmt.Errorf("workload %q is not registered in %s", san(args[0]), san(dir))
			}
			d, err := cageExplainFetch(sock, candDir, w)
			if err != nil {
				return err
			}
			in := cageexplain.ExplainInput{Workload: w, Policy: d.Policy, Status: d.Status, Frozen: d.Frozen, Live: d.Live, ExePaths: d.ExePaths, Limit: limit}
			out := cmd.OutOrStdout()
			if decision != "" {
				ans, err := cageexplain.Decide(in, decision, cageEffectiveFor(sock, d.Policy))
				if err != nil {
					return err
				}
				if asJSON {
					return json.NewEncoder(out).Encode(ans)
				}
				renderAnswer(out, ans)
				return nil
			}
			ex := cageexplain.Explain(in)
			ex.Notes = append(d.Notes, ex.Notes...)
			if asJSON {
				return json.NewEncoder(out).Encode(ex)
			}
			renderExplanation(out, ex)
			return nil
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	cmd.Flags().StringVar(&dir, "dir", cageworkload.DefaultDir, "workload registry directory")
	cmd.Flags().StringVar(&candDir, "candidates-dir", defaultCandidatesDir, "review candidate root (<state>/baseline/units/review/candidates)")
	cmd.Flags().StringVar(&decision, "decision", "", "explain one tuple instead: ip:port/proto, e.g. 192.0.2.10:443/tcp")
	cmd.Flags().IntVar(&limit, "limit", cageexplain.DefaultRowLimit, "maximum permissions listed (a truncation marker is printed)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

func cageTS(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04Z")
}

func renderExplanation(out io.Writer, ex cageexplain.Explanation) {
	fmt.Fprintf(out, "Workload      %s   (learning key %s)\n", san(ex.Workload), san(ex.LearningKey))
	fmt.Fprintf(out, "Policy        v%d  %s  status: %s\n", ex.PolicyVersion, san(ex.PolicyHash), strings.ToUpper(san(ex.Status)))
	fmt.Fprintf(out, "Source        review candidate v%d  %s  signer %s  prepared %s\n", ex.Source.Revision, san(ex.Source.CandidateHash), san(ex.Source.Signer), cageTS(ex.Source.PreparedAt.UTC()))
	fmt.Fprintf(out, "Executable    sha256 %s %s\n", san(ex.Executable), san(strings.Join(ex.ExePaths, ", ")))
	for _, n := range ex.Notes {
		fmt.Fprintf(out, "NOTE          %s\n", san(n))
	}
	fmt.Fprintf(out, "Permissions   %d total, %d shown\n", ex.Total, ex.Shown)
	for i, p := range ex.Permissions {
		fmt.Fprintf(out, "\n[%d] %s  %s  (%s)\n", i+1, san(p.Class), san(p.Summary), strings.ToUpper(san(p.Disposition)))
		if len(p.Names) > 0 || len(p.SNIs) > 0 {
			fmt.Fprintf(out, "    names/SNI (annotation only, never widens the tuple): %s %s\n", san(strings.Join(p.Names, ",")), san(strings.Join(p.SNIs, ",")))
		}
		o := p.Observation
		if o.Present {
			fmt.Fprintf(out, "    observed      first %s  last %s  [%s]  %s\n", cageTS(o.FirstSeen.UTC()), cageTS(o.LastSeen.UTC()), san(o.Source), san(evString(o.Evidence)))
		} else {
			fmt.Fprintf(out, "    observed      %s\n", san(o.Note))
		}
		fmt.Fprintf(out, "    responsible   %s\n", san(p.Responsible))
		for _, d := range p.Decisions {
			by := san(d.DecidedBy)
			if by == "" {
				by = "-"
			}
			fmt.Fprintf(out, "    review        %s tier=%s mode=%s by %s at %s%s%s\n", san(d.ItemKey), san(d.Tier), san(d.Mode), by, cageTS(d.DecidedAt.UTC()), reasonStr(d.Reason), markerStr(d.Marker))
		}
		if p.Note != "" {
			fmt.Fprintf(out, "    note          %s\n", san(p.Note))
		}
	}
	if ex.Truncated != "" {
		fmt.Fprintf(out, "\n%s\n", san(ex.Truncated))
	}
}

func evString(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b []string
	for _, k := range keys {
		b = append(b, k+"="+m[k])
	}
	return strings.Join(b, " ")
}

func reasonStr(r string) string {
	if r == "" {
		return ""
	}
	return fmt.Sprintf(" reason %q", r)
}

func markerStr(m string) string {
	if m == "" {
		return ""
	}
	return " marker " + m
}

func renderAnswer(out io.Writer, a cageexplain.Answer) {
	fmt.Fprintf(out, "Tuple         %s\n", san(a.Tuple))
	fmt.Fprintf(out, "1. Owner      workload %s, executable sha256 %s\n", san(a.Owner), san(a.OwnerExe))
	if a.Dependency != nil {
		d := a.Dependency
		fmt.Fprintf(out, "2. Dependency approved %s entry %s; transport: %s\n", san(d.Class), san(d.Summary), san(a.Transport))
		for _, x := range d.Decisions {
			fmt.Fprintf(out, "              review %s tier=%s by %s at %s%s\n", san(x.ItemKey), san(x.Tier), san(x.DecidedBy), cageTS(x.DecidedAt.UTC()), reasonStr(x.Reason))
		}
		if d.Observation.Present {
			fmt.Fprintf(out, "              observed first %s last %s [%s] %s\n", cageTS(d.Observation.FirstSeen.UTC()), cageTS(d.Observation.LastSeen.UTC()), san(d.Observation.Source), san(evString(d.Observation.Evidence)))
		} else {
			fmt.Fprintf(out, "              observed %s\n", san(d.Observation.Note))
		}
	} else {
		fmt.Fprintln(out, "2. Dependency none: no policy entry matches this exact IP, port and protocol")
	}
	fmt.Fprintf(out, "3. Policy     v%d %s (%s)\n", a.PolicyVersion, san(a.PolicyHash), san(a.PolicyStatus))
	e := a.Effective
	fmt.Fprintf(out, "   Effective  [%s] %s", e.Label, san(e.Note))
	if e.Available {
		fmt.Fprintf(out, "; generation %d, %d entries, tuple in set: %v", e.Generation, e.Entries, e.InSet)
	}
	fmt.Fprintln(out)
	for _, m := range e.Matches {
		fmt.Fprintf(out, "              %s:%d/%s from %s\n", san(m.IP), m.Port, san(m.Proto), san(m.Source))
	}
	fmt.Fprintf(out, "Verdict       %s\n", san(a.Verdict))
}

func firstOf(l []string) string {
	if len(l) == 0 {
		return "-"
	}
	return l[0]
}
