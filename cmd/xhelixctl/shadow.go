package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/shadowgate"
)

// Phase P5 operator surface: the 7-day shadow gate. Observation only:
// `shadow start` makes the daemon evaluate a compiled policy version against
// the unit's live events IN USERSPACE and count what it WOULD block; nothing
// is blocked or enforced and no signature is needed (start/stop are written
// to the shadow audit log). `policy activate` passes the gate only with the
// daemon-attested report this soak produces. Every string that came from the
// daemon goes through rsan.

type shadowReply struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`

	Unit        string              `json:"unit,omitempty"`
	SHA256      string              `json:"sha256,omitempty"`
	OK          bool                `json:"ok,omitempty"`
	Created     bool                `json:"created,omitempty"`
	Record      *shadowgate.Record  `json:"record,omitempty"`
	Status      *shadowgate.Status  `json:"status,omitempty"`
	Active      []shadowgate.Record `json:"active,omitempty"`
	AttestKeyID string              `json:"attest_key_id,omitempty"`
	AttestPub   string              `json:"attest_pub,omitempty"`
	Notes       []string            `json:"notes,omitempty"`
}

func newShadowCmd() *cobra.Command {
	var sock string
	root := &cobra.Command{Use: "shadow", Short: "The 7-day shadow gate: run a compiled policy version as would-block against live traffic (userspace; nothing is blocked or enforced) and obtain the attested report `policy activate` needs"}
	root.PersistentFlags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	root.AddCommand(newShadowStartCmd(&sock), newShadowStatusCmd(&sock), newShadowReportCmd(&sock), newShadowStopCmd(&sock))
	return root
}

func shadowCall(sock, method string, req map[string]any) (shadowReply, json.RawMessage, error) {
	raw, err := callRaw(sock, "shadow."+method, req)
	if err != nil {
		return shadowReply{}, nil, err
	}
	var reply shadowReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return reply, raw, err
	}
	if !reply.Enabled {
		return reply, raw, fmt.Errorf("shadow is not enabled: %s", rsan(rdash(reply.Reason)))
	}
	return reply, raw, nil
}

func versionArg(args []string, i int) (int, error) {
	if len(args) <= i {
		return 0, nil
	}
	return parseVersion(args[i])
}

func newShadowStartCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "start <unit> <vN>", Short: "Begin (or attach to) the shadow soak of one compiled policy version; observation only, no signature needed", Args: cobra.ExactArgs(2), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := parseVersion(args[1])
			if err != nil || v < 1 {
				return fmt.Errorf("give the policy version as vN")
			}
			reply, raw, err := shadowCall(*sock, "start", map[string]any{"unit": args[0], "sha": sha, "version": v})
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return writeReviewJSON(w, raw)
			}
			if reply.Record == nil {
				return fmt.Errorf("daemon returned no record")
			}
			verb := "Attached to the already running"
			if reply.Created {
				verb = "Started the"
			}
			fmt.Fprintf(w, "%s shadow of %s policy v%d (record %s).\n", verb, rsan(reply.Unit), reply.Record.PolicyVersion, rsan(reply.Record.ID))
			fmt.Fprintf(w, "  policy hash %s\n  started %s UTC\n", rsan(reply.Record.PolicyHash), reply.Record.StartedAt.UTC().Format("2006-01-02 15:04:05"))
			for _, n := range reply.Notes {
				fmt.Fprintf(w, "  note: %s\n", rsan(n))
			}
			fmt.Fprintln(w, "Needs 168 consecutive complete zero-loss hourly windows and traffic on 5 distinct days; check with `xhelixctl shadow status`.")
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256 (needed when the unit has several binaries)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newShadowStopCmd(sock *string) *cobra.Command {
	var sha, reason string
	var asJSON bool
	cmd := &cobra.Command{Use: "stop <unit>", Short: "Stop the active shadow of a unit (its open window is closed as incomplete)", Args: cobra.ExactArgs(1), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			reply, raw, err := shadowCall(*sock, "stop", map[string]any{"unit": args[0], "sha": sha, "reason": reason})
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Stopped the shadow of %s.\n", rsan(reply.Unit))
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().StringVar(&reason, "reason", "", "why (written to the shadow audit log)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newShadowStatusCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "status [unit] [vN]", Short: "Show the shadow soak: windows grid, days, would-block summary and the earliest possible pass", Args: cobra.RangeArgs(0, 2), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			req := map[string]any{"sha": sha}
			if len(args) > 0 {
				req["unit"] = args[0]
			}
			v, err := versionArg(args, 1)
			if err != nil {
				return err
			}
			req["version"] = v
			reply, raw, err := shadowCall(*sock, "status", req)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return writeReviewJSON(w, raw)
			}
			if reply.Status == nil {
				if len(reply.Active) == 0 {
					fmt.Fprintln(w, "No shadow is running.")
				}
				for _, r := range reply.Active {
					fmt.Fprintf(w, "active  %s v%d  started %s UTC  (%s)\n", rsan(r.Unit), r.PolicyVersion, r.StartedAt.UTC().Format("2006-01-02 15:04"), rsan(r.ID))
				}
				return nil
			}
			renderShadowStatus(w, reply.Status, false)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newShadowReportCmd(sock *string) *cobra.Command {
	var sha, out string
	var asJSON bool
	cmd := &cobra.Command{Use: "report <unit> [vN]", Short: "Show the gate report (and the daemon-attested copy); --out saves the attested JSON for offline `policy verify --gate-report ... --gate-pub ...`", Args: cobra.RangeArgs(1, 2), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := versionArg(args, 1)
			if err != nil {
				return err
			}
			reply, raw, err := shadowCall(*sock, "report", map[string]any{"unit": args[0], "sha": sha, "version": v})
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if out != "" && reply.Status != nil && reply.Status.Attested != nil {
				b, err := json.MarshalIndent(reply.Status.Attested, "", "  ")
				if err != nil {
					return err
				}
				if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
					return err
				}
				fmt.Fprintf(w, "attested report written to %s (mode 0600)\n", rsan(out))
			}
			if asJSON {
				return writeReviewJSON(w, raw)
			}
			if reply.Status == nil {
				return fmt.Errorf("daemon returned no report")
			}
			renderShadowStatus(w, reply.Status, true)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().StringVar(&out, "out", "", "write the attested report JSON here (0600)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

var (
	hintIP    = regexp.MustCompile(`^[0-9a-f:.]{2,45}$`)
	hintSHA   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hintPath  = regexp.MustCompile(`^/[A-Za-z0-9._/+@-]{1,200}$`)
	hintClass = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	hintUnit  = regexp.MustCompile(`^[A-Za-z0-9:_.@][A-Za-z0-9:_.@-]{0,199}$`) // never starts with '-': it would become a flag
)

// shadowHint turns a would-block key into the `review add-own` command that
// would allow it (empty when the key cannot be expressed safely: the hint is
// only ever built from strictly validated tokens).
func shadowHint(unit string, b cagepolicy.ShadowBlock) string {
	if !hintUnit.MatchString(unit) {
		return ""
	}
	switch b.Kind {
	case "egress":
		// Key is ip|port or ip|port|transport (IP literals contain no '|').
		kp := strings.Split(strings.TrimPrefix(b.Key, "egress:"), "|")
		ok := len(kp) == 2 || (len(kp) == 3 && kp[2] == b.Proto)
		var ip, port string
		if ok {
			ip, port = kp[0], kp[1]
		}
		if ok && strings.HasPrefix(b.Key, "egress:") && hintIP.MatchString(ip) && regexp.MustCompile(`^[0-9]{1,5}$`).MatchString(port) && (b.Proto == "tcp" || b.Proto == "udp") {
			return fmt.Sprintf("xhelixctl review add-own egress %s %s %s %s --reason '<why>'", unit, ip, port, b.Proto)
		}
	case "exec":
		sha, path, ok := strings.Cut(strings.TrimPrefix(b.Key, "exec:"), "|")
		if ok && strings.HasPrefix(b.Key, "exec:") && hintSHA.MatchString(sha) && hintPath.MatchString(path) {
			return fmt.Sprintf("xhelixctl review add-own exec %s %s %s --reason '<why>'", unit, path, sha)
		}
	case "listen":
		rest := strings.TrimPrefix(b.Key, "listen:")
		proto, port, ok := strings.Cut(rest, ":")
		if ok && strings.HasPrefix(b.Key, "listen:") && (proto == "tcp" || proto == "udp") && regexp.MustCompile(`^[0-9]{1,5}$`).MatchString(port) {
			return fmt.Sprintf("xhelixctl review add-own listen %s %s %s --reason '<why>'", unit, port, proto)
		}
	case "file_write":
		if c := strings.TrimPrefix(b.Key, "file_class:write:"); c != b.Key && hintClass.MatchString(c) {
			return fmt.Sprintf("xhelixctl review add-own file %s write %s --reason '<why>'", unit, c)
		}
	}
	return ""
}

func shadowGlyph(s shadowgate.State) byte {
	switch s {
	case shadowgate.StateComplete:
		return 'C'
	case shadowgate.StateDegraded:
		return 'd'
	}
	return '!'
}

func renderShadowStatus(w io.Writer, st *shadowgate.Status, full bool) {
	r := st.Record
	g := st.Report
	state := "STOPPED"
	if st.Active {
		state = "active"
	}
	fmt.Fprintf(w, "Shadow of %s policy v%d (sha256 %s)  [%s]\n", rsan(r.Unit), r.PolicyVersion, rsan(clip(r.SHA, 16)), state)
	fmt.Fprintf(w, "  policy hash %s\n  record %s  started %s UTC\n", rsan(r.PolicyHash), rsan(r.ID), r.StartedAt.UTC().Format("2006-01-02 15:04"))
	if r.StopReason != "" {
		fmt.Fprintf(w, "  stopped: %s\n", rsan(r.StopReason))
	}
	if st.Integrity != "" {
		fmt.Fprintf(w, "  !! RECORD FAILED VERIFICATION: %s\n", rsan(st.Integrity))
	}
	if st.LastError != "" {
		fmt.Fprintf(w, "  !! last error: %s\n", rsan(st.LastError))
	}
	ev := g.Shadow
	if ev == nil {
		ev = &cagepolicy.ShadowEvidence{}
	}
	fmt.Fprintf(w, "  windows: %d complete, %d degraded, %d incomplete (%d total)\n", ev.WindowsComplete, ev.WindowsDegraded, ev.WindowsIncomplete, ev.WindowsTotal)
	fmt.Fprintf(w, "  soak: %d of %d consecutive complete windows (%.1f of %d days); %d active day(s) with >= %d events (min_events_per_active_day; need %d days)\n",
		ev.RunWindows, shadowgate.MinRunWindows, float64(ev.RunWindows)/24, cagepolicy.MinShadowDays, ev.ActiveDays, shadowgate.MinEventsPerActiveDay, shadowgate.MinActiveDays)
	for _, n := range ev.Notes {
		fmt.Fprintf(w, "  note: %s\n", rsan(n))
	}
	if len(r.EvidenceLost) > 0 {
		fmt.Fprintf(w, "  !! EVIDENCE LOST (%d mark(s)): %s\n", len(r.EvidenceLost), rsan(strings.Join(r.EvidenceLost, "; ")))
	}
	if !st.ETA.IsZero() {
		fmt.Fprintf(w, "  earliest pass: %s UTC if nothing is lost (%d more hour(s))\n", st.ETA.UTC().Format("2006-01-02 15:04"), st.Needed)
	}
	var kinds []string
	for k := range ev.Evaluated {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	var parts []string
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s %d", rsan(k), ev.Evaluated[k]))
	}
	fmt.Fprintf(w, "  events evaluated: %s | allowed %d (ambiguous-proto %d) | expected blocks %d | UNEXPECTED would-blocks %d | unattributed %d\n",
		strings.Join(parts, ", "), ev.Allowed, ev.AmbiguousProto, ev.ExpectedBlocks, ev.UnexpectedBlocks, ev.Unattributed)

	renderGateCoverage(w, g.Coverage)

	renderShadowGrid(w, st.Windows)

	if len(ev.Unexpected) > 0 {
		fmt.Fprintf(w, "\nUNEXPECTED would-blocks (the policy would block these; add them through a new review revision or accept that they are blocked)%s:\n", map[bool]string{true: " [list truncated]", false: ""}[ev.UnexpectedTruncated])
		for _, b := range ev.Unexpected {
			note := ""
			if b.Marker == cagepolicy.MarkerLearnBlock {
				note = "  (owner DEFERRED this item: deferred is not rejected)"
			}
			fmt.Fprintf(w, "  %-10s %-48s %-4s x%-6d first %s last %s%s\n", rsan(b.Kind), rsan(clip(b.Key, 48)), rsan(rdash(b.Proto)), b.Count,
				b.First.UTC().Format("01-02 15:04"), b.Last.UTC().Format("01-02 15:04"), note)
			if h := shadowHint(r.Unit, b); h != "" {
				fmt.Fprintf(w, "      %s\n", rsan(h))
			}
		}
	}
	if len(ev.Expected) > 0 {
		fmt.Fprintln(w, "\nExpected blocks (items you REJECTED; recorded, do not fail the gate):")
		for _, b := range ev.Expected {
			fmt.Fprintf(w, "  %-10s %-48s %-4s x%-6d last %s\n", rsan(b.Kind), rsan(clip(b.Key, 48)), rsan(rdash(b.Proto)), b.Count, b.Last.UTC().Format("01-02 15:04"))
		}
	}
	for _, c := range ev.CannotShadow {
		fmt.Fprintf(w, "  cannot shadow: %s\n", rsan(c))
	}
	result := strings.ToUpper(string(g.Result))
	fmt.Fprintf(w, "\nGate result: %s\n", rsan(result))
	for _, b := range g.Blockers {
		fmt.Fprintf(w, "  - %s\n", rsan(b))
	}
	if !full {
		return
	}
	fmt.Fprintf(w, "  window %s .. %s (%.2f days), zero loss %v, critical %d\n", g.ShadowStart.UTC().Format("2006-01-02 15:04"), g.ShadowEnd.UTC().Format("2006-01-02 15:04"), g.Days, g.ZeroLoss, g.CriticalCount)
	fmt.Fprintf(w, "  loss in the run: high-priority %d, decode %d, fork-rate-limited %d, low-priority shed %d, flood alarms %d, spawn argv unavailable %d (informational)\n",
		ev.Loss.HighPriority, ev.Loss.Decode, ev.Loss.ForkRateLimited, ev.Loss.LowShed, ev.Loss.FloodAlarms, ev.Loss.ArgvUnavailable)
	if st.Attested == nil {
		fmt.Fprintln(w, "\nNo attested report (the daemon could not sign).")
		return
	}
	a := st.Attested
	pubB64 := ""
	if b, err := hex.DecodeString(a.Attest.Pub); err == nil {
		pubB64 = base64.StdEncoding.EncodeToString(b)
	}
	fmt.Fprintf(w, "\nAttested report %s\n  key id %s\n  public key (--gate-pub) %s\n  record head %s\n", rsan(a.Hash), rsan(a.Attest.KeyID), rsan(pubB64), rsan(ev.RecordHead))
	fmt.Fprintln(w, "  The attestation proves only that THIS daemon computed the report from its own shadow record. It does not prove the shadow saw everything,\n  and root on the host can forge it. Verify offline with `xhelixctl policy verify --gate-report <file> --gate-pub <key>`.")
}

// renderShadowGrid draws one row per UTC day, one glyph per hour.
func renderShadowGrid(w io.Writer, ws []shadowgate.WindowBrief) {
	if len(ws) == 0 {
		fmt.Fprintln(w, "\n(no window has closed yet)")
		return
	}
	byDay := map[string][]byte{}
	var days []string
	for _, x := range ws {
		d := x.Hour.UTC().Format("2006-01-02")
		if _, ok := byDay[d]; !ok {
			byDay[d] = []byte(strings.Repeat(".", 24))
			days = append(days, d)
		}
		byDay[d][x.Hour.UTC().Hour()] = shadowGlyph(x.State)
	}
	sort.Strings(days)
	fmt.Fprintln(w, "\nWindows by UTC hour:  C complete  d degraded  ! incomplete  . no window")
	fmt.Fprintln(w, "  hour        000000000011111111112222")
	fmt.Fprintln(w, "              012345678901234567890123")
	if len(days) > 14 {
		fmt.Fprintf(w, "  (older %d day(s) not shown)\n", len(days)-14)
		days = days[len(days)-14:]
	}
	for _, d := range days {
		fmt.Fprintf(w, "  %s  %s\n", d, string(byDay[d]))
	}
}

// verifyGateReportFile checks one attested gate report file offline.
func verifyGateReportFile(w io.Writer, file string, pub ed25519.PublicKey) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if len(raw) > 4<<20 {
		return fmt.Errorf("gate report larger than 4 MiB")
	}
	if err := review.RejectDuplicateKeys(raw); err != nil {
		return fmt.Errorf("gate report: %v", err)
	}
	var g cagepolicy.GateReport
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return fmt.Errorf("gate report: %v", err)
	}
	if err := cagepolicy.VerifyGateAttest(g, pub, ""); err != nil {
		fmt.Fprintf(w, "FAILED: %s\n", rsan(err.Error()))
		return fmt.Errorf("gate report verification FAILED")
	}
	fmt.Fprintf(w, "OK: gate report %s for %s policy v%d (hash %s) is attested by key %s\n  result %s, window %s .. %s (%.2f days), machine %s\n",
		rsan(g.Hash), rsan(g.Unit), g.PolicyVersion, rsan(g.PolicyHash), rsan(g.Attest.KeyID), rsan(string(g.Result)),
		g.ShadowStart.UTC().Format(time.RFC3339), g.ShadowEnd.UTC().Format(time.RFC3339), g.Days, rsan(g.MachineID))
	fmt.Fprintln(w, "  (the attestation proves only that this daemon computed it; it is not proof the shadow saw everything)")
	fmt.Fprintf(w, "RESULT: %s\n", rsan(string(g.Result)))
	if g.Result != cagepolicy.GatePass {
		for _, b := range g.Blockers {
			fmt.Fprintf(w, "  blocker: %s\n", rsan(b))
		}
		return fmt.Errorf("gate report result is %q, not pass", rsan(string(g.Result)))
	}
	return nil
}

// readGatePub reads the daemon's attestation public key (a file or literal,
// base64 or 64-char hex).
func readGatePub(arg string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(arg)
	if raw, err := os.ReadFile(arg); err == nil {
		s = strings.TrimSpace(string(raw))
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return review.ParsePublicKey(s)
}
