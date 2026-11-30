package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase P3 (L4) operator surface: the owner review of learned behaviour.
// Evidence + owner decision only: nothing here changes enforcement or a
// policy file, and a finalised candidate is never applied automatically.

type reviewItemRow struct {
	review.Item
	Status      review.Status    `json:"status"`
	StaleReason string           `json:"stale_reason,omitempty"`
	Preselected bool             `json:"preselected,omitempty"`
	Locked      bool             `json:"locked,omitempty"`
	Decision    *review.Decision `json:"decision,omitempty"`
}

type reviewReply struct {
	Enabled   bool              `json:"enabled"`
	Reason    string            `json:"reason,omitempty"`
	Unit      string            `json:"unit,omitempty"`
	SHA256    string            `json:"sha256,omitempty"`
	Rubric    string            `json:"rubric,omitempty"`
	Meta      *review.Meta      `json:"review,omitempty"`
	Created   bool              `json:"created,omitempty"`
	Active    bool              `json:"active"`
	Readiness *review.Readiness `json:"readiness,omitempty"`
	Items     []reviewItemRow   `json:"items,omitempty"`
	Counts    map[string]int    `json:"counts_by_tier,omitempty"`
	Status    map[string]int    `json:"counts_by_status,omitempty"`
	Blockers  []review.Blocker  `json:"blockers"`
	Stale     int               `json:"stale,omitempty"`
	Dossier   string            `json:"dossier_hash,omitempty"`
	ItemLog   *review.LogHead   `json:"item_log,omitempty"`
	LogInfo   *review.Info      `json:"decision_log,omitempty"`
	OtherSHAs []string          `json:"other_profiles,omitempty"`
	Notes     []string          `json:"notes,omitempty"`
	Applied   []string          `json:"applied,omitempty"`
	Skipped   []review.Skip     `json:"skipped,omitempty"`
	Candidate *review.Candidate `json:"candidate,omitempty"`
	OK        bool              `json:"ok,omitempty"`
	History   []struct {
		SHA256       string         `json:"sha256"`
		Revision     int            `json:"revision"`
		Hash         string         `json:"hash"`
		PreviousHash string         `json:"previous_hash,omitempty"`
		Signer       string         `json:"signer"`
		PreparedAt   time.Time      `json:"prepared_at"`
		ReviewID     string         `json:"review_id"`
		Counts       map[string]int `json:"counts"`
	} `json:"history,omitempty"`
	Verify *struct {
		DecisionLog review.VerifyResult  `json:"decision_log"`
		Chains      []review.ChainReport `json:"candidate_chains"`
		OK          bool                 `json:"ok"`
	} `json:"verify,omitempty"`
}

// isFormatRune reports characters that can reorder, hide or spoof text on a
// terminal: every Unicode format character (zero-width, bidi marks and
// overrides, isolates, tag characters, soft hyphen, BOM ...), the line and
// paragraph separators and every space but ASCII ' '.
func isFormatRune(r rune) bool {
	if r == ' ' {
		return false
	}
	return unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Zs, r)
}

func escapeRune(b *strings.Builder, r rune) {
	if r > 0xffff {
		fmt.Fprintf(b, "\\U%08x", r)
		return
	}
	fmt.Fprintf(b, "\\u%04x", r)
}

// rsan makes any attacker- or operator-influenced string safe for a terminal:
// san() (controls, C1, invalid UTF-8) plus every format and bidi control,
// printed as a visible \u escape.
func rsan(s string) string {
	s = san(s)
	clean := true
	for _, r := range s {
		if isFormatRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if isFormatRune(r) {
			escapeRune(&b, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// writeReviewJSON is writeJSON for daemon replies: it additionally writes
// every format/bidi/C1 control inside a string as a \u escape, so the raw
// characters never reach the terminal (the JSON stays equivalent).
func writeReviewJSON(w io.Writer, raw json.RawMessage) error {
	var buf bytes.Buffer
	if err := writeJSON(&buf, raw); err != nil {
		return err
	}
	var out strings.Builder
	for _, r := range buf.String() {
		if isFormatRune(r) || (r >= 0x80 && r <= 0x9f) {
			if r > 0xffff {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&out, "\\u%04x\\u%04x", r1, r2)
			} else {
				fmt.Fprintf(&out, "\\u%04x", r)
			}
			continue
		}
		out.WriteRune(r)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func clip(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "~"
}

func newReviewCmd() *cobra.Command {
	var sock string
	root := &cobra.Command{Use: "review", Short: "Owner review of learned behaviour: decide each learned item and produce a signed review candidate (evidence + decisions only; nothing is enforced or applied)"}
	root.PersistentFlags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	root.AddCommand(newReviewStartCmd(&sock), newReviewShowCmd(&sock), newReviewDecideCmd(&sock, "accept"), newReviewDecideCmd(&sock, "reject"), newReviewDecideCmd(&sock, "defer"),
		newReviewAddOwnCmd(&sock), newReviewCheckCmd(&sock), newReviewFinalizeCmd(&sock), newReviewHistoryCmd(&sock), newReviewVerifyCmd(&sock))
	return root
}

func reviewCall(sock, method string, req map[string]any) (reviewReply, json.RawMessage, error) {
	raw, err := callRaw(sock, "review."+method, req)
	if err != nil {
		return reviewReply{}, nil, err
	}
	var reply reviewReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return reply, raw, err
	}
	if !reply.Enabled {
		return reply, raw, fmt.Errorf("review is not enabled: %s", rsan(rdash(reply.Reason)))
	}
	return reply, raw, nil
}

func rdash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func reqBase(unit, sha, operator string) map[string]any {
	return map[string]any{"unit": unit, "sha": sha, "operator": operator}
}

func newReviewStartCmd(sock *string) *cobra.Command {
	var sha, operator string
	var asJSON bool
	cmd := &cobra.Command{Use: "start <unit>", Short: "Open the owner review of a unit's learned behaviour (resumes the active review if there is one)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reply, raw, err := reviewCall(*sock, "start", reqBase(args[0], sha, operator))
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			renderReviewHeader(cmd.OutOrStdout(), &reply)
			if reply.Created {
				fmt.Fprintln(cmd.OutOrStdout(), "Review started. List the items with `review show`; nothing is accepted yet.")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "An active review already exists; resumed.")
			}
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256 (needed when the unit learned several binaries)")
	cmd.Flags().StringVar(&operator, "operator", "", "trusted operator key id (default: local-root)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newReviewShowCmd(sock *string) *cobra.Command {
	var sha, tierF, statusF, item string
	var asJSON, details bool
	cmd := &cobra.Command{Use: "show <unit>", Short: "List every learned item with tier, evidence and decision status (CRITICAL items are LOCKED)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if tierF != "" {
				if _, err := tier.ParseTier(tierF); err != nil {
					return err
				}
			}
			req := reqBase(args[0], sha, "")
			req["tier"], req["status"], req["id"] = tierF, statusF, item
			reply, raw, err := reviewCall(*sock, "show", req)
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			renderReviewShow(cmd.OutOrStdout(), &reply, details || item != "")
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().StringVar(&tierF, "tier", "", "only this tier (SAFE, NEUTRAL, WARN, CRITICAL)")
	cmd.Flags().StringVar(&statusF, "status", "", "only this status (undecided, accepted, rejected, deferred, needs_review, locked)")
	cmd.Flags().StringVar(&item, "item", "", "only the item with this id (prefix), with full detail")
	cmd.Flags().BoolVar(&details, "details", false, "print every reason of every item")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newReviewDecideCmd(sock *string, op string) *cobra.Command {
	var sha, reason, operator string
	var safe, allNeutral, asJSON bool
	use := op + " <unit> <item>..."
	short := map[string]string{
		"accept": "Accept items into the candidate (--safe confirms every SAFE item; NEUTRAL must be ticked per item or with the explicit --all-neutral; WARN needs --reason; CRITICAL can never be accepted)",
		"reject": "Reject items: recorded as not_allowed so the policy phase can deny or learn-block them",
		"defer":  "Defer items: they stay undecided and block finalisation unless finalised with --allow-deferred",
	}[op]
	cmd := &cobra.Command{Use: use, Short: short, Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scope := "items"
			if safe && allNeutral {
				return fmt.Errorf("use --safe and --all-neutral in separate calls")
			}
			if op != "accept" && (safe || allNeutral) {
				return fmt.Errorf("--safe and --all-neutral are only for accept")
			}
			switch {
			case safe:
				scope = "safe"
			case allNeutral:
				scope = "all_neutral"
			}
			if scope != "items" && len(args) > 1 {
				return fmt.Errorf("--%s takes no item ids", strings.ReplaceAll(scope, "_", "-"))
			}
			if scope == "items" && len(args) < 2 {
				return fmt.Errorf("name at least one item id (see `review show`), or use --safe / --all-neutral")
			}
			req := reqBase(args[0], sha, operator)
			req["op"], req["scope"], req["reason"], req["items"] = op, scope, reason, args[1:]
			if scope != "items" {
				// A bulk accept applies to what the owner SEES: fetch the list
				// now, print exactly which items are about to be accepted and
				// send that set; the daemon refuses if it differs.
				expect, err := viewedBulkSet(cmd.OutOrStdout(), *sock, args[0], sha, scope)
				if err != nil {
					return err
				}
				req["expect"] = expect
			}
			reply, raw, err := reviewCall(*sock, "decide", req)
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "%s: recorded %d decision(s)", op, len(reply.Applied))
			if len(reply.Skipped) > 0 {
				fmt.Fprintf(w, ", %d unchanged", len(reply.Skipped))
			}
			fmt.Fprintln(w)
			renderBlockers(w, reply.Blockers)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().StringVar(&reason, "reason", "", "written reason (required for WARN; max 512 bytes)")
	cmd.Flags().StringVar(&operator, "operator", "", "trusted operator key id (default: local-root)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	if op == "accept" {
		cmd.Flags().BoolVar(&safe, "safe", false, "confirm every SAFE item (they are pre-selected but still listed and confirmed)")
		cmd.Flags().BoolVar(&allNeutral, "all-neutral", false, "EXPLICIT bulk tick of every NEUTRAL item (never the default)")
	}
	return cmd
}

// viewedBulkSet fetches the current items, prints the ones a bulk scope
// would accept and returns them in the form review.decide expects
// ("<id>:<16 hex of the evidence hash>").
func viewedBulkSet(w io.Writer, sock, unit, sha, scope string) ([]string, error) {
	req := reqBase(unit, sha, "")
	reply, _, err := reviewCall(sock, "show", req)
	if err != nil {
		return nil, err
	}
	want, label := tier.Safe, "SAFE"
	if scope == "all_neutral" {
		want, label = tier.Neutral, "NEUTRAL"
	}
	var expect []string
	var rows []reviewItemRow
	for _, it := range reply.Items {
		if it.Tier != want || it.Owner != nil {
			continue
		}
		if len(it.EvidenceHash) < 16 {
			return nil, fmt.Errorf("daemon returned an item without an evidence hash; refusing a bulk accept")
		}
		expect = append(expect, it.ID+":"+it.EvidenceHash[:16])
		rows = append(rows, it)
	}
	if len(expect) == 0 {
		return nil, fmt.Errorf("no %s items in scope: nothing to accept", label)
	}
	sort.Strings(expect)
	fmt.Fprintf(w, "Accepting these %d %s item(s) (dossier %s):\n", len(rows), label, rsan(clip(reply.Dossier, 16)))
	for _, it := range rows {
		fmt.Fprintf(w, "  %s  %s\n", rsan(it.ID), rsan(clip(itemWhat(it), 100)))
	}
	return expect, nil
}

func newReviewAddOwnCmd(sock *string) *cobra.Command {
	var sha, reason, operator string
	var asJSON bool
	root := &cobra.Command{Use: "add-own", Short: "Add an item of your own; it is tiered by the same rubric and shown with its tier (CRITICAL is refused)"}
	root.PersistentFlags().StringVar(&sha, "sha", "", "executable sha256")
	root.PersistentFlags().StringVar(&reason, "reason", "", "written reason (required)")
	root.PersistentFlags().StringVar(&operator, "operator", "", "trusted operator key id (default: local-root)")
	root.PersistentFlags().BoolVar(&asJSON, "json", false, "print raw JSON")
	add := func(use string, nargs int, short string, build func(args []string) (map[string]any, error)) {
		root.AddCommand(&cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(nargs), RunE: func(cmd *cobra.Command, args []string) error {
			own, err := build(args[1:])
			if err != nil {
				return err
			}
			own["reason"] = reason
			req := reqBase(args[0], sha, operator)
			req["own"] = own
			reply, raw, err := reviewCall(*sock, "add_own", req)
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			if len(reply.Items) == 1 {
				it := reply.Items[0]
				fmt.Fprintf(cmd.OutOrStdout(), "added %s  tier %s  %s\n", it.ID, tierLabel(it.Tier), rsan(it.Key))
				for _, r := range it.Reasons {
					fmt.Fprintf(cmd.OutOrStdout(), "    - %s\n", rsan(reasonText(r)))
				}
			}
			return nil
		}})
	}
	port := func(s string) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("port must be 1-65535")
		}
		return n, nil
	}
	add("egress <unit> <ip|domain> <port> <proto>", 4, "Allow an outbound destination", func(a []string) (map[string]any, error) {
		p, err := port(a[1])
		if err != nil {
			return nil, err
		}
		return map[string]any{"kind": "egress", "host": a[0], "port": p, "proto": a[2]}, nil
	})
	add("exec <unit> <path> <sha256>", 3, "Allow an executed binary (path + sha256)", func(a []string) (map[string]any, error) {
		return map[string]any{"kind": "exec", "path": a[0], "exec_sha256": a[1]}, nil
	})
	add("listen <unit> <port> <proto>", 3, "Allow a listening port", func(a []string) (map[string]any, error) {
		p, err := port(a[0])
		if err != nil {
			return nil, err
		}
		return map[string]any{"kind": "listen", "port": p, "proto": a[1]}, nil
	})
	add("file <unit> <read|write> <class>", 3, "Allow a file access path CLASS (for example webroot, persistence_surface)", func(a []string) (map[string]any, error) {
		return map[string]any{"kind": "file", "op": a[0], "class": a[1]}, nil
	})
	return root
}

func newReviewCheckCmd(sock *string) *cobra.Command {
	var sha string
	var allowDeferred, asJSON bool
	cmd := &cobra.Command{Use: "check <unit>", Short: "Explain every blocker that prevents finalising the review", Args: cobra.ExactArgs(1), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			req := reqBase(args[0], sha, "")
			req["allow_deferred"] = allowDeferred
			reply, raw, err := reviewCall(*sock, "check", req)
			if err != nil {
				return err
			}
			if asJSON {
				if err := writeReviewJSON(cmd.OutOrStdout(), raw); err != nil {
					return err
				}
			} else {
				renderReviewHeader(cmd.OutOrStdout(), &reply)
				if reply.OK {
					fmt.Fprintln(cmd.OutOrStdout(), "No blockers: the review can be finalised.")
				} else {
					renderBlockers(cmd.OutOrStdout(), reply.Blockers)
				}
			}
			if !reply.OK {
				return fmt.Errorf("review cannot be finalised")
			}
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().BoolVar(&allowDeferred, "allow-deferred", false, "treat deferred items as deferred_not_allowed instead of blockers")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

// loadReviewKey reads the operator's Ed25519 private key. The file is
// opened ONCE (never following a symlink) and every check — regular file,
// 0600-or-stricter, owned by the invoking user, at most 4 KiB — is made on
// that open descriptor, so the file cannot be swapped between the check and
// the read. The key is used only in this process to sign; the intermediate
// buffers are zeroed.
func loadReviewKey(path string) (ed25519.PrivateKey, error) {
	f, err := openKeyFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("key file must be a regular file, not a symlink or device")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file permissions %04o are too open: chmod 600 %s", info.Mode().Perm(), path)
	}
	if err := checkKeyOwner(info); err != nil {
		return nil, err
	}
	if info.Size() > 4096 {
		return nil, fmt.Errorf("key file is larger than 4 KiB")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	defer zeroBytes(raw)
	if err != nil {
		return nil, err
	}
	if len(raw) > 4096 {
		return nil, fmt.Errorf("key file is larger than 4 KiB")
	}
	text := bytes.TrimSpace(raw)
	dec := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	defer zeroBytes(dec)
	n, err := base64.StdEncoding.Decode(dec, text)
	if err != nil {
		return nil, fmt.Errorf("base64: %w", err)
	}
	if n != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("decoded key length %d != %d", n, ed25519.PrivateKeySize)
	}
	key := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(key, dec[:n])
	return key, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// stdinIsTerminal reports whether in is an interactive terminal.
func stdinIsTerminal(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// renderCandidateSummary prints what the owner is about to sign: counts by
// tier and disposition, and every accepted WARN or NEUTRAL item with its
// mode and reason (SAFE items are only counted; CRITICAL cannot be present).
func renderCandidateSummary(w io.Writer, c *review.Candidate) {
	fmt.Fprintf(w, "About to SIGN review candidate v%d of %s (sha256 %s)\n  signer %s  hash %s\n", c.Revision, rsan(c.Unit), rsan(c.SHA256), rsan(c.Signer), rsan(c.Hash))
	fmt.Fprintf(w, "  accepted %d  owner-added %d  rejected (not_allowed) %d  deferred (deferred_not_allowed) %d\n", len(c.Accepted), len(c.OwnerAdded), len(c.Rejected), len(c.Deferred))
	for _, t := range []string{"SAFE", "NEUTRAL", "WARN"} {
		fmt.Fprintf(w, "  %-8s accepted %d  not_allowed %d  deferred_not_allowed %d\n", t, c.Counts[t+":accepted"], c.Counts[t+":not_allowed"], c.Counts[t+":deferred_not_allowed"])
	}
	items := append(append([]review.CandItem(nil), c.Accepted...), c.OwnerAdded...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Tier > items[j].Tier })
	for _, it := range items {
		if it.Tier != tier.Warn && it.Tier != tier.Neutral {
			continue
		}
		what := it.Key
		if d := it.Evidence["dest"]; d != "" && it.Kind == tier.KindEgress {
			what = d
		}
		fmt.Fprintf(w, "  ACCEPT %-7s %s  %s  [%s]", it.Tier.String(), rsan(it.ID), rsan(clip(what, 80)), rsan(string(it.Mode)))
		if it.Reason != "" {
			fmt.Fprintf(w, "  reason: %s", rsan(it.Reason))
		}
		fmt.Fprintln(w)
	}
	for _, grp := range []struct {
		name  string
		items []review.CandItem
	}{{"NOT ALLOWED", c.Rejected}, {"DEFERRED (not allowed)", c.Deferred}} {
		for _, it := range grp.items {
			fmt.Fprintf(w, "  %s %-7s %s  %s\n", grp.name, it.Tier.String(), rsan(it.ID), rsan(clip(it.Key, 80)))
		}
	}
}

func newReviewFinalizeCmd(sock *string) *cobra.Command {
	var sha, keyPath, signer string
	var allowDeferred, asJSON, yes bool
	cmd := &cobra.Command{Use: "finalize <unit>", Short: "Produce the signed, versioned, immutable review candidate (the key is read here and never sent to the daemon)", Args: cobra.ExactArgs(1), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := loadReviewKey(keyPath)
			if err != nil {
				return err
			}
			defer zeroBytes(key)
			req := reqBase(args[0], sha, "")
			req["allow_deferred"], req["signer"] = allowDeferred, signer
			prep, _, err := reviewCall(*sock, "prepare", req)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if prep.Candidate == nil {
				renderBlockers(w, prep.Blockers)
				return fmt.Errorf("review cannot be finalised")
			}
			c := *prep.Candidate
			// Show exactly what is about to be signed and require a deliberate
			// confirmation: signing is the one act that cannot be taken back.
			renderCandidateSummary(w, &c)
			if !yes {
				if !stdinIsTerminal(cmd.InOrStdin()) {
					return fmt.Errorf("refusing to sign without confirmation: read the summary above and re-run with --yes")
				}
				fmt.Fprint(w, "Type 'yes' to sign this candidate: ")
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if strings.TrimSpace(line) != "yes" {
					return fmt.Errorf("not confirmed: nothing was signed")
				}
			}
			if err := c.Sign(key); err != nil {
				return err
			}
			if c.Hash != prep.Candidate.Hash {
				return fmt.Errorf("candidate hash differs from the daemon's; refusing to sign")
			}
			req["hash"], req["signature"] = c.Hash, c.Signature
			fin, raw, err := reviewCall(*sock, "finalize", req)
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(w, raw)
			}
			if fin.Candidate == nil {
				return fmt.Errorf("daemon returned no candidate")
			}
			renderFinalised(w, fin.Candidate)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().StringVar(&keyPath, "key", "", "operator Ed25519 private key file (0600, owned by you; never sent to the daemon)")
	cmd.Flags().StringVar(&signer, "signer", "", "trusted key id of that key (in /etc/xhelix/behavior/trusted-keys.d)")
	cmd.Flags().BoolVar(&allowDeferred, "allow-deferred", false, "finalise with deferred items recorded as deferred_not_allowed")
	cmd.Flags().BoolVar(&yes, "yes", false, "sign without the interactive confirmation (the summary is still printed)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	_ = cmd.MarkFlagRequired("key")
	_ = cmd.MarkFlagRequired("signer")
	return cmd
}

func renderFinalised(w io.Writer, fc *review.Candidate) {
	fmt.Fprintf(w, "Finalised review candidate v%d of %s (sha256 %s)\n", fc.Revision, rsan(fc.Unit), rsan(fc.SHA256))
	fmt.Fprintf(w, "  hash       %s\n  previous   %s\n  signer     %s\n  machine    %s\n", rsan(fc.Hash), rsan(rdash(fc.PreviousHash)), rsan(fc.Signer), rsan(fc.MachineID))
	fmt.Fprintf(w, "  accepted %d  owner-added %d  not_allowed %d  deferred_not_allowed %d\n", len(fc.Accepted), len(fc.OwnerAdded), len(fc.Rejected), len(fc.Deferred))
	fmt.Fprintln(w, "This is a candidate only: nothing was enforced or applied.")
}

func newReviewHistoryCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "history <unit>", Short: "List the finalised review candidates of a unit (versions and their hash chain)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reply, raw, err := reviewCall(*sock, "history", reqBase(args[0], sha, ""))
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			renderReviewHistory(cmd.OutOrStdout(), &reply)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func readPub(arg string) (ed25519.PublicKey, error) {
	if raw, err := os.ReadFile(arg); err == nil {
		return review.ParsePublicKey(string(raw))
	}
	return review.ParsePublicKey(arg)
}

func newReviewVerifyCmd(sock *string) *cobra.Command {
	var pubArg, machine, logDir, unit string
	var chain, asJSON bool
	cmd := &cobra.Command{Use: "verify [candidate.json]", Short: "Verify a candidate offline (no daemon): hash and Ed25519 signature; --chain also its version chain. --log-dir verifies a decision log; --unit asks the daemon", Args: cobra.MaximumNArgs(1), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			w := cmd.OutOrStdout()
			switch {
			case logDir != "":
				res, err := review.VerifyLog(logDir)
				if err != nil {
					return err
				}
				fmt.Fprintf(w, "decision log %s: ok=%v records=%d last_seq=%d %s\n", rsan(logDir), res.OK, res.Records, res.LastSeq, rsan(res.Error))
				if !res.OK {
					return fmt.Errorf("decision log verification FAILED")
				}
				return nil
			case unit != "":
				reply, raw, err := reviewCall(*sock, "verify", reqBase(unit, "", ""))
				if err != nil {
					return err
				}
				if asJSON {
					return writeReviewJSON(w, raw)
				}
				fmt.Fprintf(w, "daemon verification of %s: ok=%v\n", rsan(unit), reply.OK)
				if reply.Verify != nil {
					fmt.Fprintf(w, "  decision log ok=%v records=%d %s\n", reply.Verify.DecisionLog.OK, reply.Verify.DecisionLog.Records, rsan(reply.Verify.DecisionLog.Error))
					for _, c := range reply.Verify.Chains {
						fmt.Fprintf(w, "  candidates %s ok=%v versions=%d\n", rsan(filepath.Base(c.Dir)), c.OK, c.Versions)
						for _, e := range c.Errors {
							fmt.Fprintf(w, "    ! %s\n", rsan(e))
						}
					}
				}
				if !reply.OK {
					return fmt.Errorf("review verification FAILED")
				}
				return nil
			}
			if len(args) != 1 || pubArg == "" {
				return fmt.Errorf("usage: review verify <candidate.json> --pub <public key file or base64> [--chain] [--machine <id>]")
			}
			pub, err := readPub(pubArg)
			if err != nil {
				return err
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			c, err := review.ParseCandidate(f)
			if err != nil {
				return err
			}
			if err := c.VerifySignature(pub); err != nil {
				fmt.Fprintf(w, "FAILED: %s\n", rsan(err.Error()))
				return fmt.Errorf("candidate verification FAILED")
			}
			if err := c.ValidateContent(); err != nil {
				fmt.Fprintf(w, "FAILED: signed content violates the review rules: %s\n", rsan(err.Error()))
				return fmt.Errorf("candidate verification FAILED")
			}
			if machine != "" && c.MachineID != machine && c.MachineID != "machine:"+machine {
				fmt.Fprintf(w, "FAILED: candidate is bound to machine %s, not %s\n", rsan(c.MachineID), rsan(machine))
				return fmt.Errorf("candidate verification FAILED")
			}
			fmt.Fprintf(w, "OK: candidate v%d of %s (sha256 %s)\n  hash %s\n  signer %s  signature valid\n  machine %s  prepared %s\n  accepted %d  owner-added %d  not_allowed %d  deferred_not_allowed %d\n",
				c.Revision, rsan(c.Unit), rsan(c.SHA256), rsan(c.Hash), rsan(c.Signer), rsan(c.MachineID), c.PreparedAt.Format(time.RFC3339), len(c.Accepted), len(c.OwnerAdded), len(c.Rejected), len(c.Deferred))
			if chain {
				rep := review.VerifyChain(filepath.Dir(args[0]), pub)
				fmt.Fprintf(w, "  chain %s: ok=%v versions=%d head=%s\n", rsan(filepath.Dir(args[0])), rep.OK, rep.Versions, rsan(rdash(rep.Head)))
				for _, e := range rep.Errors {
					fmt.Fprintf(w, "    ! %s\n", rsan(e))
				}
				if !rep.OK {
					return fmt.Errorf("candidate chain verification FAILED")
				}
			}
			return nil
		}}
	cmd.Flags().StringVar(&pubArg, "pub", "", "operator public key (file or base64)")
	cmd.Flags().StringVar(&machine, "machine", "", "also require the candidate to be bound to this machine id")
	cmd.Flags().BoolVar(&chain, "chain", false, "verify every candidate in the file's directory and their previous_hash links")
	cmd.Flags().StringVar(&logDir, "log-dir", "", "verify a decision-log directory instead (offline)")
	cmd.Flags().StringVar(&unit, "unit", "", "ask the daemon to verify this unit's decision log and candidate chains")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON (with --unit)")
	return cmd
}

// ---- rendering (every string through rsan) ----

func renderReviewHeader(w io.Writer, r *reviewReply) {
	fmt.Fprintf(w, "Unit %s  sha256 %s  rubric %s\n", rsan(r.Unit), rsan(r.SHA256), rsan(r.Rubric))
	if r.Meta != nil {
		fmt.Fprintf(w, "Review %s  started %s by %s  bound to %s\n", rsan(r.Meta.ID), r.Meta.StartedAt.Format(time.RFC3339), rsan(r.Meta.StartedBy), rsan(r.Meta.MachineID))
	} else {
		fmt.Fprintln(w, "Review: none active")
	}
	if rd := r.Readiness; rd != nil {
		state := "NOT READY"
		if rd.Ready {
			state = "READY"
		}
		fmt.Fprintf(w, "Readiness %s: %.2f days elapsed, %d complete active days (observed %d), %d incomplete / %d excluded windows\n", state, rd.DaysElapsed, rd.ActiveDays, rd.ObservedDays, rd.IncompleteWindows, rd.ExcludedWindows)
		for _, b := range rd.Blockers {
			fmt.Fprintf(w, "  ! %s\n", rsan(b))
		}
	}
	if len(r.OtherSHAs) > 1 {
		fmt.Fprintf(w, "Other learned binaries: %s\n", rsan(strings.Join(r.OtherSHAs, ", ")))
	}
}

func renderBlockers(w io.Writer, bs []review.Blocker) {
	if len(bs) == 0 {
		return
	}
	fmt.Fprintf(w, "Blockers (%d):\n", len(bs))
	for _, b := range bs {
		fmt.Fprintf(w, "  ! [%s] %s\n", rsan(b.Code), rsan(b.Message))
		if len(b.Items) > 0 {
			fmt.Fprintf(w, "      items: %s\n", rsan(strings.Join(b.Items, " ")))
		}
	}
}

func reasonText(r tier.Reason) string {
	s := r.Signal
	if r.Value != "" {
		s += " = " + r.Value
	}
	return s + " [" + r.Effect + "]"
}

func mark(it reviewItemRow) string {
	switch it.Status {
	case review.StatusLocked:
		return "LOCKED"
	case review.StatusAccepted:
		return "[A]"
	case review.StatusRejected:
		return "[R]"
	case review.StatusDeferred:
		return "[D]"
	case review.StatusStale:
		return "[!]"
	}
	if it.Preselected {
		return "[x]" // SAFE: pre-selected, confirm with `accept --safe`
	}
	return "[ ]"
}

func itemWhat(it reviewItemRow) string {
	ev := it.Evidence
	s := it.Key
	if d := ev["dest"]; d != "" && it.Kind == tier.KindEgress {
		s = d
	}
	if n := ev["names"]; n != "" {
		s += " names=" + n
	}
	if n := ev["snis"]; n != "" {
		s += " sni=" + n
	}
	return s
}

func itemBytes(it reviewItemRow) string {
	out, in := ev(it, "bytes_out"), ev(it, "bytes_in")
	if out == "" && in == "" {
		return "-"
	}
	return rdash(out) + "/" + rdash(in)
}

func ev(it reviewItemRow, k string) string { return it.Evidence[k] }

func renderReviewShow(w io.Writer, r *reviewReply, details bool) {
	renderReviewHeader(w, r)
	fmt.Fprintf(w, "Items: SAFE %d  NEUTRAL %d  WARN %d  CRITICAL %d   |  undecided %d  accepted %d  rejected %d  deferred %d  needs_review %d  locked %d\n",
		r.Counts["SAFE"], r.Counts["NEUTRAL"], r.Counts["WARN"], r.Counts["CRITICAL"], r.Status["undecided"], r.Status["accepted"], r.Status["rejected"], r.Status["deferred"], r.Status["needs_review"], r.Status["locked"])
	fmt.Fprintln(w, "Legend: [x] SAFE pre-selected (confirm with --safe)  [ ] needs your decision (NEUTRAL: tick each; WARN: reason)  [A]ccepted [R]ejected [D]eferred [!] needs review again  LOCKED = CRITICAL, never allowed")
	if r.Dossier != "" {
		fmt.Fprintf(w, "Dossier %s\n", rsan(r.Dossier))
	}
	renderBlockers(w, r.Blockers)
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", rsan(n))
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEL\tID\tTIER\tKIND\tITEM\tBYTES(out/in)\tDAYS\tBADGES")
	for _, it := range r.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", mark(it), rsan(it.ID), tierLabel(it.Tier), rsan(string(it.Kind)), rsan(clip(itemWhat(it), 70)),
			rsan(itemBytes(it)), rsan(rdash(ev(it, "active_days"))), rsan(rdash(strings.Join(it.Badges, ","))))
	}
	tw.Flush()
	for _, it := range r.Items {
		showAll := details || it.Tier >= tier.Warn || it.Status == review.StatusStale
		if !showAll && it.Decision == nil {
			continue
		}
		fmt.Fprintf(w, "\n%s  %s  %s\n", rsan(it.ID), tierLabel(it.Tier), rsan(it.Key))
		if it.Locked {
			fmt.Fprintln(w, "    LOCKED — NEVER ALLOWED: CRITICAL items cannot be accepted. Investigate the learning incident"+incident(it)+"; release it through the signed path; the item must re-tier.")
		}
		if it.Status == review.StatusStale {
			fmt.Fprintf(w, "    NEEDS REVIEW AGAIN: the earlier decision no longer applies (%s)\n", rsan(it.StaleReason))
		}
		if !it.FirstSeen.IsZero() {
			fmt.Fprintf(w, "    first seen %s  last seen %s\n", it.FirstSeen.Format("2006-01-02"), it.LastSeen.Format("2006-01-02"))
		}
		if showAll {
			for _, rs := range it.Reasons {
				fmt.Fprintf(w, "    - %s\n", rsan(reasonText(rs)))
			}
		}
		if d := it.Decision; d != nil {
			fmt.Fprintf(w, "    decision: %s (%s) by %s at %s tier-then %s", rsan(string(d.Action)), rsan(string(d.Mode)), rsan(d.DecidedBy), d.DecidedAt.Format(time.RFC3339), d.Tier.String())
			if d.Reason != "" {
				fmt.Fprintf(w, "  reason: %s", rsan(d.Reason))
			}
			fmt.Fprintln(w)
		}
	}
}

func incident(it reviewItemRow) string {
	if it.IncidentID != "" {
		return " " + rsan(it.IncidentID)
	}
	return ""
}

func renderReviewHistory(w io.Writer, r *reviewReply) {
	fmt.Fprintf(w, "Review history of %s\n", rsan(r.Unit))
	if r.Active && r.Meta != nil {
		fmt.Fprintf(w, "Active review %s started %s (not finalised)\n", rsan(r.Meta.ID), r.Meta.StartedAt.Format(time.RFC3339))
	}
	if len(r.History) == 0 {
		fmt.Fprintln(w, "No finalised candidates.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "REV\tSHA256\tPREPARED\tSIGNER\tACCEPTED\tNOT_ALLOWED\tHASH\tPREVIOUS")
	for _, h := range r.History {
		fmt.Fprintf(tw, "v%d\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n", h.Revision, rsan(clip(h.SHA256, 12)), h.PreparedAt.Format("2006-01-02 15:04"), rsan(h.Signer),
			h.Counts["accepted"], h.Counts["not_allowed"], rsan(clip(h.Hash, 16)), rsan(rdash(clip(h.PreviousHash, 16))))
	}
	tw.Flush()
}
