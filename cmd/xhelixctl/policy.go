package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase P4 operator surface: signed, versioned cage policy. The signed
// review candidate (P3) is the owner's approval of content; `compile` turns
// the newest verified candidate into an immutable policy version and
// `activate` / `rollback` / `deactivate` record a SEPARATE signed
// activation. Nothing here enforces anything (that is P6) and the signing
// key is read here and never sent to the daemon. Every string that came
// from a daemon reply goes through rsan.

type policyReply struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`

	Unit    string                       `json:"unit,omitempty"`
	SHA256  string                       `json:"sha256,omitempty"`
	OK      bool                         `json:"ok,omitempty"`
	Created bool                         `json:"created,omitempty"`
	Policy  *cagepolicy.Policy           `json:"policy,omitempty"`
	List    []cagepolicy.ListEntry       `json:"list,omitempty"`
	History []cagepolicy.HistoryEntry    `json:"history,omitempty"`
	Acts    []cagepolicy.ActivationEntry `json:"activations,omitempty"`
	Diff    *cagepolicy.Diff             `json:"diff,omitempty"`
	Verify  *cagepolicy.VerifyReport     `json:"verify,omitempty"`
	Active  *cagepolicy.ActiveReport     `json:"active,omitempty"`

	Prepared   *cagepolicy.Prepared    `json:"prepared,omitempty"`
	Activation *cagepolicy.Activation  `json:"activation,omitempty"`
	State      *cagepolicy.ActiveState `json:"state,omitempty"`
	GateStatus string                  `json:"gate_status,omitempty"`
	Blockers   []string                `json:"blockers,omitempty"`
	Notes      []string                `json:"notes,omitempty"`
	Warning    string                  `json:"warning,omitempty"`
}

// policyNow is the clock the operator CLI judges a prepared activation's
// window by (tests inject a skewed one).
var policyNow = func() time.Time { return time.Now().UTC() }

func newPolicyCmd() *cobra.Command {
	var sock string
	root := &cobra.Command{Use: "policy", Short: "Signed, versioned cage policy: compile a signed review candidate into an immutable policy version and activate it with a separate signed record (nothing is enforced by this subsystem yet)"}
	root.PersistentFlags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	root.AddCommand(newPolicyCompileCmd(&sock), newPolicyShowCmd(&sock), newPolicyListCmd(&sock), newPolicyHistoryCmd(&sock), newPolicyDiffCmd(&sock),
		newPolicyActiveCmd(&sock), newPolicyVerifyCmd(&sock), newPolicyPinCmd(&sock),
		newPolicyActivationCmd(&sock, "activate"), newPolicyActivationCmd(&sock, "rollback"), newPolicyActivationCmd(&sock, "deactivate"))
	return root
}

func policyCall(sock, method string, req map[string]any) (policyReply, json.RawMessage, error) {
	raw, err := callRaw(sock, "policy."+method, req)
	if err != nil {
		return policyReply{}, nil, err
	}
	var reply policyReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return reply, raw, err
	}
	if !reply.Enabled {
		return reply, raw, fmt.Errorf("policy is not enabled: %s", rsan(rdash(reply.Reason)))
	}
	return reply, raw, nil
}

// parseVersion accepts "v3" or "3".
func parseVersion(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "v"))
	if err != nil || n < 0 || n > 1<<20 {
		return 0, fmt.Errorf("version %q: want vN", rsan(clip(s, 20)))
	}
	return n, nil
}

func newPolicyCompileCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "compile <unit>", Short: "Compile the newest verified review candidate into the next immutable policy version (does not activate it)", Args: cobra.ExactArgs(1), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			reply, raw, err := policyCall(*sock, "compile", map[string]any{"unit": args[0], "sha": sha})
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return writeReviewJSON(w, raw)
			}
			if reply.Policy == nil {
				return fmt.Errorf("daemon returned no policy")
			}
			if reply.Created {
				fmt.Fprintf(w, "Compiled policy v%d of %s from candidate v%d.\n", reply.Policy.PolicyVersion, rsan(reply.Unit), reply.Policy.Source.Revision)
			} else {
				fmt.Fprintf(w, "Candidate v%d of %s is already compiled as policy v%d (shown, nothing written).\n", reply.Policy.Source.Revision, rsan(reply.Unit), reply.Policy.PolicyVersion)
			}
			renderPolicySummary(w, reply.Policy)
			fmt.Fprintln(w, "This policy is NOT active: activation is a separate signed step (`policy activate`) and needs a shadow-gate report.")
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256 (needed when the unit has several binaries)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newPolicyShowCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "show <unit> [vN]", Short: "Show one policy version (default: the latest) with every allow entry, its tier and why it is allowed", Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			v := 0
			if len(args) == 2 {
				var err error
				if v, err = parseVersion(args[1]); err != nil {
					return err
				}
			}
			reply, raw, err := policyCall(*sock, "show", map[string]any{"unit": args[0], "sha": sha, "version": v})
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			if reply.Policy == nil {
				return fmt.Errorf("daemon returned no policy")
			}
			renderPolicySummary(cmd.OutOrStdout(), reply.Policy)
			renderPolicyEntries(cmd.OutOrStdout(), reply.Policy)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newPolicyListCmd(sock *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{Use: "list", Short: "List every unit and binary that has compiled policies and which version is active", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			reply, raw, err := policyCall(*sock, "list", map[string]any{})
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			renderPolicyList(cmd.OutOrStdout(), reply.List)
			return nil
		}}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newPolicyHistoryCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "history <unit>", Short: "List the policy versions (hash chain) and the signed activation records of a unit", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reply, raw, err := policyCall(*sock, "history", map[string]any{"unit": args[0], "sha": sha})
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			renderPolicyHistory(cmd.OutOrStdout(), &reply)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newPolicyDiffCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "diff <unit> <vA> <vB>", Short: "Show what changes from version A to version B (added, removed and changed allow entries); vA may be 0 for 'nothing'", Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := parseVersion(args[1])
			if err != nil {
				return err
			}
			b, err := parseVersion(args[2])
			if err != nil {
				return err
			}
			reply, raw, err := policyCall(*sock, "diff", map[string]any{"unit": args[0], "sha": sha, "version": a, "version_b": b})
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			if reply.Diff == nil {
				return fmt.Errorf("daemon returned no diff")
			}
			renderPolicyDiff(cmd.OutOrStdout(), reply.Diff, 100)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

func newPolicyActiveCmd(sock *string) *cobra.Command {
	var sha string
	var asJSON bool
	cmd := &cobra.Command{Use: "active [unit]", Short: "Show what is live, recomputed by the daemon from the policy files and the signed activation log only", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := map[string]any{"sha": sha}
			if len(args) == 1 {
				req["unit"] = args[0]
			}
			reply, raw, err := policyCall(*sock, "active", req)
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(cmd.OutOrStdout(), raw)
			}
			renderPolicyActive(cmd.OutOrStdout(), reply.Active)
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	return cmd
}

// newPolicyActivationCmd builds activate / rollback / deactivate: prepare
// (the daemon runs the gate and computes the diff), show exactly what will be
// signed, require a deliberate confirmation, sign locally, commit.
func newPolicyActivationCmd(sock *string, action string) *cobra.Command {
	var sha, keyPath, signer, reason string
	var yes, asJSON bool
	use, short, args := action+" <unit> <vN>", "", cobra.ExactArgs(2)
	switch action {
	case "activate":
		short = "Make a policy version live with a SEPARATE signed activation record (needs a passing shadow-gate report; the key is read here and never sent to the daemon)"
	case "rollback":
		short = "Make an OLDER policy version live again by signing a new activation record (no file is mutated; a previously live version needs no new gate)"
	default:
		use, short, args = "deactivate <unit>", "Record a signed deactivation: no policy is live for the unit afterwards (this subsystem then enforces nothing for it)", cobra.ExactArgs(1)
	}
	cmd := &cobra.Command{Use: use, Short: short, Args: args, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			version := 0
			if action != "deactivate" {
				var err error
				if version, err = parseVersion(args[1]); err != nil || version < 1 {
					return fmt.Errorf("a version vN (N >= 1) is required")
				}
			}
			if err := cagepolicy.ValidateReason(reason); err != nil {
				return fmt.Errorf("--reason: %w", err)
			}
			key, err := loadReviewKey(keyPath)
			if err != nil {
				return err
			}
			defer zeroBytes(key)
			w := cmd.OutOrStdout()
			req := map[string]any{"unit": args[0], "sha": sha, "version": version, "action": action, "reason": reason, "signer": signer}
			prep, _, err := policyCall(*sock, "activate.prepare", req)
			if err != nil {
				return err
			}
			if prep.Prepared == nil || !prep.OK {
				renderPolicyRefusal(w, &prep)
				return fmt.Errorf("%s refused: nothing was signed", action)
			}
			a := prep.Prepared.Activation
			renderPolicyActivationSummary(w, &prep)
			// the daemon is not trusted with what gets signed: every field it
			// echoes must be what was asked for, and the hash must be the
			// hash of those fields (recomputed here)
			if err := checkPreparedActivation(&prep, action, args[0], sha, version, reason, signer, policyNow()); err != nil {
				return fmt.Errorf("refusing to sign: the daemon's prepared activation does not match the request: %w", err)
			}
			if !yes {
				if !stdinIsTerminal(cmd.InOrStdin()) {
					return fmt.Errorf("refusing to sign without confirmation: read the summary above and re-run with --yes")
				}
				fmt.Fprintf(w, "Type 'yes' to sign this %s of %s: ", rsan(string(a.Action)), rsan(a.Unit))
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if strings.TrimSpace(line) != "yes" {
					return fmt.Errorf("not confirmed: nothing was signed")
				}
			}
			if err := a.Sign(key); err != nil {
				return err
			}
			if a.Hash != prep.Prepared.Activation.Hash {
				return fmt.Errorf("activation hash differs from the daemon's; refusing to sign")
			}
			done, raw, err := policyCall(*sock, "activate.commit", map[string]any{"hash": a.Hash, "signature": a.Signature, "signer": signer})
			if err != nil {
				return err
			}
			if asJSON {
				return writeReviewJSON(w, raw)
			}
			if done.Activation == nil || done.State == nil {
				return fmt.Errorf("daemon returned no activation")
			}
			renderPolicyCommitted(w, &done)
			if done.Warning != "" {
				fmt.Fprintf(w, "!! %s\n", rsan(done.Warning))
				return fmt.Errorf("RECORDED but the head write failed: run `policy verify`; do not retry")
			}
			return nil
		}}
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256")
	cmd.Flags().StringVar(&keyPath, "key", "", "operator Ed25519 private key file (0600, owned by you; never sent to the daemon)")
	cmd.Flags().StringVar(&signer, "signer", "", "trusted key id of that key (in /etc/xhelix/behavior/trusted-keys.d)")
	cmd.Flags().StringVar(&reason, "reason", "", "why (required, visible in the log, at most 512 bytes)")
	cmd.Flags().BoolVar(&yes, "yes", false, "sign without the interactive confirmation (the summary is still printed)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	_ = cmd.MarkFlagRequired("key")
	_ = cmd.MarkFlagRequired("signer")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}

// operatorUnit normalises a unit argument exactly as the daemon does.
func operatorUnit(u string) string {
	u = strings.TrimSpace(u)
	if baseline.IsWorkloadKey(u) { // registered workload: not a unit name
		return u
	}
	if !strings.HasSuffix(u, ".service") && u != "" && !strings.Contains(u, ".") {
		u += ".service"
	}
	return baseline.UnitTemplate(u)
}

// checkPreparedActivation refuses a prepared activation that is not exactly
// the one the operator asked for, whose hash is not the hash of its fields,
// whose window is not the 15-minute window starting now-ish, or that already
// carries a signature.
func checkPreparedActivation(r *policyReply, action, unitArg, shaArg string, version int, reason, signer string, now time.Time) error {
	a := r.Prepared.Activation
	if err := a.Validate(); err != nil {
		return fmt.Errorf("malformed activation: %w", err)
	}
	var bad []string
	if string(a.Action) != action {
		bad = append(bad, fmt.Sprintf("action is %q, asked for %q", clip(string(a.Action), 20), action))
	}
	if want := operatorUnit(unitArg); a.Unit != want {
		bad = append(bad, fmt.Sprintf("unit is %q, asked for %q", clip(a.Unit, 80), clip(want, 80)))
	}
	if shaArg != "" && a.SHA256 != shaArg {
		bad = append(bad, "sha256 differs from --sha")
	}
	if action != "deactivate" && a.PolicyVersion != version {
		bad = append(bad, fmt.Sprintf("policy version is v%d, asked for v%d", a.PolicyVersion, version))
	}
	if a.Reason != reason {
		bad = append(bad, "reason differs from --reason")
	}
	if a.Signer != signer {
		bad = append(bad, fmt.Sprintf("signer is %q, asked for %q", clip(a.Signer, 64), clip(signer, 64)))
	}
	if a.Hash != a.ComputeHash() {
		bad = append(bad, "the activation hash is not the hash of its fields")
	}
	if a.PolicyHash != r.Prepared.PolicyInfo.Hash || a.PolicyVersion != r.Prepared.PolicyInfo.Version {
		bad = append(bad, "the activation's policy differs from the policy summary shown")
	}
	if a.Signature != "" {
		bad = append(bad, "the daemon attached a signature")
	}
	if a.PreparedAt.After(now.Add(time.Minute)) {
		bad = append(bad, "prepared_at is in the future")
	}
	if now.After(a.ExpiresAt) {
		bad = append(bad, "the activation window has already expired")
	}
	if a.ExpiresAt.Sub(a.PreparedAt) != cagepolicy.ActivationWindow {
		bad = append(bad, "the window is not "+cagepolicy.ActivationWindow.String())
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s", strings.Join(bad, "; "))
	}
	return nil
}

// newPolicyPinCmd prints (or stores) a pin of the activation log head: the
// record count and the hash of the last record. Kept elsewhere it is the only
// thing that detects a root writer who truncates the log AND rewrites the
// head consistently. It is detection by a copy you keep, nothing more.
func newPolicyPinCmd(sock *string) *cobra.Command {
	var out string
	cmd := &cobra.Command{Use: "pin", Short: "Print the activation-log head (count + hash) as a pin; --out writes it (0400, never overwrites). Put a copy at <policy dir>/pins/head.pin to make the daemon refuse a log that regressed past it, and keep another copy elsewhere", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			reply, _, err := policyCall(*sock, "active", map[string]any{})
			if err != nil {
				return err
			}
			a := reply.Active
			if a == nil || !a.LogOK {
				return fmt.Errorf("the activation log does not verify: refusing to pin an unverified head")
			}
			raw, _ := json.Marshal(cagepolicy.LogPin{Seq: a.LogSeq, Hash: a.LogHead})
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "%s\n", raw)
			if out == "" {
				return nil
			}
			f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
			if err != nil {
				return fmt.Errorf("pin not written (an existing pin is never overwritten): %w", err)
			}
			if _, err := f.Write(raw); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			fmt.Fprintf(w, "pin written to %s (0400): seq %d. This is DETECTION by a copy kept elsewhere; wiring it to chain_mirror is a follow-up.\n", rsan(out), a.LogSeq)
			return nil
		}}
	cmd.Flags().StringVar(&out, "out", "", "write the pin to this file (0400, refuses to overwrite)")
	return cmd
}

func newPolicyVerifyCmd(sock *string) *cobra.Command {
	var pubArg, candFile, logDir, polDir, unit, sha, expectHead, gatePubArg, gateReport string
	var expectCount uint64
	var chain, asJSON, skipAttest bool
	cmd := &cobra.Command{Use: "verify [policy.json]", Short: "Verify offline (no daemon): a policy file's hash and strict form; --candidate recompiles it from its signed candidate; --chain verifies the version chain; --log-dir verifies an activation log; --unit asks the daemon", Args: cobra.MaximumNArgs(1), SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			w := cmd.OutOrStdout()
			if unit != "" {
				reply, raw, err := policyCall(*sock, "verify", map[string]any{"unit": unit, "sha": sha})
				if err != nil {
					return err
				}
				if asJSON {
					return writeReviewJSON(w, raw)
				}
				fmt.Fprintf(w, "daemon verification of %s: ok=%v\n", rsan(unit), reply.OK)
				if v := reply.Verify; v != nil {
					for _, wn := range v.Warnings {
						fmt.Fprintf(w, "  warning: %s\n", rsan(wn))
					}
				}
				if v := reply.Verify; v != nil {
					fmt.Fprintf(w, "  policy chain ok=%v versions=%d\n", v.Policies.OK, v.Policies.Versions)
					for _, e := range v.Policies.Errors {
						fmt.Fprintf(w, "    ! %s\n", rsan(e))
					}
					fmt.Fprintf(w, "  activation log ok=%v records=%d last_seq=%d %s\n", v.Log.OK, v.Log.Records, v.Log.LastSeq, rsan(v.Log.Error))
				}
				if !reply.OK {
					return fmt.Errorf("policy verification FAILED")
				}
				return nil
			}
			var pub ed25519.PublicKey
			if pubArg != "" {
				var err error
				if pub, err = readPub(pubArg); err != nil {
					return err
				}
			}
			var gatePub ed25519.PublicKey
			if gatePubArg != "" {
				var err error
				if gatePub, err = readGatePub(gatePubArg); err != nil {
					return fmt.Errorf("--gate-pub: %w", err)
				}
			}
			if gateReport != "" {
				if gatePub == nil {
					return fmt.Errorf("--gate-report needs --gate-pub (the daemon attestation key)")
				}
				return verifyGateReportFile(w, gateReport, gatePub)
			}
			if logDir != "" {
				if pub == nil {
					return fmt.Errorf("--log-dir needs --pub (activation signatures are verified)")
				}
				vc := cagepolicy.VerifyCtx{KeyFor: func(string) ed25519.PublicKey { return pub }, GateDir: filepath.Join(logDir, "gates")}
				if gatePub != nil {
					vc.GateAttest = cagepolicy.GateAttestVerifier(gatePub, "")
				}
				if expectHead != "" || expectCount > 0 {
					vc.Pin = &cagepolicy.LogPin{Seq: expectCount, Hash: expectHead}
				}
				if polDir != "" {
					vc.PolicyHash = func(u, s string, v int) (string, error) {
						ps, err := cagepolicy.ListPolicies(filepath.Join(polDir, u, s))
						if err != nil || v < 1 || v > len(ps) {
							return "", fmt.Errorf("policy not found")
						}
						return ps[v-1].Hash, nil
					}
				}
				rep, _ := cagepolicy.VerifyLog(logDir, vc)
				fmt.Fprintf(w, "activation log %s: ok=%v records=%d last_seq=%d %s\n", rsan(logDir), rep.OK, rep.Records, rep.LastSeq, rsan(rep.Error))
				for _, s := range rep.States {
					fmt.Fprintf(w, "  %s %s active=%v v%d\n", rsan(s.Unit), rsan(clip(s.SHA256, 16)), s.Active, s.PolicyVersion)
				}
				if !rep.OK {
					return fmt.Errorf("activation log verification FAILED")
				}
				if gatePub == nil && rep.Records > 0 {
					// the log holds activations that relied on gate reports; without
					// the daemon attestation key they were NOT checked for a daemon
					// attestation (a fixture-format report passes the shape checks)
					fmt.Fprintln(w, "!! ATTESTATION NOT VERIFIED: --gate-pub was not given, so the stored gate reports were not checked for a daemon attestation")
					if !skipAttest {
						return fmt.Errorf("attestation not verified: pass --gate-pub <daemon attestation key> (or --skip-attestation to accept that risk explicitly)")
					}
				}
				return nil
			}
			if len(args) != 1 {
				return fmt.Errorf("usage: policy verify <policy.json> [--candidate <candidate.json> --pub <key>] [--chain] | --log-dir <dir> --pub <key> | --unit <unit>")
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			p, err := cagepolicy.ParsePolicy(f)
			if err != nil {
				fmt.Fprintf(w, "FAILED: %s\n", rsan(err.Error()))
				return fmt.Errorf("policy verification FAILED")
			}
			if err := p.VerifyHash(); err != nil {
				fmt.Fprintf(w, "FAILED: %s\n", rsan(err.Error()))
				return fmt.Errorf("policy verification FAILED")
			}
			fmt.Fprintf(w, "OK: policy v%d of %s (sha256 %s)\n  hash %s\n  previous %s\n  source candidate v%d %s signed by %s\n",
				p.PolicyVersion, rsan(p.Unit), rsan(p.SHA256), rsan(p.Hash), rsan(rdash(p.PreviousHash)), p.Source.Revision, rsan(p.Source.CandidateHash), rsan(p.Source.Signer))
			cands := map[int]review.Candidate{}
			if candFile != "" {
				if pub == nil {
					return fmt.Errorf("--candidate needs --pub (the candidate signature is verified)")
				}
				c, err := review.LoadCandidate(candFile)
				if err == nil {
					err = c.VerifySignature(pub)
				}
				if err == nil {
					err = c.ValidateContent()
				}
				if err == nil && (c.Hash != p.Source.CandidateHash) {
					err = fmt.Errorf("candidate hash differs from the policy's source candidate")
				}
				if err == nil {
					var want cagepolicy.Policy
					if want, err = cagepolicy.Compile(c, p.PolicyVersion, p.PreviousHash); err == nil && want.Hash != p.Hash {
						err = fmt.Errorf("policy is not the compilation of its source candidate (edited or mis-compiled)")
					}
				}
				if err != nil {
					fmt.Fprintf(w, "FAILED: %s\n", rsan(err.Error()))
					return fmt.Errorf("policy verification FAILED")
				}
				cands[c.Revision] = c
				fmt.Fprintf(w, "  recompiled from candidate v%d: identical (signature of %s valid)\n", c.Revision, rsan(c.Signer))
			}
			if chain {
				var resolve func(int) (review.Candidate, error)
				if len(cands) > 0 {
					resolve = func(rev int) (review.Candidate, error) {
						if c, ok := cands[rev]; ok {
							return c, nil
						}
						return review.Candidate{}, fmt.Errorf("candidate revision %d not supplied", rev)
					}
				}
				rep := cagepolicy.VerifyPolicyChain(filepath.Dir(args[0]), resolve)
				fmt.Fprintf(w, "  chain %s: ok=%v versions=%d head=%s\n", rsan(filepath.Dir(args[0])), rep.OK, rep.Versions, rsan(rdash(rep.Head)))
				for _, e := range rep.Errors {
					fmt.Fprintf(w, "    ! %s\n", rsan(e))
				}
				if !rep.OK {
					return fmt.Errorf("policy chain verification FAILED")
				}
			}
			return nil
		}}
	cmd.Flags().StringVar(&pubArg, "pub", "", "operator public key (file or base64)")
	cmd.Flags().StringVar(&candFile, "candidate", "", "the source candidate file: verify its signature and recompile the policy from it")
	cmd.Flags().BoolVar(&chain, "chain", false, "verify every policy in the file's directory and their previous_hash links")
	cmd.Flags().StringVar(&logDir, "log-dir", "", "verify an activation-log directory instead (needs --pub)")
	cmd.Flags().StringVar(&polDir, "policy-dir", "", "with --log-dir: the versions/ directory to cross-check policy hashes against")
	cmd.Flags().StringVar(&expectHead, "expect-head", "", "with --log-dir: a previously recorded record hash that must be part of the log (with --expect-count: the record at that count)")
	cmd.Flags().Uint64Var(&expectCount, "expect-count", 0, "with --log-dir: the log must have at least this many records")
	cmd.Flags().StringVar(&gatePubArg, "gate-pub", "", "the daemon's shadow-gate attestation public key (file or base64): with --log-dir every stored gate report must carry a valid attestation by it; with --gate-report verify one report")
	cmd.Flags().BoolVar(&skipAttest, "skip-attestation", false, "with --log-dir and no --gate-pub: accept an unattested verification (still prints ATTESTATION NOT VERIFIED)")
	cmd.Flags().StringVar(&gateReport, "gate-report", "", "verify one attested gate report file offline (needs --gate-pub)")
	cmd.Flags().StringVar(&unit, "unit", "", "ask the daemon to verify this unit's policy chain and the activation log")
	cmd.Flags().StringVar(&sha, "sha", "", "executable sha256 (with --unit)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON (with --unit)")
	return cmd
}

// ---- rendering (every string through rsan) ----

func renderPolicySummary(w io.Writer, p *cagepolicy.Policy) {
	fmt.Fprintf(w, "Policy v%d of %s  sha256 %s\n  hash %s\n  previous %s\n", p.PolicyVersion, rsan(p.Unit), rsan(p.SHA256), rsan(p.Hash), rsan(rdash(p.PreviousHash)))
	fmt.Fprintf(w, "  source: candidate v%d %s signed by %s, machine %s, prepared %s\n", p.Source.Revision, rsan(p.Source.CandidateHash), rsan(p.Source.Signer), rsan(p.Source.MachineID), p.Source.PreparedAt.Format(time.RFC3339))
	fmt.Fprintf(w, "  defaults: egress %s, exec %s, listen %s (anything not listed below is DENIED)\n", rsan(p.Defaults.Egress), rsan(p.Defaults.Exec), rsan(p.Defaults.Listen))
	_, scoped := p.ListenEndpoints()
	fmt.Fprintf(w, "  allowed (kernel-enforceable once P6 loads it): egress %d  exec %d  listen %d  file %d   |  by tier: SAFE %d  NEUTRAL %d  WARN %d\n",
		len(p.Egress), len(p.Exec), len(p.Listen), len(p.Files), p.AllowedByTier["SAFE"], p.AllowedByTier["NEUTRAL"], p.AllowedByTier["WARN"])
	if n, r := p.NamedNotEnforced(), p.RecordOnly(); n > 0 || r > 0 || scoped > 0 {
		fmt.Fprintf(w, "  NOT enforced (these allow NOTHING today): %d named (domain) allows have no kernel tuple; %d inbound entries carry a peer class the consumer cannot enforce yet; %d record-only (audit) entries\n", n, scoped, r)
	}
	renderWaivers(w, p.ExerciseWaivers())
	fmt.Fprintf(w, "  not allowed: rejected %d  deferred %d  accepted-but-unmapped %d   compiler %s\n", len(p.NotAllowed), len(p.DeferredNotAllowed), len(p.Unmapped), rsan(p.CompilerVersion))
}

type polLine struct {
	kind, what string
	basis      []cagepolicy.Basis
}

func policyLines(p *cagepolicy.Policy) []polLine {
	var out []polLine
	for _, e := range p.Egress {
		what := e.Proto + " " + e.IP + ":" + strconv.Itoa(int(e.Port))
		if len(e.Names) > 0 {
			what += "  names=" + strings.Join(e.Names, ",")
		}
		if len(e.SNIs) > 0 {
			what += " sni=" + strings.Join(e.SNIs, ",")
		}
		out = append(out, polLine{"egress", what, e.Basis})
	}
	for _, e := range p.EgressNamed {
		out = append(out, polLine{"egress-name", e.Proto + " " + e.Name + ":" + strconv.Itoa(int(e.Port)) + "  (no kernel tuple: allows nothing yet)", e.Basis})
	}
	for _, e := range p.Exec {
		out = append(out, polLine{"exec", e.Path + "  sha256 " + e.SHA256, e.Basis})
	}
	for _, e := range p.Listen {
		out = append(out, polLine{"listen", e.Proto + " :" + strconv.Itoa(int(e.Port)), e.Basis})
	}
	for _, e := range p.Files {
		t := "class " + e.Class
		if e.Path != "" {
			t = "path " + e.Path
		}
		out = append(out, polLine{"file", e.Op + " " + t, e.Basis})
	}
	for _, e := range p.Records {
		out = append(out, polLine{"record", e.Key + "  (audit only)", e.Basis})
	}
	return out
}

func renderPolicyEntries(w io.Writer, p *cagepolicy.Policy) {
	for _, l := range policyLines(p) {
		top := tier.Untiered
		for _, b := range l.basis {
			if b.Tier > top {
				top = b.Tier
			}
		}
		fmt.Fprintf(w, "  ALLOW %-11s %-7s %s\n", rsan(l.kind), top.String(), rsan(clip(l.what, 120)))
		for _, b := range l.basis {
			if b.Tier == tier.Safe && b.Reason == "" {
				continue // SAFE entries are listed, their audit trail is in the JSON
			}
			fmt.Fprintf(w, "        why: item %s %s accepted [%s] by %s", rsan(b.ItemID), b.Tier.String(), rsan(string(b.Mode)), rsan(b.DecidedBy))
			if b.Reason != "" {
				fmt.Fprintf(w, "  reason: %s", rsan(clip(b.Reason, 120)))
			}
			for _, r := range b.TierReasons {
				fmt.Fprintf(w, "\n        tier reason: %s", rsan(clip(reasonText(r), 120)))
			}
			fmt.Fprintln(w)
		}
	}
	for _, u := range p.Unmapped {
		fmt.Fprintf(w, "  NOT ALLOWED (accepted but unmapped) %-7s %s  %s\n", u.Tier.String(), rsan(u.ItemID), rsan(clip(u.Why, 100)))
	}
	for _, d := range p.NotAllowed {
		fmt.Fprintf(w, "  NOT ALLOWED [%s] %-7s %s  %s\n", rsan(d.Marker), d.Tier.String(), rsan(d.ItemID), rsan(clip(d.Key, 100)))
	}
	for _, d := range p.DeferredNotAllowed {
		fmt.Fprintf(w, "  NOT ALLOWED [%s] %-7s %s  %s\n", rsan(d.Marker), d.Tier.String(), rsan(d.ItemID), rsan(clip(d.Key, 100)))
	}
}

func renderPolicyList(w io.Writer, l []cagepolicy.ListEntry) {
	if len(l) == 0 {
		fmt.Fprintln(w, "No compiled policies.")
		return
	}
	fmt.Fprintf(w, "%-34s %-18s %8s %7s %7s\n", "UNIT", "SHA256", "VERSIONS", "LATEST", "ACTIVE")
	for _, e := range l {
		act := "-"
		if e.Active > 0 {
			act = "v" + strconv.Itoa(e.Active)
		}
		if e.State == "log_unverifiable" {
			act = "UNVERIFIABLE"
		}
		fmt.Fprintf(w, "%-34s %-18s %8d %7s %7s\n", rsan(clip(e.Unit, 34)), rsan(clip(e.SHA256, 16)), e.Versions, "v"+strconv.Itoa(e.Latest), act)
		if e.State == "log_unverifiable" {
			fmt.Fprintf(w, "  ! LOG UNVERIFIABLE (fail closed): the activation state of this unit is UNKNOWN (do not read it as inactive)\n")
		}
		if e.Error != "" {
			fmt.Fprintf(w, "  ! %s\n", rsan(clip(e.Error, 200)))
		}
		if e.Warning != "" {
			fmt.Fprintf(w, "  warning: %s\n", rsan(clip(e.Warning, 200)))
		}
	}
}

func renderPolicyHistory(w io.Writer, r *policyReply) {
	fmt.Fprintf(w, "Policy history of %s (sha256 %s)\n", rsan(r.Unit), rsan(r.SHA256))
	for _, h := range r.History {
		act := ""
		if h.Active {
			act = "  <-- ACTIVE"
		}
		fmt.Fprintf(w, "  v%d  candidate v%d signed by %s  created %s  hash %s  previous %s%s\n", h.PolicyVersion, h.CandidateRev, rsan(h.Signer), h.CreatedAt.Format(time.RFC3339), rsan(clip(h.Hash, 16)), rsan(rdash(clip(h.PreviousHash, 16))), act)
	}
	if len(r.Acts) == 0 {
		fmt.Fprintln(w, "No activation records: nothing has ever been live.")
	}
	for _, a := range r.Acts {
		fmt.Fprintf(w, "  #%d %s %-10s v%d by %s  reason: %s  gate %s\n", a.Seq, a.Time.Format(time.RFC3339), rsan(string(a.Action)), a.Version, rsan(a.Signer), rsan(clip(a.Reason, 100)), rsan(rdash(clip(a.GateHash, 12))))
	}
}

func renderPolicyDiff(w io.Writer, d *cagepolicy.Diff, limit int) {
	from := "nothing"
	if d.From > 0 {
		from = "v" + strconv.Itoa(d.From)
	}
	fmt.Fprintf(w, "Diff %s -> v%d: %d added, %d removed, %d changed, %d newly not allowed, %d no longer listed as not allowed\n", from, d.To, len(d.Added), len(d.Removed), len(d.Changed), len(d.NotAllowedNew), len(d.NotAllowedGone))
	n := 0
	emit := func(s string) {
		n++
		if n <= limit {
			fmt.Fprintf(w, "  %s\n", s)
		} else if n == limit+1 {
			fmt.Fprintln(w, "  ... (more entries not shown; use --json)")
		}
	}
	notEnforced := func(kind string) string {
		if kind == "egress_named" || kind == "record" {
			return "  [NOT ENFORCED: allows nothing today]"
		}
		return ""
	}
	nn := 0
	for _, a := range append(append([]cagepolicy.DiffEntry(nil), d.Added...), d.Removed...) {
		if notEnforced(a.Kind) != "" {
			nn++
		}
	}
	if nn > 0 {
		fmt.Fprintf(w, "  %d of these entries are NOT ENFORCED by the kernel cage (named / record-only): they allow nothing today\n", nn)
	}
	for _, a := range d.Added {
		emit(fmt.Sprintf("+ %-11s %-7s %s%s", rsan(a.Kind), a.Tier.String(), rsan(clip(a.Entry, 110)), notEnforced(a.Kind)))
	}
	for _, a := range d.Removed {
		emit(fmt.Sprintf("- %-11s %-7s %s%s", rsan(a.Kind), a.Tier.String(), rsan(clip(a.Entry, 110)), notEnforced(a.Kind)))
	}
	for _, c := range d.Changed {
		emit(fmt.Sprintf("~ %-11s %s  (tier, mode or reasons changed)", rsan(c.Kind), rsan(clip(c.Entry, 100))))
	}
	for _, s := range d.NotAllowedNew {
		emit("! now not allowed: " + rsan(clip(s, 110)))
	}
}

func renderPolicyActive(w io.Writer, a *cagepolicy.ActiveReport) {
	if a == nil {
		fmt.Fprintln(w, "No report.")
		return
	}
	fmt.Fprintf(w, "Activation log ok=%v last_seq=%d head=%s\n", a.LogOK, a.LogSeq, rsan(rdash(clip(a.LogHead, 20))))
	if a.State != "" {
		fmt.Fprintf(w, "State: %s\n", rsan(a.State))
	}
	for _, wn := range a.Warnings {
		fmt.Fprintf(w, "  warning: %s\n", rsan(clip(wn, 300)))
	}
	if len(a.States) == 0 {
		fmt.Fprintln(w, "No policy is active; no policy is being enforced by this subsystem (P6, the kernel cage wiring, is not built). This says nothing about what any cage currently allows.")
	}
	for _, s := range a.States {
		if s.Active {
			fmt.Fprintf(w, "  %s %s  ACTIVE v%d hash %s since %s by %s\n", rsan(s.Unit), rsan(clip(s.SHA256, 16)), s.PolicyVersion, rsan(clip(s.PolicyHash, 16)), s.Since.Format(time.RFC3339), rsan(s.Signer))
		} else {
			fmt.Fprintf(w, "  %s %s  not active (deactivated %s); this subsystem enforces nothing for it\n", rsan(s.Unit), rsan(clip(s.SHA256, 16)), s.Since.Format(time.RFC3339))
		}
	}
	if a.Policy != nil {
		renderPolicySummary(w, a.Policy)
	}
}

func renderPolicyRefusal(w io.Writer, r *policyReply) {
	status := r.GateStatus
	if status == "" {
		status = "refused"
	}
	fmt.Fprintf(w, "REFUSED: gate status %s\n", rsan(status))
	for _, b := range r.Blockers {
		fmt.Fprintf(w, "  ! %s\n", rsan(clip(b, 300)))
	}
}

func renderPolicyActivationSummary(w io.Writer, r *policyReply) {
	p, a := r.Prepared, r.Prepared.Activation
	fmt.Fprintf(w, "About to SIGN %s of %s (sha256 %s)\n  policy v%d  hash %s\n  source candidate v%d %s\n  signer %s  reason: %s\n  activation hash %s  valid %s\n",
		rsan(string(a.Action)), rsan(a.Unit), rsan(a.SHA256), a.PolicyVersion, rsan(a.PolicyHash), p.PolicyInfo.CandidateRev, rsan(p.PolicyInfo.CandidateHash), rsan(a.Signer), rsan(a.Reason), rsan(a.Hash), cagepolicy.ActivationWindow)
	fmt.Fprintf(w, "  machine %s  prepared %s  expires %s\n  previous activation %s  gate report %s\n", rsan(a.MachineID), a.PreparedAt.Format(time.RFC3339), a.ExpiresAt.Format(time.RFC3339), rsan(rdash(a.PreviousHash)), rsan(rdash(a.GateReportHash)))
	fmt.Fprintf(w, "  kernel-enforceable entries %d  |  by tier: SAFE %d  NEUTRAL %d  WARN %d  |  not allowed %d  accepted-but-unmapped %d\n", p.PolicyInfo.EnforcedEntries, p.PolicyInfo.AllowedByTier["SAFE"], p.PolicyInfo.AllowedByTier["NEUTRAL"], p.PolicyInfo.AllowedByTier["WARN"], p.PolicyInfo.NotAllowed, p.PolicyInfo.Unmapped)
	if i := p.PolicyInfo; i.NamedNotEnforced > 0 || i.ListenPeerScopedNotEnforced > 0 || i.RecordOnly > 0 {
		fmt.Fprintf(w, "  NOT enforced by the kernel cage (they allow NOTHING today): %d named (domain) allows, %d peer-scoped inbound entries, %d record-only entries\n", i.NamedNotEnforced, i.ListenPeerScopedNotEnforced, i.RecordOnly)
	}
	renderWaivers(w, p.PolicyInfo.ExerciseWaivers)
	if p.Current != nil && p.Current.Active {
		fmt.Fprintf(w, "  currently active: v%d (since %s)\n", p.Current.PolicyVersion, p.Current.Since.Format(time.RFC3339))
	} else {
		fmt.Fprintln(w, "  currently active: nothing")
	}
	fmt.Fprintf(w, "  gate: %s\n", rsan(rdash(p.GateStatus)))
	if g := p.Gate; g != nil {
		fmt.Fprintf(w, "    shadow %s .. %s (%.1f days)  zero-loss %v  critical %d  result %s  attestation %s\n", g.ShadowStart.Format(time.RFC3339), g.ShadowEnd.Format(time.RFC3339), g.Days, g.ZeroLoss, g.CriticalCount, rsan(string(g.Result)), rsan(g.Attestation))
	}
	if p.Diff != nil {
		renderPolicyDiff(w, p.Diff, 40)
	}
}

func renderPolicyCommitted(w io.Writer, r *policyReply) {
	a, s := r.Activation, r.State
	fmt.Fprintf(w, "Recorded %s of %s (sha256 %s): policy v%d\n  activation %s  signer %s\n", rsan(string(a.Action)), rsan(a.Unit), rsan(a.SHA256), a.PolicyVersion, rsan(a.Hash), rsan(a.Signer))
	if s.Active {
		fmt.Fprintf(w, "  now ACTIVE: v%d. This records the owner's activation; enforcement is a later phase (P6) and nothing was changed in the kernel.\n", s.PolicyVersion)
	} else {
		fmt.Fprintln(w, "  now NOT active: no policy is active for this unit. This subsystem enforces nothing (P6 is not built); it does not establish any default-deny cage.")
	}
}
