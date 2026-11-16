//go:build linux

package runtimeinterop_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/recordwindow"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const bootID = "01234567-89ab-cdef-0123-456789abcdef"
const workflow = "job<>&\u2028"

func rootDir(t *testing.T) string {
	t.Helper()
	_, f, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("source path unavailable")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(f), "../.."))
}
func executable(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv("XHELIX_REQUIRE_FOREIGN_SDK") == "1" {
			t.Fatal(err)
		}
		t.Skipf("optional foreign SDK tool absent: %s", name)
	}
	return p
}
func sdk(t *testing.T, ctx context.Context, language string) *exec.Cmd {
	t.Helper()
	root := rootDir(t)
	switch language {
	case "python":
		tool := executable(t, "python3")
		check := exec.CommandContext(ctx, tool, "-c", "import cryptography")
		if err := check.Run(); err != nil {
			if os.Getenv("XHELIX_REQUIRE_FOREIGN_SDK") == "1" {
				t.Fatal("Python cryptography required", err)
			}
			t.Skip("optional Python cryptography unavailable")
		}
		return exec.CommandContext(ctx, tool, filepath.Join(root, "sdk/python/fixture.py"))
	case "node":
		return exec.CommandContext(ctx, executable(t, "node"), filepath.Join(root, "sdk/node/fixture.js"))
	}
	t.Fatal("unsupported SDK fixture")
	return nil
}
func key() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32)) }
func TestForeignRuntimeCanonicalSignatures(t *testing.T) {
	for _, language := range []string{"python", "node"} {
		t.Run(language, func(t *testing.T) {
			for _, kind := range []string{"secret", "database", "http"} {
				t.Run(kind, func(t *testing.T) {
					f := runtimecontext.Frame{Version: 1, NodeID: "node<>&\u2028", BootID: bootID, Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}, Generation: 9007199254740993, Process: workloadidentity.ProcessRef{PID: 42, StartBootNS: 9007199254740995, CgroupID: math.MaxUint64}, Session: strings.Repeat("a", 32), Sequence: 9007199254741001, EventBootNS: math.MaxUint64 - 1, Stage: "operation", Context: runtimecontext.Context{ID: strings.Repeat("b", 32), BeginSequence: 1, Kind: "job", Workflow: workflow, Module: "orders"}}
					switch kind {
					case "secret":
						f.Operation = &runtimecontext.Operation{ID: strings.Repeat("c", 32), Kind: "secret", Outcome: "success", Secret: &runtimecontext.Secret{ID: "db<>&/reader", Purpose: "query", Provider: "broker"}}
					case "database":
						f.Scope.Role = ""
						f.Operation = &runtimecontext.Operation{ID: strings.Repeat("c", 32), Kind: "database", Outcome: "success", Database: &runtimecontext.Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT", RowsKnown: true, RowsKind: "consumed", ResultState: "complete", Rows: math.MaxUint64, BytesKnown: true, Bytes: 9007199254740993}}
					case "http":
						f.Stage = "end"
						f.Context.Kind = "request"
						f.EndOutcome = "success"
						f.HTTP = &runtimecontext.HTTPResponse{Status: 204, StatusSource: "explicit", HandlerReturned: true, BytesKnown: true, ContentLengthKnown: true}
					}
					expected, err := runtimecontext.Sign(f, "adapter", key())
					if err != nil {
						t.Fatal(err)
					}
					request := map[string]any{"mode": "sign", "frame": f, "signer": "adapter", "seed": base64.StdEncoding.EncodeToString(key().Seed())}
					raw, err := json.Marshal(request)
					if err != nil {
						t.Fatal(err)
					}
					raw = append(raw, '\n')
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					cmd := sdk(t, ctx, language)
					cmd.Stdin = bytes.NewReader(raw)
					var stderr bytes.Buffer
					cmd.Stderr = &stderr
					got, err := cmd.Output()
					if err != nil {
						t.Fatalf("%s sign fixture: %v: %s", language, err, stderr.String())
					}
					if len(got) > runtimecontext.MaxFrame {
						t.Fatal("oversized fixture output")
					}
					var signed runtimecontext.SignedFrame
					if err := json.Unmarshal(got, &signed); err != nil {
						t.Fatal(err)
					}
					left, _ := json.Marshal(expected)
					right, _ := json.Marshal(signed)
					if !bytes.Equal(left, right) {
						t.Fatalf("foreign signature or canonical uint64/escaping differs (%s):\nGo %s\nSDK %s", kind, left, right)
					}
				})
			}
		})
	}
}

type received struct {
	events []*model.Event
	frames []runtimecontext.SignedFrame
	err    error
}

func TestForeignRuntimeCredentialBoundSessions(t *testing.T) {
	for _, language := range []string{"python", "node"} {
		for _, mode := range []string{"normal", "violation"} {
			t.Run(language+"/"+mode, func(t *testing.T) {
				violation := mode == "violation"
				prepareTransport(t, language)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				dir, err := os.MkdirTemp("", "xh-sdk-")
				if err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(dir)
				path := filepath.Join(dir, "socket")
				listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				listener.SetDeadline(time.Now().Add(20 * time.Second))
				cmd := sdk(t, ctx, language)
				stdin, err := cmd.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				var stdout, stderr bytes.Buffer
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() {
					cancel()
					if cmd.ProcessState == nil {
						_ = cmd.Process.Kill()
						_ = cmd.Wait()
					}
				}()
				scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}
				ref := workloadidentity.ProcessRef{PID: uint32(cmd.Process.Pid), StartBootNS: 10, CgroupID: 99}
				generation := uint64(9007199254740993)
				deployKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x24}, 32))
				registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(dir, "identity.json"), NodeID: "node", BootID: bootID, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: deployKey.Public().(ed25519.PublicKey), Floors: []workloadidentity.Floor{{Scope: scope, BootID: bootID, CgroupIDs: []uint64{99}}}}}}})
				if err != nil {
					t.Fatal(err)
				}
				defer registry.Close()
				now := time.Now().UTC()
				intent, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: "node", BootID: bootID, Scope: scope, Generation: generation, DeploymentDigest: "sha256:" + strings.Repeat("d", 64), Role: "web", Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{ref}}, "deployer", deployKey)
				if err != nil {
					t.Fatal(err)
				}
				at, err := runtimecontext.BootNS()
				if err != nil {
					t.Fatal(err)
				}
				// Synthetic native process observation: only SDK socket credentials are
				// measured from this live child. This is not a BPF attachment/collection test.
				observed := model.NewEvent("ebpf.net", model.SeverityInfo)
				observed.PID = ref.PID
				observed.CGroupID = ref.CgroupID
				observed.UID = uint32(os.Geteuid())
				observed.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: bootID, StartBootNS: ref.StartBootNS, EventBootNS: at}
				registry.ObserveAndEnrich(&observed)
				if _, err := registry.Apply(intent); err != nil {
					t.Fatal(err)
				}
				receiver, err := runtimecontext.NewReceiver(runtimecontext.Policy{Version: 1, Signers: map[string]runtimecontext.Grant{"adapter": {PublicKey: key().Public().(ed25519.PublicKey), UIDs: []uint32{uint32(os.Geteuid())}, Scope: scope, AllowLearning: true, Modules: []runtimecontext.ModuleRule{{Module: "orders", Workflows: []string{workflow}, Secrets: []runtimecontext.Secret{{ID: "db/reader", Purpose: "query", Provider: "broker"}}}}}}}, registry)
				if err != nil {
					t.Fatal(err)
				}
				results := make(chan received, 1)
				go func() {
					result := received{}
					defer func() { results <- result }()
					c, err := listener.AcceptUnix()
					if err != nil {
						result.err = err
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(15 * time.Second))
					if err := runtimecontext.EnableCredentials(c); err != nil {
						result.err = err
						return
					}
					s, hello, err := receiver.NewSession()
					if err != nil {
						result.err = err
						return
					}
					defer s.Close()
					raw, _ := json.Marshal(hello)
					if _, err := c.Write(raw); err != nil {
						result.err = err
						return
					}
					for count := 0; count < 8; count++ {
						raw, cred, err := runtimecontext.ReceivePacket(c)
						if err != nil {
							result.err = err
							return
						}
						if cred.PID != ref.PID || cred.UID != uint32(os.Geteuid()) {
							result.err = fmt.Errorf("SDK used a proxy process or wrong UID")
							return
						}
						var signed runtimecontext.SignedFrame
						if err := json.Unmarshal(raw, &signed); err != nil {
							result.err = err
							return
						}
						if count == 0 {
							if _, err := s.Accept(raw, runtimecontext.Credentials{PID: cred.PID + 1, UID: cred.UID}); err == nil {
								result.err = fmt.Errorf("receiver accepted wrong live process credentials")
								return
							}
						}
						event, err := s.Accept(raw, cred)
						if err == nil && count == 0 {
							if _, replayErr := s.Accept(raw, cred); replayErr == nil {
								result.err = fmt.Errorf("receiver accepted replayed foreign frame")
								return
							}
						}
						ack := runtimecontext.Ack{Sequence: signed.Frame.Sequence, Accepted: err == nil}
						if err != nil {
							ack.Error = "fixture rejected"
						}
						answer, _ := json.Marshal(ack)
						if _, writeErr := c.Write(answer); writeErr != nil {
							result.err = writeErr
							return
						}
						if err != nil {
							result.err = err
							return
						}
						result.frames = append(result.frames, signed)
						if event != nil {
							result.events = append(result.events, event)
						}
						if signed.Frame.Stage == "end" {
							return
						}
					}
					result.err = fmt.Errorf("unbounded fixture session")
				}()
				config := map[string]any{"socket": path, "node_id": "node", "boot_id": bootID, "scope": scope, "generation": generation, "process": ref, "signer": "adapter", "seed": base64.StdEncoding.EncodeToString(key().Seed()), "expected_daemon_uid": os.Geteuid()}
				if err := json.NewEncoder(stdin).Encode(map[string]any{"mode": "session", "config": config, "workflow": workflow, "module": "orders", "violation": violation}); err != nil {
					t.Fatal(err)
				}
				stdin.Close()
				err = cmd.Wait()
				if err != nil {
					t.Fatalf("%s session fixture: %v (%s)", language, err, stderr.String())
				}
				select {
				case result := <-results:
					if result.err != nil {
						t.Fatal(result.err)
					}
					if len(result.events) != 4 {
						t.Fatalf("want four qualified reports, got %d", len(result.events))
					}
					for _, e := range result.events {
						a := model.AssessAttribution(*e)
						if !a.Learnable || a.Fidelity != "adapter_reported" || e.Workload.Generation != generation {
							t.Fatalf("foreign report lost scope or inflated fidelity: %+v", a)
						}
					}
					matches := 0
					for i, e := range result.events {
						if e.Tags["runtime_contract_violation"] == "true" {
							matches++
						}
						if violation && i > 0 && e.Tags["learning_exclusion"] == "" {
							t.Fatal("reported sensitive access deviation became clean learning")
						}
					}
					if violation && matches != 2 || !violation && matches != 0 {
						t.Fatalf("foreign module deviation detection mismatch: %d", matches)
					}
					assertForeignPipelineOutcome(t, registry, result.events, violation)
					if result.frames[1].Frame.Operation.ID != result.frames[2].Frame.Operation.ID || result.frames[1].Frame.Operation.Outcome != "attempt" || result.frames[2].Frame.Operation.Outcome != "success" {
						t.Fatal("foreign operation lifecycle not paired")
					}
				case <-ctx.Done():
					t.Fatal("foreign session did not terminate")
				}
				var status struct {
					OK      bool `json:"ok"`
					Reports int  `json:"reports"`
				}
				if err := json.Unmarshal(stdout.Bytes(), &status); err != nil {
					t.Fatal(err)
				}
				if !status.OK || status.Reports != 4 {
					t.Fatal("fixture did not confirm bounded completion")
				}
			})
		}
	}
}

func prepareTransport(t *testing.T, language string) {
	t.Helper()
	if language != "node" {
		return
	}
	executable(t, "g++")
	include := os.Getenv("NODE_INCLUDE_DIR")
	if include == "" {
		include = "/usr/include/node"
	}
	if _, err := os.Stat(filepath.Join(include, "node_api.h")); err != nil {
		if os.Getenv("XHELIX_REQUIRE_FOREIGN_SDK") == "1" {
			t.Fatal("Node native headers required", err)
		}
		t.Skip("optional Node native headers unavailable")
	}
	root := rootDir(t)
	source := filepath.Join(root, "sdk/node/native/packet.cc")
	artifact := filepath.Join(root, "sdk/node/build/packet.node")
	src, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	if built, err := os.Stat(artifact); err == nil && !built.ModTime().Before(src.ModTime()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, executable(t, "node"), filepath.Join(root, "sdk/node/scripts/build.js")).CombinedOutput()
	if err != nil {
		t.Fatalf("Node packet transport build failed: %v: %s", err, output)
	}
}

// assertForeignPipelineOutcome deliberately consumes the actual Receiver.Accept
// output above. No hand-constructed violation tag or mock learning gate triggers
// this proof. The dependencies mirror the production pipeline's detector freeze
// and incident admission callbacks, with all persistent state under t.TempDir().
// Intelligence readiness, native secret hooks, resource denial and production
// sensor/framework coverage are outside this local interoperability test.
func assertForeignPipelineOutcome(t *testing.T, registry *workloadidentity.Registry, events []*model.Event, violation bool) {
	t.Helper()
	cfg := baseline.ScorerConfig{BaselineDir: t.TempDir(), RequireAuthenticatedIdentity: true, WarmupHours: 1, HysteresisN: 1}
	control := baseline.NewScorer(cfg)
	agg := baseline.NewAggregator(baseline.Config{RequireAuthenticatedAttribution: true, LearningGate: control.EventLearningAllowed})
	window := recordwindow.New(filepath.Join(t.TempDir(), "record-window"))
	if err := window.SetOpen(true); err != nil {
		t.Fatal(err)
	}
	var alerts []model.Alert
	p := pipeline.Pipeline{
		RequireAuthenticatedAttribution: true,
		Workloads:                       registry,
		RecordWindow:                    window,
		BaselineAgg:                     agg,
		LearningGate:                    control.EventLearningAllowed,
		FreezeLearning:                  control.RestrictRuntimeViolation,
		Emit:                            func(a model.Alert) { alerts = append(alerts, a) },
	}
	// This clean begin remains a receiver-authenticated report whose resource
	// contract has not failed. A durable incident must block it independently of
	// the receiver's later per-execution exclusion flag.
	clean := *events[0]
	if clean.Execution == nil || !clean.Execution.LearningAllowed || clean.Tags["learning_exclusion"] != "" {
		t.Fatal("clean foreign begin fixture is not admissible")
	}
	for _, event := range events {
		p.Handle(context.Background(), *event)
	}
	state, err := control.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	expectedAlerts := 0
	if violation {
		expectedAlerts = 2
	}
	if len(alerts) != expectedAlerts {
		t.Fatalf("pipeline alerts: got %d want %d: %+v", len(alerts), expectedAlerts, alerts)
	}
	evidence := map[string]bool{}
	for _, alert := range alerts {
		if alert.RuleID != "runtime.module_sensitive_access" || alert.Mode != model.ModeDetect || alert.Action != "log" || alert.Class != 1 {
			t.Fatalf("wrong runtime detector alert: %+v", alert)
		}
		if alert.Event.Execution == nil || !alert.Event.Execution.Authenticated || alert.Event.Tags["runtime_contract_violation"] != "true" || alert.Event.Tags["learning_incident_id"] == "" || alert.Event.Tags["learning_incident_error"] != "" {
			t.Fatal("pipeline emitted unauthenticated deviation or failed to persist restriction")
		}
		evidence["runtime-report:"+alert.Event.Execution.ReportHash] = true
	}
	windows := agg.FlushAll()
	if len(windows) == 0 {
		t.Fatal("pipeline lost foreign observations")
	}
	var total uint64
	for _, w := range windows {
		total += w.Events
		if w.Subject == nil || !baseline.AuthenticatedSubject(w.Subject) || w.Subject.Fidelity != "adapter_reported" || w.Subject.Application != "app" || w.Subject.Module != "orders" {
			t.Fatalf("pipeline lost scoped foreign attribution: %+v", w.Subject)
		}
		if w.RuntimeCoverage == nil || w.RuntimeCoverage.Pending != 0 {
			t.Fatalf("runtime lifecycle remained pending: %+v", w.RuntimeCoverage)
		}
		if violation {
			if !w.LearningExcluded || !w.RuntimeCoverage.Rejected {
				t.Fatalf("deviation became clean hourly training: %+v", w)
			}
			verdict := control.Score(w, time.Now().UTC())
			if verdict == nil || !verdict.LearningFrozen {
				t.Fatal("deviation was not frozen during baseline scoring")
			}
		} else if w.LearningExcluded || w.Incomplete || w.RuntimeCoverage.Rejected || w.RuntimeCoverage.Completed != 1 {
			t.Fatalf("normal foreign execution was rejected or incomplete: %+v", w)
		}
	}
	if total != uint64(len(events)) {
		t.Fatalf("pipeline observation count got %d want %d", total, len(events))
	}
	if !violation {
		if len(state.Records) != 0 || control.EventLearningAllowed(clean) != nil {
			t.Fatal("normal foreign execution created a restriction")
		}
		return
	}
	if len(state.Records) != 1 {
		t.Fatalf("paired deviation must coalesce into one durable incident: %+v", state)
	}
	incident := state.Records[0]
	expectedScope := baseline.IncidentScope{Kind: "application", Organization: "org", Tenant: "tenant", Application: "app"}
	if incident.Scope != expectedScope || incident.DetectedRule != "runtime.module_sensitive_access" || !incident.ReleasedAt.IsZero() || len(incident.EvidenceIDs) != 2 {
		t.Fatalf("wrong durable detector restriction: %+v", incident)
	}
	for _, id := range incident.EvidenceIDs {
		if !evidence[id] {
			t.Fatalf("restriction lost foreign report hash provenance: %s", id)
		}
	}
	if control.Stats(time.Now().UTC()).Binaries != 0 {
		t.Fatal("deviation trained a normal baseline")
	}
	restarted := baseline.NewScorer(cfg)
	reloaded, err := restarted.IncidentState()
	if err != nil || len(reloaded.Records) != 1 || reloaded.Records[0].ID != incident.ID {
		t.Fatalf("restriction did not survive fresh scorer load: %+v %v", reloaded, err)
	}
	if err := restarted.EventLearningAllowed(clean); err == nil {
		t.Fatal("clean pre-deviation report bypassed durable incident after restart")
	}
	// Incident scopes intentionally omit deployment version/generation. These
	// subject-only checks verify that policy, not a real second process binding.
	replacement := *baseline.SubjectFromEvent(clean)
	replacement.Version = "sha256:" + strings.Repeat("e", 64)
	replacement.Generation++
	if restarted.LearningAllowed(&replacement, time.Now().UTC()) == nil {
		t.Fatal("deployment change cleared foreign detector restriction")
	}
	otherTenant := replacement
	otherTenant.Tenant = "other-tenant"
	if err := restarted.LearningAllowed(&otherTenant, time.Now().UTC()); err != nil {
		t.Fatalf("application incident leaked into unrelated tenant: %v", err)
	}
}
