//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/secretrelease"
)

func daemonTestState(a Approval) secretrelease.ConfinementBindingState {
	b := a.Binding.Approval
	s := secretrelease.ConfinementBindingState{Version: 2, Instance: strings.Repeat("a", 64), NodeID: b.Binding.NodeID, BootID: b.Binding.BootID, Revision: b.ExpectedRevision + 1, Records: []secretrelease.ConfinementBindingRecord{{Admission: a.Binding, AdmittedRevision: b.ExpectedRevision + 1, AdmittedAt: time.Now().UTC()}}}
	s.Hash = secretrelease.ConfinementBindingStateHash(s)
	return s
}
func daemonTestServer(t *testing.T, handler localapi.Handler) (string, *localapi.Server) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected root daemon IPC requires root-owned test fixtures")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "daemon.sock")
	server := localapi.NewServer(path, localapi.OptionAllowUIDs(0))
	server.RegisterHandler("native.confinement.admit", handler)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Stop(); err != nil {
			t.Error(err)
		}
	})
	return path, server
}

// The actual LocalAPI transport, credentials and side effects are exercised.
// Binding snapshots here are synthetic server fixtures; actual provider/native
// measurement and signature validation are covered by their separate tests.
func TestDaemonActivatorUsesAuthenticatedLocalAPIAndExactSignedState(t *testing.T) {
	_, _, approval := parentApprovalFixture(t)
	var calls atomic.Int32
	var statePath string
	path, _ := daemonTestServer(t, func(ctx context.Context, raw json.RawMessage) (any, error) {
		calls.Add(1)
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, err
		}
		if len(fields) != 2 || fields["manifest"] == nil || fields["binding"] == nil {
			return nil, errors.New("unexpected caller kernel evidence")
		}
		var got Approval
		if err := json.Unmarshal(raw, &got); err != nil {
			return nil, err
		}
		if secretrelease.ConfinementBindingDigest(got.Binding) != secretrelease.ConfinementBindingDigest(approval.Binding) {
			return nil, errors.New("approval changed on wire")
		}
		state := daemonTestState(got)
		data, _ := json.Marshal(state)
		if err := os.WriteFile(statePath, data, 0600); err != nil {
			return nil, err
		}
		return state, nil
	})
	statePath = filepath.Join(filepath.Dir(path), "binding-state.json")
	activate, err := NewDaemonActivator(DaemonActivatorConfig{SocketPath: path, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err = activate(context.Background(), approval); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var persisted secretrelease.ConfinementBindingState
	if err = json.Unmarshal(data, &persisted); err != nil || verifyDaemonActivationState(persisted, approval) != nil {
		t.Fatal("exact admitted state not persisted", err)
	}
	if err = activate(context.Background(), approval); !errors.Is(err, ErrDaemonActivationRepeated) {
		t.Fatal("same activator silently replayed binding", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("activation RPC repeated %d times", calls.Load())
	}
}
func TestDaemonActivatorRejectsLyingOrMissingExactAdmission(t *testing.T) {
	for _, which := range []string{"generic-ack", "missing", "signature", "retired", "revision", "target", "checksum", "partial-commit"} {
		t.Run(which, func(t *testing.T) {
			_, _, approval := parentApprovalFixture(t)
			var calls atomic.Int32
			path, _ := daemonTestServer(t, func(context.Context, json.RawMessage) (any, error) {
				calls.Add(1)
				s := daemonTestState(approval)
				switch which {
				case "generic-ack":
					return map[string]bool{"ok": true}, nil
				case "missing":
					s.Records = []secretrelease.ConfinementBindingRecord{}
				case "signature":
					s.Records[0].Admission.Signature = approval.Manifest.Signature
				case "retired":
					s.Revision++
					s.Records[0].Retirement = &secretrelease.SignedConfinementRetirement{Retirement: secretrelease.ConfinementRetirement{ExpectedRevision: s.Revision - 1}}
					s.Records[0].RetiredRevision = s.Revision
					s.Records[0].RetiredAt = time.Now().UTC()
				case "revision":
					s.Revision++
					s.Records[0].AdmittedRevision = s.Revision
				case "target":
					s.NodeID = "other-node"
				case "partial-commit":
					return nil, errors.New("workload intent recorded but native binding not admitted")
				}
				s.Hash = secretrelease.ConfinementBindingStateHash(s)
				if which == "checksum" {
					s.Hash = "invalid"
				}
				return s, nil
			})
			activate, err := NewDaemonActivator(DaemonActivatorConfig{SocketPath: path, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if err = activate(context.Background(), approval); err == nil || !errors.Is(err, ErrDaemonActivationUncertain) {
				t.Fatalf("ambiguous/lying admission qualified: %v", err)
			}
			if err = activate(context.Background(), approval); !errors.Is(err, ErrDaemonActivationRepeated) {
				t.Fatal("uncertain admission was replayable", err)
			}
			if calls.Load() != 1 {
				t.Fatal("uncertain RPC automatically retried")
			}
		})
	}
}
func TestDaemonActivatorCancellationClosesConnectionWithoutRollbackClaim(t *testing.T) {
	_, _, approval := parentApprovalFixture(t)
	started, joined := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	path, _ := daemonTestServer(t, func(ctx context.Context, raw json.RawMessage) (any, error) {
		calls.Add(1)
		close(started)
		<-ctx.Done()
		close(joined)
		return nil, ctx.Err()
	})
	activate, err := NewDaemonActivator(DaemonActivatorConfig{SocketPath: path, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- activate(ctx, approval) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("RPC never reached server")
	}
	cancel()
	select {
	case err = <-result:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrDaemonActivationUncertain) {
			t.Fatal("lost cancellation/unknown commit outcome", err)
		}
	case <-time.After(time.Second):
		t.Fatal("caller cancellation did not interrupt RPC")
	}
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("server did not observe closed owned connection")
	}
	if calls.Load() != 1 {
		t.Fatal("canceled RPC retried")
	}
}
func TestDaemonActivatorRejectsUnprotectedPathAndWrongExpectedUID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership fixture required")
	}
	_, _, approval := parentApprovalFixture(t)
	path, _ := daemonTestServer(t, func(context.Context, json.RawMessage) (any, error) { return daemonTestState(approval), nil })
	if _, err := NewDaemonActivator(DaemonActivatorConfig{SocketPath: path, ExpectedDaemonUID: 1}); err == nil {
		t.Fatal("native daemon accepted non-root authority")
	}
	link := filepath.Join(filepath.Dir(path), "alias.sock")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, which := range []string{"symlink", "writable-parent", "socket-owner"} {
		t.Run(which, func(t *testing.T) {
			candidate := path
			switch which {
			case "symlink":
				candidate = link
			case "writable-parent":
				if err := os.Chmod(filepath.Dir(path), 0777); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(filepath.Dir(path), 0700)
			case "socket-owner":
				if err := os.Chown(path, 12345, -1); err != nil {
					t.Fatal(err)
				}
				defer os.Chown(path, 0, -1)
			}
			activate, err := NewDaemonActivator(DaemonActivatorConfig{SocketPath: candidate, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if err = activate(context.Background(), approval); err == nil {
				t.Fatal("unprotected or unauthenticated daemon path accepted")
			}
		})
	}
}
