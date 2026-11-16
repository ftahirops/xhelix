//go:build linux

package runtimeinterop_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func phpForInterop(t *testing.T, extensions string) string {
	t.Helper()
	required := os.Getenv("XHELIX_REQUIRE_FOREIGN_SDK") == "1"
	php, err := exec.LookPath("php")
	if err != nil {
		if required {
			t.Fatal("XHELIX_REQUIRE_FOREIGN_SDK=1 but PHP CLI is not installed")
		}
		t.Skip("PHP CLI is not installed")
	}
	check := exec.Command(php, "-r", "exit("+extensions+");")
	if err := check.Run(); err != nil {
		if required {
			t.Fatalf("XHELIX_REQUIRE_FOREIGN_SDK=1 but required PHP extensions are unavailable: %s", extensions)
		}
		t.Skip("required PHP extensions are unavailable: " + extensions)
	}
	return php
}

func TestPHPForeignRuntimeCanonicalSignatures(t *testing.T) {
	php := phpForInterop(t, "extension_loaded('sodium') ? 0 : 1")
	root := rootDir(t)
	private := key()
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
			expected, err := runtimecontext.Sign(f, "adapter", private)
			if err != nil {
				t.Fatal(err)
			}
			request, err := json.Marshal(map[string]any{"mode": "sign", "frame": f, "signer": "adapter", "seed": base64.StdEncoding.EncodeToString(private.Seed())})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, php, filepath.Join(root, "sdk/php/fixture.php"))
			cmd.Stdin = bytes.NewReader(append(request, '\n'))
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			got, err := cmd.Output()
			if err != nil {
				t.Fatalf("PHP signer failed: %v: %s; input=%s", err, stderr.String(), request)
			}
			if len(got) > runtimecontext.MaxFrame {
				t.Fatal("oversized PHP signature fixture")
			}
			var signed runtimecontext.SignedFrame
			if err := json.Unmarshal(got, &signed); err != nil {
				t.Fatal(err)
			}
			left, _ := json.Marshal(expected)
			right, _ := json.Marshal(signed)
			if !bytes.Equal(left, right) {
				t.Fatalf("PHP canonical signature mismatch:\nGo %s\nPHP %s", left, right)
			}
		})
	}
}

func TestPHPForeignRuntimeCredentialBoundPacketSession(t *testing.T) {
	php := phpForInterop(t, "extension_loaded('sockets') && extension_loaded('sodium') ? 0 : 1")
	for _, violation := range []bool{false, true} {
		name := "normal"
		if violation {
			name = "violation"
		}
		t.Run(name, func(t *testing.T) {
			root := rootDir(t)
			dir, err := os.MkdirTemp(root, ".php-sdk-test-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			socketPath := filepath.Join(dir, "runtime.sock")
			listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socketPath, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_ = listener.SetDeadline(time.Now().Add(15 * time.Second))
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, php, filepath.Join(root, "sdk/php/fixture.php"))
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
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}
			private := key()
			request := map[string]any{"mode": "session", "config": map[string]any{"socket": socketPath, "node_id": "node", "boot_id": bootID, "scope": scope, "generation": uint64(1), "process": workloadidentity.ProcessRef{PID: uint32(cmd.Process.Pid), StartBootNS: 10, CgroupID: 99}, "signer": "adapter", "seed": base64.StdEncoding.EncodeToString(private.Seed()), "expected_daemon_uid": uint32(os.Geteuid()), "timeout_ms": uint32(3000)}, "workflow": workflow, "module": "orders", "violation": violation}
			raw, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := stdin.Write(append(raw, '\n')); err != nil {
				t.Fatal(err)
			}
			if err := stdin.Close(); err != nil {
				t.Fatal(err)
			}
			type serverResult struct {
				frames []runtimecontext.SignedFrame
				err    error
			}
			resultCh := make(chan serverResult, 1)
			go func() {
				result := serverResult{}
				defer func() { resultCh <- result }()
				conn, err := listener.AcceptUnix()
				if err != nil {
					result.err = err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				if err := runtimecontext.EnableCredentials(conn); err != nil {
					result.err = err
					return
				}
				hello := runtimecontext.Hello{Version: 1, Session: strings.Repeat("a", 32), MaxFrame: runtimecontext.MaxFrame}
				helloRaw, _ := json.Marshal(hello)
				if _, err := conn.Write(helloRaw); err != nil {
					result.err = err
					return
				}
				for i := 0; i < 4; i++ {
					packet, cred, err := runtimecontext.ReceivePacket(conn)
					if err != nil {
						result.err = err
						return
					}
					if cred.UID != uint32(os.Geteuid()) {
						result.err = fmt.Errorf("foreign SDK packet credentials mismatch: %+v", cred)
						return
					}
					var signed runtimecontext.SignedFrame
					if err := json.Unmarshal(packet, &signed); err != nil {
						result.err = err
						return
					}
					if signed.Signer != "adapter" || signed.Frame.Sequence != uint64(i+1) {
						result.err = fmt.Errorf("unexpected signer or sequence: %+v", signed.Frame)
						return
					}
					if signed.Frame.Process.PID != cred.PID {
						result.err = fmt.Errorf("frame PID %d does not match kernel sender credential %d", signed.Frame.Process.PID, cred.PID)
						return
					}
					expected, err := runtimecontext.Sign(signed.Frame, "adapter", private)
					if err != nil {
						result.err = err
						return
					}
					if signed.Signature != expected.Signature {
						result.err = fmt.Errorf("PHP packet signature differs from Go protocol signature")
						return
					}
					result.frames = append(result.frames, signed)
					ack, _ := json.Marshal(runtimecontext.Ack{Sequence: signed.Frame.Sequence, Accepted: true})
					if _, err := conn.Write(ack); err != nil {
						result.err = err
						return
					}
				}
			}()
			if err := cmd.Wait(); err != nil {
				t.Fatalf("PHP session fixture failed: %v stderr=%s", err, stderr.String())
			}
			if got := strings.TrimSpace(stdout.String()); got != "{\"ok\":true,\"errors\":0,\"reports\":4}" {
				t.Fatalf("unexpected PHP fixture result %q", got)
			}
			result := <-resultCh
			if result.err != nil {
				t.Fatal(result.err)
			}
			if len(result.frames) != 4 || result.frames[0].Frame.Stage != "begin" || result.frames[1].Frame.Stage != "operation" || result.frames[2].Frame.Stage != "operation" || result.frames[3].Frame.Stage != "end" {
				t.Fatalf("unexpected PHP packet sequence: %+v", result.frames)
			}
			secret := result.frames[1].Frame.Operation.Secret
			if secret == nil {
				t.Fatalf("missing secret metadata: %+v", result.frames[1].Frame.Operation)
			}
			wantID, wantPurpose := "db/reader", "query"
			if violation {
				wantID, wantPurpose = "db/admin", "dump"
			}
			if secret.ID != wantID || secret.Purpose != wantPurpose {
				t.Fatalf("unexpected observed secret metadata: %+v", secret)
			}
		})
	}
}
