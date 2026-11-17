//go:build linux

package runtimecontext

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func TestReplicaReporterSendsExplicitV2WithScopedHandoff(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runtime.sock")
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	claims := &ReplicaBindingClaimsV2{BindingID: strings.Repeat("a", 64), RoleEpoch: 3, Generation: 4, GenerationApprovalDigest: strings.Repeat("b", 64), LifetimeAdmissionDigest: strings.Repeat("c", 64)}
	go func() {
		conn, e := listener.AcceptUnix()
		if e != nil {
			done <- e
			return
		}
		defer conn.Close()
		if e = EnableCredentials(conn); e != nil {
			done <- e
			return
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		hello, _ := json.Marshal(Hello{Version: 1, Session: strings.Repeat("d", 32), MaxFrame: MaxFrame})
		if _, e = conn.Write(hello); e != nil {
			done <- e
			return
		}
		wantStages := []string{"begin", "handoff", "begin", "end", "end"}
		for sequence, stage := range wantStages {
			raw, _, readErr := ReceivePacket(conn)
			if readErr != nil {
				done <- readErr
				return
			}
			signed, decodeErr := DecodeReplicaFrameV2(raw)
			if decodeErr != nil || VerifyReplicaFrameV2(signed, key.Public().(ed25519.PublicKey)) != nil || signed.Frame.Sequence != uint64(sequence+1) || signed.Frame.Stage != stage {
				done <- fmt.Errorf("invalid V2 client frame: decode=%v seq=%d", decodeErr, signed.Frame.Sequence)
				return
			}
			if stage == "handoff" && signed.Frame.HandoffTarget == nil || stage == "begin" && sequence == 2 && signed.Frame.HandoffToken != strings.Repeat("e", 32) {
				done <- fmt.Errorf("V2 handoff fields missing or misplaced at sequence %d", sequence+1)
				return
			}
			ackValue := Ack{Sequence: uint64(sequence + 1), Accepted: true}
			if stage == "handoff" {
				ackValue.HandoffToken = strings.Repeat("e", 32)
			}
			ack, _ := json.Marshal(ackValue)
			if _, e = conn.Write(ack); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	reporter, err := NewReporter(ClientConfig{Socket: path, NodeID: "node", BootID: testBoot, Signer: "adapter", Process: workloadidentity.ProcessRef{PID: uint32(os.Getpid()), StartBootNS: 10, CgroupID: 99}, ProtocolVersion: ReplicaRuntimeVersion, ReplicaClaims: claims, Key: key, ExpectedDaemonUID: uint32(os.Geteuid()), Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reporter.Handoff(ctx, workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "worker", Role: "worker"}); err != nil {
		t.Fatal(err)
	}
	childCtx, err := reporter.BeginWithHandoff(context.Background(), "job", "reconcile", "worker", strings.Repeat("e", 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := reporter.EndWithOutcome(childCtx, "success"); err != nil {
		t.Fatal(err)
	}
	if err := reporter.EndWithOutcome(ctx, "success"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := reporter.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNewReporterRejectsReplicaScopeOrMissingClaims(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ClientConfig{Socket: "/unused", NodeID: "node", BootID: testBoot, Signer: "adapter", Process: workloadidentity.ProcessRef{PID: uint32(os.Getpid()), StartBootNS: 10, CgroupID: 99}, ProtocolVersion: ReplicaRuntimeVersion, Key: key}
	if _, err := NewReporter(cfg); err == nil {
		t.Fatal("V2 reporter without binding claims accepted")
	}
	cfg.ReplicaClaims = &ReplicaBindingClaimsV2{BindingID: strings.Repeat("a", 64), RoleEpoch: 1, Generation: 1, GenerationApprovalDigest: strings.Repeat("b", 64), LifetimeAdmissionDigest: strings.Repeat("c", 64)}
	cfg.Scope = workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app"}
	if _, err := NewReporter(cfg); err == nil {
		t.Fatal("V2 reporter accepted caller-supplied application scope")
	}
}
