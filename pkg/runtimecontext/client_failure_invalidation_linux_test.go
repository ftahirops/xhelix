//go:build linux

package runtimecontext

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// This protocol fixture records actual client frames. It deliberately does not
// stand in for registry attribution or claim independent operation observation.
func reporterFailureFixture(t *testing.T, holdOperation ...<-chan struct{}) (*Reporter, <-chan Frame) {
	t.Helper()
	dir, err := os.MkdirTemp("", "xh-client-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "sock")
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	frames := make(chan Frame, 32)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		if EnableCredentials(conn) != nil {
			return
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		raw, _ := json.Marshal(Hello{Version: 1, Session: strings.Repeat("a", 32), MaxFrame: MaxFrame})
		if _, err := conn.Write(raw); err != nil {
			return
		}
		for {
			raw, _, err := ReceivePacket(conn)
			if err != nil {
				return
			}
			var signed SignedFrame
			if json.Unmarshal(raw, &signed) != nil {
				return
			}
			frames <- signed.Frame
			if signed.Frame.Stage == "operation" && len(holdOperation) > 0 {
				<-holdOperation[0]
			}
			ack, _ := json.Marshal(Ack{Sequence: signed.Frame.Sequence, Accepted: true})
			if _, err := conn.Write(ack); err != nil {
				return
			}
		}
	}()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	reporter, err := NewReporter(ClientConfig{Socket: path, NodeID: "node", BootID: testBoot, Signer: "adapter", Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app"}, Generation: 1, Process: workloadidentity.ProcessRef{PID: uint32(os.Getpid()), StartBootNS: 10, CgroupID: 99}, Key: key, ExpectedDaemonUID: uint32(os.Geteuid()), Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reporter.Close(); listener.Close(); <-finished })
	return reporter, frames
}

func TestReporterActiveCancellationInterruptsSocketAndInvalidates(t *testing.T) {
	hold := make(chan struct{})
	r, frames := reporterFailureFixture(t, hold)
	// Cleanup must release the protocol fixture before joining its goroutine.
	t.Cleanup(func() { close(hold) })
	ctx, err := r.Begin(context.Background(), "job", "work", "module")
	if err != nil {
		t.Fatal(err)
	}
	<-frames
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- r.Operation(canceled, Operation{ID: strings.Repeat("b", 32), Kind: "secret", Outcome: "attempt", Secret: &Secret{ID: "db/reader", Purpose: "query", Provider: "broker"}})
	}()
	select {
	case <-frames:
	case <-time.After(time.Second):
		t.Fatal("operation never reached socket")
	}
	start := time.Now()
	cancel()
	select {
	case err = <-result:
		if err == nil {
			t.Fatal("uncertain acknowledgement accepted")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancellation did not interrupt active socket")
	}
	if time.Since(start) >= r.cfg.Timeout {
		t.Fatal("socket cancellation waited full timeout")
	}
	if r.End(ctx) == nil {
		t.Fatal("uncertain operation followed by clean end")
	}
	if len(frames) != 0 {
		t.Fatal("invalidated end reached transport")
	}
}

func TestReporterLocalFailureInvalidatesOnlyAffectedExecution(t *testing.T) {
	for _, mode := range []string{"invalid-operation", "canceled-operation", "canceled-heartbeat", "invalid-end"} {
		t.Run(mode, func(t *testing.T) {
			r, frames := reporterFailureFixture(t)
			ctx, err := r.Begin(context.Background(), "job", "work", "module")
			if err != nil {
				t.Fatal(err)
			}
			<-frames
			switch mode {
			case "invalid-operation":
				err = r.Operation(ctx, Operation{Kind: "invalid"})
			case "canceled-operation", "canceled-heartbeat":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				if mode == "canceled-operation" {
					err = r.Operation(canceled, Operation{})
				} else {
					err = r.KeepAlive(canceled)
				}
			case "invalid-end":
				err = r.EndWithOutcome(ctx, "invalid")
			}
			if err == nil {
				t.Fatal("reporting failure unexpectedly accepted")
			}
			if err = r.End(ctx); err == nil {
				t.Fatal("failed telemetry followed by clean end")
			}
			if len(frames) != 0 || r.sequence != 1 {
				t.Fatal("invalidated execution emitted more frames")
			}
			fresh, err := r.Begin(context.Background(), "job", "fresh", "module")
			if err != nil {
				t.Fatal(err)
			}
			if err = r.End(fresh); err != nil {
				t.Fatal(err)
			}
			if err = r.End(fresh); err == nil {
				t.Fatal("completed execution emitted duplicate end")
			}
			if r.sequence != 3 {
				t.Fatal("failure contaminated unrelated execution or reused completed handle")
			}
		})
	}
}

func TestReporterQueuedCancellationInvalidatesBeforeQueuedEnd(t *testing.T) {
	r, frames := reporterFailureFixture(t)
	ctx, err := r.Begin(context.Background(), "job", "work", "module")
	if err != nil {
		t.Fatal(err)
	}
	<-frames
	r.gate <- struct{}{} // a different report currently owns transport
	canceled, cancel := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() { result <- r.Operation(canceled, Operation{}) }()
	cancel()
	select {
	case err = <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued report ignored context cancellation")
	}
	endResult := make(chan error, 1)
	go func() { endResult <- r.End(ctx) }()
	<-r.gate
	if err = <-endResult; err == nil {
		t.Fatal("queued end ignored sticky invalidation")
	}
	if len(frames) != 0 || r.sequence != 1 {
		t.Fatal("queued end reached transport")
	}
}

func TestReporterTimeoutIncludesSerializationWait(t *testing.T) {
	r, _ := reporterFailureFixture(t)
	r.cfg.Timeout = 40 * time.Millisecond
	r.gate <- struct{}{}
	start := time.Now()
	err := r.Ping(context.Background())
	elapsed := time.Since(start)
	<-r.gate
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("queue wait escaped budget: %v", elapsed)
	}
}

func TestReporterTelemetryFailurePreservesSecretWrapperBusinessResult(t *testing.T) {
	r, frames := reporterFailureFixture(t)
	ctx, err := r.Begin(context.Background(), "job", "work", "module")
	if err != nil {
		t.Fatal(err)
	}
	<-frames
	expected := errors.New("provider business failure")
	calls := 0
	result, err := r.ObserveSecret(ctx, Secret{}, func(context.Context) ([]byte, error) { calls++; return []byte("business-result"), expected })
	if calls != 1 || string(result) != "business-result" || !errors.Is(err, expected) {
		t.Fatal("telemetry changed provider result", err)
	}
	if r.End(ctx) == nil || len(frames) != 0 {
		t.Fatal("wrapper telemetry failure produced clean completion")
	}
}
