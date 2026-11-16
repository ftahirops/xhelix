package runtimecontext

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func TestHandoffPreservesAuthenticatedRootAcrossRetryAndDeadLetterHops(t *testing.T) {
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "shop", Role: "worker"}
	root := strings.Repeat("a", 64)
	r := &Receiver{handoffs: make(map[string]handoff)}
	ref := workloadidentity.ProcessRef{PID: 42, StartBootNS: 10, CgroupID: 7}
	ctx := Context{ID: strings.Repeat("b", 32), BeginSequence: 1, Kind: "job", Workflow: "orders", Module: "queue"}
	frame := Frame{Scope: scope, Process: ref, HandoffTarget: &scope}

	// The first handoff establishes its root at the producer execution. A job
	// retry and a subsequent dead-letter handoff must carry this already
	// authenticated value unchanged instead of replacing it with each attempt.
	for hop, stage := range []string{"retry", "dead-letter"} {
		ctx.ID = strings.Repeat("b", 31) + string(rune('1'+hop))
		frame.Context = ctx
		token, err := r.issueHandoff(frame, active{context: ctx, causalChainID: root}, "worker-adapter", "session")
		if err != nil {
			t.Fatalf("issue %s handoff: %v", stage, err)
		}
		now, err := BootNS()
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.consumeHandoff(token, scope, now)
		if err != nil {
			t.Fatalf("consume %s handoff: %v", stage, err)
		}
		if got != root {
			t.Fatalf("%s hop changed authenticated root: got %q want %q", stage, got, root)
		}
	}
}
