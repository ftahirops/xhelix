//go:build linux

package secretrelease

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
)

func TestConfinementAuditStagesLocateRefusalWithoutRawErrors(t *testing.T) {
	for _, mode := range []string{"policy-health", "receipt-signature", "receipt-exact-evidence"} {
		t.Run(mode, func(t *testing.T) {
			f := measuredConfinement(t)
			f.activate(t)
			c := newNativeAudit(runtimecontext.Credentials{PID: f.g.Process.PID, UID: f.g.Binding.UID}, f.cfg.BootID)
			ctx := context.WithValue(context.Background(), nativeAuditContextKey{}, c)
			want := ""
			switch mode {
			case "policy-health":
				f.k.mu.Lock()
				f.k.checkErr = errors.New("sensitive-provider-error-never-serialize")
				f.k.mu.Unlock()
				want = "confinement_kernel_policy_health"
			case "receipt-signature":
				f.k.mu.Lock()
				f.k.launch.Signature = "invalid"
				f.k.mu.Unlock()
				want = "measured_receipt_signature"
			case "receipt-exact-evidence":
				f.k.mu.Lock()
				launch := f.k.launch.Launch
				e := *launch.Evidence
				e.AppSHA256 = strings.Repeat("f", 64)
				launch.Evidence = &e
				f.k.launch, _ = SignConfinementLaunch(launch, "launcher", f.launcherKey)
				f.k.mu.Unlock()
				want = "measured_receipt_binding_evidence"
			}
			if f.c.CheckMeasuredBindingContext(ctx, f.id, f.g, f.g.RoleFloorDigest) == nil {
				t.Fatal("diagnostic stages weakened a refusal")
			}
			c.failure(NativeAuditOperationalFailure)
			a := c.alert()
			r, ok := a.Event.Raw.(NativeAuditRecord)
			if !ok || r.Stage != want {
				t.Fatalf("wrong fixed failing stage: %+v want %s", r, want)
			}
			raw, _ := json.Marshal(a)
			if strings.Contains(string(raw), "sensitive-provider-error-never-serialize") {
				t.Fatal("raw provider diagnostic reached audit")
			}
		})
	}
}
