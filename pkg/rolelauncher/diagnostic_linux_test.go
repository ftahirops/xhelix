//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParentFailureDecoderAcceptsOnlyFixedStageErrno(t *testing.T) {
	packet := HelperPacket{Version: 1, Stage: "error", Error: "protected launch helper failed", FailureStage: HelperFailAppArmorOpen, Errno: 13}
	raw, _ := json.Marshal(packet)
	failure := decodeHelperFailure(raw)
	if failure.FailureStage != HelperFailAppArmorOpen || failure.Errno != 13 {
		t.Fatal(failure)
	}
	for _, bad := range []string{`{"version":1,"stage":"error","error":"PRIVATE", "failure_stage":"apparmor-open","errno":13}`, `{"version":1,"stage":"error","error":"protected launch helper failed","failure_stage":"PRIVATE path","errno":13}`, `{"version":1,"stage":"error","error":"protected launch helper failed","failure_stage":"apparmor-open","errno":-1}`, `{"version":1,"stage":"error","error":"protected launch helper failed","failure_stage":"apparmor-open","errno":4096}`, `{"version":1,"stage":"error","error":"protected launch helper failed","failure_stage":"apparmor-open","errno":1.5}`, string(raw) + ` {}`, strings.Repeat("X", HelperFailureLimit+1), `{"version":1,"stage":"error","error":"protected launch helper failed","failure_stage":"apparmor-open","failure_stage":"exec"}`} {
		f := decodeHelperFailure([]byte(bad))
		if f.FailureStage != HelperFailUnknown || f.Errno != 0 || strings.Contains(f.Error(), "PRIVATE") {
			t.Fatalf("untrusted error content survived decoder: %v", f)
		}
	}
	if text := (&HelperFailure{FailureStage: "PRIVATE-ARG", Errno: 99999}).Error(); strings.Contains(text, "PRIVATE") || strings.Contains(text, "99999") {
		t.Fatal("constructed error printed unsafe fields")
	}
}
func TestParentFailurePipeCollectionIsBoundedAndContextAware(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	f := consumeHelperFailure(ctx, r)
	if f.FailureStage != HelperFailUnknown || time.Since(start) > 500*time.Millisecond {
		t.Fatal("empty diagnostic pipe exceeded caller budget")
	}
	packet := HelperPacket{Version: 1, Stage: "error", Error: "protected launch helper failed", FailureStage: HelperFailConfigValidate}
	raw, _ := json.Marshal(packet)
	if _, err = w.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	// A diagnostic already present can be consumed even after cancellation,
	// without waiting or replacing unknown evidence with a guessed errno.
	if f = consumeHelperFailure(ctx, r); f.FailureStage != HelperFailConfigValidate {
		t.Fatal("available private diagnostic was lost", f)
	}
	if _, err = w.Write([]byte(strings.Repeat("X", HelperFailureLimit+1))); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if f = consumeHelperFailure(context.Background(), r); f.FailureStage != HelperFailUnknown {
		t.Fatal("oversized private diagnostic accepted")
	}
}
