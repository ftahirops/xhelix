//go:build xhelix_vm

package main

import (
	"encoding/json"
	"os"
	"time"
)

// TEST-ONLY (xhelix_vm build, never a release): the daemon of the accelerated
// chain proof runs on a virtual clock (cmd/xhelix/vclock_vm.go) that is far
// ahead of this host's real time. The operator CLI's "prepared_at is in the
// future" sanity check must compare against the SAME clock, which the daemon
// persists in vm-clock.json (frozen around signing).
func init() {
	policyNow = func() time.Time {
		raw, err := os.ReadFile("/var/lib/xhelix/vm-clock.json")
		if err == nil {
			var st struct {
				V time.Time `json:"v"`
			}
			if json.Unmarshal(raw, &st) == nil && !st.V.IsZero() {
				return st.V.UTC()
			}
		}
		return time.Now().UTC()
	}
}
