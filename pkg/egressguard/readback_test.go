package egressguard

import "testing"

func TestVerifyInstalledReadback(t *testing.T) {
	var key [48]byte
	key[0] = 7
	hooks := [HookCount]uint32{11, 12, 13, 14, 15, 16}
	good := mapEntryObservation{present: true, key: key, expires: 500}

	tests := []struct {
		name     string
		entry    mapEntryObservation
		expiry   uint64
		now      uint64
		observed [HookCount]uint32
		want     bool
	}{
		{name: "exact live key and owned hooks", entry: good, expiry: 500, now: 499, observed: hooks, want: true},
		{name: "missing map entry", expiry: 500, now: 499, observed: hooks},
		{name: "different key", entry: mapEntryObservation{present: true, key: [48]byte{8}, expires: 500}, expiry: 500, now: 499, observed: hooks},
		{name: "different expiry", entry: mapEntryObservation{present: true, key: key, expires: 501}, expiry: 500, now: 499, observed: hooks},
		{name: "expired entry", entry: good, expiry: 500, now: 500, observed: hooks},
		{name: "wrong effective program id", entry: good, expiry: 500, now: 499, observed: [HookCount]uint32{11, 12, 13, 14, 15, 99}},
		{name: "missing effective hook", entry: good, expiry: 500, now: 499, observed: [HookCount]uint32{11, 12, 13, 14, 15, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := verifyInstalledReadback(key, tt.expiry, tt.now, tt.entry, hooks, tt.observed)
			if got.Verified() != tt.want {
				t.Fatalf("Verified()=%v, want %v: %+v", got.Verified(), tt.want, got)
			}
			if got.Verified() != (got.Status == ReadbackInstalled) {
				t.Fatalf("status claims verification inconsistently: %+v", got)
			}
		})
	}
}

func TestVerifyRemovedReadback(t *testing.T) {
	var key [48]byte
	key[0] = 7
	hooks := [HookCount]uint32{11, 12, 13, 14, 15, 16}
	tests := []struct {
		name          string
		entry         mapEntryObservation
		attached      bool
		expectedHooks [HookCount]uint32
		observedHooks [HookCount]uint32
		want          bool
	}{
		{name: "last entry absent and hooks detached", want: true},
		{name: "other entry remains with hooks owned", attached: true, expectedHooks: hooks, observedHooks: hooks, want: true},
		{name: "removed key still present", entry: mapEntryObservation{present: true, key: key, expires: 500}, want: false},
		{name: "last entry removed but hook remains", observedHooks: hooks, want: false},
		{name: "remaining hook ownership changed", attached: true, expectedHooks: hooks, observedHooks: [HookCount]uint32{11, 12, 13, 14, 15, 99}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := verifyRemovedReadback(key, tt.entry, tt.attached, tt.expectedHooks, tt.observedHooks)
			if got.Verified() != tt.want {
				t.Fatalf("Verified()=%v, want %v: %+v", got.Verified(), tt.want, got)
			}
			if got.Verified() != (got.Status == ReadbackRemoved) {
				t.Fatalf("status claims verification inconsistently: %+v", got)
			}
		})
	}
}

func TestMutationReportSeparatesSubmissionAndReadback(t *testing.T) {
	result := MutationReport{Submitted: true, Readback: KernelReadback{Status: ReadbackFailed}}
	if !result.Submitted || result.Readback.Verified() {
		t.Fatalf("submission was conflated with independent verification: %+v", result)
	}
	result.Readback.Status = ReadbackUnavailable
	if result.Readback.Verified() {
		t.Fatalf("unavailable readback was claimed verified: %+v", result)
	}
	malformedInstalled := KernelReadback{Status: ReadbackInstalled}
	if malformedInstalled.Verified() {
		t.Fatal("installed status without map/expiry/hook evidence was considered verified")
	}
	malformedRemoved := KernelReadback{Status: ReadbackRemoved}
	if malformedRemoved.Verified() {
		t.Fatal("removed status without absence/hook evidence was considered verified")
	}
}
