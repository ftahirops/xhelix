package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// Arming never guesses which binary's policy to use.
func TestPickActiveSHAMatrix(t *testing.T) {
	st := func(unit, sha string, active bool) cagepolicy.ActiveState {
		return cagepolicy.ActiveState{Unit: unit, SHA256: sha, Active: active}
	}
	got, err := pickActiveSHA("app", []cagepolicy.ActiveState{st("app", "aa", true), st("other", "bb", true), st("app", "cc", false)})
	if err != nil || got != "aa" {
		t.Fatalf("single active: %q %v", got, err)
	}
	// none active (only a deactivated one, or another unit's)
	if _, err := pickActiveSHA("app", []cagepolicy.ActiveState{st("app", "cc", false), st("other", "bb", true)}); err == nil || !strings.Contains(err.Error(), "no active policy") {
		t.Fatalf("none active: %v", err)
	}
	if _, err := pickActiveSHA("app", nil); err == nil {
		t.Fatal("empty states accepted")
	}
	// ambiguous: must error and name both candidates
	_, err = pickActiveSHA("app", []cagepolicy.ActiveState{st("app", "aa", true), st("app", "dd", true)})
	if err == nil || !strings.Contains(err.Error(), "aa") || !strings.Contains(err.Error(), "dd") || !strings.Contains(err.Error(), "--sha") {
		t.Fatalf("ambiguous: %v", err)
	}
}

// With no policy store open the source fails closed instead of returning an
// empty policy.
func TestStorePolicySourceFailsClosedWithoutStore(t *testing.T) {
	s := storePolicySource{get: func() *cagepolicy.Store { return nil }}
	if p, err := s.ActivePolicy("app", ""); err == nil {
		t.Fatalf("returned a policy without a store: %+v", p)
	}
	if _, err := s.ActivePolicy("app", strings.Repeat("a", 64)); err == nil {
		t.Fatal("named-sha path did not fail closed")
	}
}

// cage.* requests are strict: unknown fields and trailing data are refused.
func TestDecodeBehaviorRequestIsStrict(t *testing.T) {
	var r cageReq
	if err := decodeBehaviorRequest(json.RawMessage(`{"workload":"a","sha256":"b"}`), &r); err != nil || r.Workload != "a" || r.SHA256 != "b" {
		t.Fatalf("valid: %+v %v", r, err)
	}
	for _, bad := range []string{`{"workload":"a","evil":1}`, `{"workload":"a"} {"x":1}`, `{"workload":5}`, `[1]`, `{"workload":"a"`} {
		var r cageReq
		if err := decodeBehaviorRequest(json.RawMessage(bad), &r); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
