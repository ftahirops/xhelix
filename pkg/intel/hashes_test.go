package intel

import (
	"strings"
	"testing"
)

func TestApprovedHashImportIsExactBoundedAndAtomic(t *testing.T) {
	m := NewManager(nil, "", nil)
	hash := strings.Repeat("ab", 32)
	if count, err := m.AddApprovedSHA256([]string{hash, strings.ToUpper(hash)}); err != nil || count != 1 {
		t.Fatal("valid exact hash import failed", count, err)
	}
	if !m.IsBadSHA256(hash) || !m.IsBadSHA256(strings.ToUpper(hash)) {
		t.Fatal("canonical hash not matched")
	}
	for _, v := range []string{"", hash[:63], "prefix:" + hash, hash + "suffix", strings.Repeat("g", 64)} {
		if m.IsBadSHA256(v) {
			t.Fatal("non-exact indicator matched")
		}
	}
	fresh := strings.Repeat("cd", 32)
	if _, err := m.AddApprovedSHA256([]string{fresh, "invalid"}); err == nil {
		t.Fatal("invalid import accepted")
	}
	if m.IsBadSHA256(fresh) {
		t.Fatal("failed import partially mutated state")
	}
	if _, err := m.AddApprovedSHA256(make([]string, maxStaticSHA256+1)); err == nil {
		t.Fatal("unbounded import accepted")
	}
	var absent *Manager
	if absent.IsBadSHA256(hash) {
		t.Fatal("missing source matched")
	}
}
