package main

import (
	"strings"
	"testing"
)

func TestCageDNSStatusStates(t *testing.T) {
	if st := cageDNSStatus(false, nil); st.Enabled || st.Running || !strings.Contains(st.Note, "false") {
		t.Fatalf("disabled: %+v", st)
	}
	st := cageDNSStatus(true, nil)
	if !st.Enabled || st.Running || !strings.Contains(st.Note, "NOT resolved") {
		t.Fatalf("enabled without updater must say nothing runs: %+v", st)
	}
}
