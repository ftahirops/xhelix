package main

import "testing"

// The CLI normalises a unit argument exactly as the daemon does, including
// leaving a workload key untouched.
func TestOperatorUnitKeepsWorkloadKeys(t *testing.T) {
	for in, want := range map[string]string{
		"workload:project1":  "workload:project1",
		" workload:node_2 ":  "workload:node_2",
		"nginx":              "nginx.service",
		"getty@tty1.service": "getty@.service",
		"workload:app-one":   "workload:app-one.service", // not a workload key
	} {
		if got := operatorUnit(in); got != want {
			t.Errorf("operatorUnit(%q) = %q, want %q", in, got, want)
		}
	}
}
