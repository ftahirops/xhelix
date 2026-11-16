package main

import (
	"github.com/xhelix/xhelix/pkg/intel"
	"net"
	"strings"
	"testing"
)

func TestDaemonBaselineIOCHookUsesRealConfiguredIndicators(t *testing.T) {
	m := intel.NewManager(nil, "", nil)
	hash := strings.Repeat("ab", 32)
	if _, err := m.AddApprovedSHA256([]string{hash}); err != nil {
		t.Fatal(err)
	}
	m.AddStatic([]string{"203.0.113.7", "2001:db8::7"})
	check := baselineIOCCheck(m)
	if !check(hash, "") || !check("", "203.0.113.7") || !check("", "2001:db8::7") {
		t.Fatal("daemon callback still ignored configured indicators")
	}
	if check(strings.Repeat("cd", 32), "203.0.113.8") || check("", "not-an-IP") {
		t.Fatal("nonmatching indicator reported malicious")
	}
	if baselineIOCCheck(nil)(hash, net.IPv4(203, 0, 113, 7).String()) {
		t.Fatal("absent source invented a match")
	}
}
