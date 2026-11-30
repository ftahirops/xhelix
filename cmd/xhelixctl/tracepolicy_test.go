package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestTracePolicyPacksCLIValidatesAndListsBuiltins(t *testing.T) {
	for _, args := range [][]string{{"packs"}, {"validate"}} {
		cmd := newTracePolicyCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("trace-policy %v: %v", args, err)
		}
		if !strings.Contains(out.String(), "process-execution") && args[0] == "packs" {
			t.Fatalf("pack list omitted expected pack: %s", out.String())
		}
		if !strings.Contains(out.String(), "6 monitor-first trace policy packs valid") && args[0] == "validate" {
			t.Fatalf("validation output missing: %s", out.String())
		}
	}
}

func TestTracePolicyCLIRejectsUnsafeModeAndRequiresExplicitPromotion(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"mode", "process-execution", "automatic"}, "mode must be monitor or enforce"},
		{[]string{"promote", "pack.yaml"}, "--operator and --key are required"},
	} {
		cmd := newTracePolicyCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(tc.args)
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("trace-policy %v error=%v, want %q", tc.args, err, tc.want)
		}
	}
}
