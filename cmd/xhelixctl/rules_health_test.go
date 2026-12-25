package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodRule = `id: ok_rule
desc: d
severity: warn
mode: detect
category: weak_signal
match: 'int(string(event.tags["n"])) > 1'
`

const deadRule = `---
id: dead_rule
desc: d
severity: warn
mode: detect
category: weak_signal
match: 'int(event.tags["n"]) > 1'
`

func TestEvaluateRulesReportsDeadRule(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(goodRule+deadRule), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := evaluateRules(dir, &out)
	if err == nil || !strings.Contains(out.String(), "DEAD dead_rule") || strings.Contains(out.String(), "ok_rule") {
		t.Fatalf("err=%v out=%q", err, out.String())
	}
}

func TestEvaluateRulesCleanSet(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(goodRule), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := evaluateRules(dir, &out); err != nil || !strings.Contains(out.String(), "1 rules evaluable") {
		t.Fatalf("err=%v out=%q", err, out.String())
	}
}

func TestShippedCoreRulesEvaluable(t *testing.T) {
	var out bytes.Buffer
	if err := evaluateRules("../../ruleset/core", &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}
