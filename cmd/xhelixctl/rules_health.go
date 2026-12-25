package main

import (
	"fmt"
	"io"

	"github.com/xhelix/xhelix/pkg/rules"
)

// evaluateRules runs the rule-health check: every rule is evaluated against
// synthetic events of its kind and any rule whose expression errors at match
// time (so can never fire) is reported. Returns an error if there is any.
func evaluateRules(path string, out io.Writer) error {
	parsed, err := rules.LoadDir(path)
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	issues, err := rules.CheckHealth(parsed)
	if err != nil {
		return err
	}
	for _, is := range issues {
		fmt.Fprintf(out, "DEAD %s: %s\n", is.RuleID, is.Err)
	}
	if len(issues) > 0 {
		return fmt.Errorf("%d/%d rules cannot be evaluated (dead)", len(issues), len(parsed))
	}
	fmt.Fprintf(out, "%d rules evaluable\n", len(parsed))
	return nil
}
