// Release-only helper: recursively compile both correlator rule families.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/xhelix/xhelix/pkg/correlator"
)

func main() {
	if len(os.Args) != 2 {
		panic("usage: release-lint.go RULESET")
	}
	if err := lintCorrelations(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func lintCorrelations(root string) error {
	engine, err := correlator.New(nil)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, group := range []string{"correlator", "correlations"} {
		count := 0
		err = filepath.WalkDir(filepath.Join(root, group), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() {
				return nil
			}
			rules, err := correlator.LoadFromDir(path)
			if err != nil {
				return err
			}
			for _, rule := range rules {
				if seen[rule.ID] {
					return fmt.Errorf("duplicate correlator rule %s", rule.ID)
				}
				seen[rule.ID] = true
			}
			count += len(rules)
			return engine.Load(rules)
		})
		if err != nil {
			return err
		}
		if count == 0 {
			return fmt.Errorf("empty correlator family: %s", group)
		}
		fmt.Printf("%s: %d CEL rules valid\n", group, count)
	}
	return nil
}
