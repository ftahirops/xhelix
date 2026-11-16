//go:build !linux

package secretrelease

import "fmt"

func readBootstrapArtifact(string, int, bool) ([]byte, error) {
	return nil, fmt.Errorf("native bootstrap requires Linux protected artifact reads")
}
