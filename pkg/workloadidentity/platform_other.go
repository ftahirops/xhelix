//go:build !linux

package workloadidentity

import (
	"fmt"
	"os"
)

func lockRegistry(string) (func(), int, error) {
	return nil, -1, fmt.Errorf("workload identity requires Linux")
}
func systemBootNS() (uint64, error) { return 0, fmt.Errorf("workload identity requires Linux") }
func openTrustedPolicy(string) (*os.File, error) {
	return nil, fmt.Errorf("workload identity requires Linux")
}
